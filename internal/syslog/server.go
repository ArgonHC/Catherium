package syslog

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Sink stores messages (core.Core in production).
type Sink interface {
	SaveSyslog(msgs []Message) error
}

// Resolver maps a sender address to a system ID ("" = unknown sender).
type Resolver func(addr netip.Addr) (systemID string, ok bool)

// Server receives syslog messages.
type Server struct {
	Sink     Sink
	Log      *slog.Logger
	Resolve  Resolver
	MaxSize  int     // bytes per message
	Rate     float64 // messages per second and sender
	Burst    float64
	TLS      func() *tls.Config
	Accepted atomic.Int64
	Dropped  atomic.Int64 // over the rate limit or queue full
	Refused  atomic.Int64 // unknown sender

	queue   chan Message
	mu      sync.Mutex
	buckets map[netip.Addr]*bucket
	closers []io.Closer
	wg      sync.WaitGroup
}

type bucket struct {
	tokens float64
	last   time.Time
}

// New creates a server.
func New(sink Sink, log *slog.Logger, resolve Resolver) *Server {
	return &Server{Sink: sink, Log: log, Resolve: resolve, MaxSize: 8192, Rate: 200, Burst: 1000,
		queue: make(chan Message, 20000), buckets: map[netip.Addr]*bucket{}}
}

func (s *Server) allow(a netip.Addr, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[a]
	if b == nil {
		if len(s.buckets) > 10000 { // forget everybody rather than grow without bound
			s.buckets = map[netip.Addr]*bucket{}
		}
		b = &bucket{tokens: s.Burst, last: now}
		s.buckets[a] = b
	}
	b.tokens = min(s.Burst, b.tokens+now.Sub(b.last).Seconds()*s.Rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// handle parses and queues one message from addr.
func (s *Server) handle(addr netip.Addr, data []byte) {
	addr = addr.Unmap()
	id, ok := s.Resolve(addr)
	if !ok {
		s.Refused.Add(1)
		return
	}
	now := time.Now()
	if !s.allow(addr, now) {
		s.Dropped.Add(1)
		return
	}
	if len(data) > s.MaxSize {
		data = data[:s.MaxSize]
	}
	m := Parse(data, addr.String(), now)
	m.SystemID = id
	select {
	case s.queue <- m:
		s.Accepted.Add(1)
	default:
		s.Dropped.Add(1)
	}
}

// ListenUDP starts a UDP listener.
func (s *Server) ListenUDP(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	s.closers = append(s.closers, pc)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		buf := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			if ua, ok := from.(*net.UDPAddr); ok {
				if a, ok := netip.AddrFromSlice(ua.IP); ok {
					s.handle(a, append([]byte(nil), buf[:n]...))
				}
			}
		}
	}()
	return nil
}

// ListenTCP starts a TCP listener; with tlsCfg it speaks RFC 5425.
func (s *Server) ListenTCP(addr string, useTLS bool) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if useTLS {
		if s.TLS == nil {
			ln.Close()
			return errors.New("syslog over TLS needs a certificate")
		}
		ln = tls.NewListener(ln, &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return s.TLS(), nil }})
	}
	s.closers = append(s.closers, ln)
	sem := make(chan struct{}, 256) // concurrent connections
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				time.Sleep(100 * time.Millisecond)
				continue
			}
			ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
			if err != nil {
				c.Close()
				continue
			}
			if _, ok := s.Resolve(ap.Addr().Unmap()); !ok {
				s.Refused.Add(1)
				c.Close()
				continue
			}
			select {
			case sem <- struct{}{}:
			default:
				c.Close()
				continue
			}
			go func() {
				defer func() { <-sem }()
				s.serveConn(c, ap.Addr())
			}()
		}
	}()
	return nil
}

// serveConn reads octet-counted (RFC 6587 3.4.1) or newline-delimited frames.
func (s *Server) serveConn(c net.Conn, addr netip.Addr) {
	defer c.Close()
	r := bufio.NewReaderSize(c, 16<<10)
	for {
		c.SetReadDeadline(time.Now().Add(10 * time.Minute)) // idle senders are disconnected
		first, err := r.Peek(1)
		if err != nil {
			return
		}
		if first[0] >= '1' && first[0] <= '9' {
			// octet counting: "LEN SP MSG"
			lenStr, err := r.ReadString(' ')
			if err != nil || len(lenStr) > 7 {
				return
			}
			n, err := strconv.Atoi(lenStr[:len(lenStr)-1])
			if err != nil || n <= 0 || n > 1<<20 {
				return
			}
			buf := make([]byte, n)
			if _, err := io.ReadFull(r, buf); err != nil {
				return
			}
			s.handle(addr, buf)
			continue
		}
		line, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			// over-long line: keep the start, skip the rest
			s.handle(addr, append([]byte(nil), line...))
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = r.ReadSlice('\n')
			}
			if err != nil {
				return
			}
			continue
		}
		if len(line) > 1 {
			s.handle(addr, append([]byte(nil), line...))
		}
		if err != nil {
			return
		}
	}
}

// Run writes queued messages in batches until ctx ends, then closes the listeners.
func (s *Server) Run(ctx context.Context) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	batch := make([]Message, 0, 500)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := s.Sink.SaveSyslog(batch); err != nil {
			s.Log.Error("saving syslog messages", "err", err, "count", len(batch))
		}
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			for _, c := range s.closers {
				c.Close()
			}
			s.wg.Wait()
			for {
				select {
				case m := <-s.queue:
					batch = append(batch, m)
				default:
					flush()
					return
				}
			}
		case m := <-s.queue:
			batch = append(batch, m)
			if len(batch) >= 500 {
				flush()
			}
		case <-t.C:
			flush()
		}
	}
}
