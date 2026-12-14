package app

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ArgonHC/Catherium/internal/config"
	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/syslog"
)

// senders decides which addresses may send syslog messages and to which
// system they belong. The map is rebuilt every minute.
type senders struct {
	core    *core.Core
	log     *slog.Logger
	allow   []netip.Prefix
	unknown bool

	mu        sync.RWMutex
	ips       map[netip.Addr]string
	refreshed atomic.Int64 // unix nanoseconds of the last refresh start
	ctx       context.Context
}

func newSenders(c *core.Core, cfg config.Syslog, log *slog.Logger) *senders {
	s := &senders{core: c, log: log, unknown: cfg.AcceptUnknown, ips: map[netip.Addr]string{}}
	for _, a := range cfg.Allow {
		if p, err := netip.ParsePrefix(a); err == nil {
			s.allow = append(s.allow, p.Masked())
		} else if ip, err := netip.ParseAddr(a); err == nil {
			s.allow = append(s.allow, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
		}
	}
	return s
}

func (s *senders) refresh(ctx context.Context) {
	s.refreshed.Store(time.Now().UnixNano())
	ips, names, err := s.core.SystemAddresses()
	if err != nil {
		s.log.Error("syslog: listing systems", "err", err)
		return
	}
	for name, id := range names {
		lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, err := net.DefaultResolver.LookupNetIP(lctx, "ip", name)
		cancel()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ips[a.Unmap()] = id
		}
	}
	s.mu.Lock()
	s.ips = ips
	s.mu.Unlock()
}

func (s *senders) run(ctx context.Context) {
	s.refresh(ctx)
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.refresh(ctx)
		}
	}
}

func (s *senders) resolve(a netip.Addr) (string, bool) {
	s.mu.RLock()
	id, ok := s.ips[a]
	s.mu.RUnlock()
	if ok {
		return id, true
	}
	for _, p := range s.allow {
		if p.Contains(a) {
			return "", true
		}
	}
	// A system may have been added since the last refresh: look again soon
	// (at most every 15 seconds).
	if last := s.refreshed.Load(); s.ctx != nil && time.Since(time.Unix(0, last)) > 15*time.Second &&
		s.refreshed.CompareAndSwap(last, time.Now().UnixNano()) {
		go s.refresh(s.ctx)
	}
	return "", s.unknown
}

// startSyslog starts the receiver; errors (e.g. a port in use) are logged
// and do not stop Catherium.
func startSyslog(ctx context.Context, c *core.Core, cfg config.Syslog, tlsCfg func() *tls.Config, log *slog.Logger) *syslog.Server {
	if !cfg.Enabled {
		return nil
	}
	snd := newSenders(c, cfg, log)
	snd.ctx = ctx
	go snd.run(ctx)
	srv := syslog.New(c, log, snd.resolve)
	srv.Rate, srv.MaxSize, srv.TLS = cfg.Rate, cfg.MaxSize, tlsCfg
	started := false
	if cfg.UDP != "" {
		if err := srv.ListenUDP(cfg.UDP); err != nil {
			log.Error("syslog: UDP listener", "addr", cfg.UDP, "err", err)
		} else {
			started = true
		}
	}
	if cfg.TCP != "" {
		if err := srv.ListenTCP(cfg.TCP, false); err != nil {
			log.Error("syslog: TCP listener", "addr", cfg.TCP, "err", err)
		} else {
			started = true
		}
	}
	if cfg.TLS != "" {
		if err := srv.ListenTCP(cfg.TLS, true); err != nil {
			log.Error("syslog: TLS listener", "addr", cfg.TLS, "err", err)
		} else {
			started = true
		}
	}
	if !started {
		return nil
	}
	log.Info("syslog receiver started", "udp", cfg.UDP, "tcp", cfg.TCP, "tls", cfg.TLS)
	go srv.Run(ctx)
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := c.PruneSyslog(cfg.Retain.Duration); err != nil {
					log.Error("syslog: pruning", "err", err)
				}
			}
		}
	}()
	return srv
}
