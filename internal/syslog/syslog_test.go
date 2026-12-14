package syslog

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	now := time.Date(2026, 1, 3, 10, 0, 0, 0, time.Local)
	cases := []struct {
		in             string
		fac, sev       int
		host, app, msg string
		hasTime        bool
	}{
		{"<34>1 2026-01-03T09:59:58.123Z nas01 sshd 1234 ID47 - Failed password for root", 4, 2, "nas01", "sshd[1234]", "Failed password for root", true},
		{`<165>1 2026-01-03T09:59:58Z host app - - [ex@32473 iut="3" eventSource="App\]x"][b@1 a="1"] BOM text`, 20, 5, "host", "app", "BOM text", true},
		{"<165>1 - - - - - -", 20, 5, "", "", "", false},
		{"<13>Jan  3 09:58:00 pve-01 kernel: [ 12.3] eth0 up", 1, 5, "pve-01", "kernel", "[ 12.3] eth0 up", true},
		{"<30>Dec 31 23:59:59 router dnsmasq[99]: query", 3, 6, "router", "dnsmasq[99]", "query", true},
		{"<11>myapp: something broke", 1, 3, "", "myapp", "something broke", false},
		{"no header at all\n", 1, 5, "", "", "no header at all", false},
		{"<999>bad pri", 1, 5, "", "", "<999>bad pri", false},
		{"<14>2026-01-03T09:59:00+01:00 qnap qlogd[1]: Volume ready", 1, 6, "qnap", "qlogd[1]", "Volume ready", true},
		{"<14>bad \xff\xfe utf8", 1, 6, "", "", "bad \uFFFD utf8", false},
	}
	for _, c := range cases {
		m := Parse([]byte(c.in), "192.0.2.1", now)
		if m.Facility != c.fac || m.Severity != c.sev || m.Host != c.host || m.App != c.app || m.Msg != c.msg || m.Time.IsZero() == c.hasTime {
			t.Errorf("%q:\n got fac %d sev %d host %q app %q msg %q time %v", c.in, m.Facility, m.Severity, m.Host, m.App, m.Msg, m.Time)
		}
	}
	// A December message received in January belongs to the previous year.
	if m := Parse([]byte("<30>Dec 31 23:59:59 r x: y"), "", now); m.Time.Year() != 2025 {
		t.Errorf("year rollover: %v", m.Time)
	}
}

type memSink struct {
	mu   sync.Mutex
	msgs []Message
}

func (s *memSink) SaveSyslog(m []Message) error {
	s.mu.Lock()
	s.msgs = append(s.msgs, m...)
	s.mu.Unlock()
	return nil
}

func (s *memSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.msgs)
}

func TestServer(t *testing.T) {
	sink := &memSink{}
	allowed := true
	srv := New(sink, slog.New(slog.NewTextHandler(io.Discard, nil)), func(a netip.Addr) (string, bool) {
		return "sys1", allowed && a.IsLoopback()
	})
	srv.Rate, srv.Burst = 1, 50
	if err := srv.ListenUDP("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	if err := srv.ListenTCP("127.0.0.1:0", false); err != nil {
		t.Fatal(err)
	}
	udpAddr := srv.closers[0].(net.PacketConn).LocalAddr().String()
	tcpAddr := srv.closers[1].(net.Listener).Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Run(ctx); close(done) }()

	u, _ := net.Dial("udp", udpAddr)
	u.Write([]byte("<11>1 - h app - - - via udp"))
	// UDP and TCP share the sender's rate limit: let the UDP message pass
	// before the TCP flood uses up the burst.
	for wait := time.Now().Add(5 * time.Second); srv.Accepted.Load() == 0 && time.Now().Before(wait); {
		time.Sleep(10 * time.Millisecond)
	}
	c, _ := net.Dial("tcp", tcpAddr)
	msg := "<11>1 - h app - - - octet counted\nwith newline"
	fmt.Fprintf(c, "%d %s", len(msg), msg)
	fmt.Fprintf(c, "<13>Jan  3 09:58:00 h prog: plain line\n")
	// 60 more messages: the burst of 50 lets most through, the rest is dropped.
	for i := range 60 {
		fmt.Fprintf(c, "<13>flood %d\n", i)
	}
	c.Close()
	deadline := time.Now().Add(5 * time.Second)
	for sink.count() < 50 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	sink.mu.Lock()
	defer sink.mu.Unlock()
	found := map[string]bool{}
	for _, m := range sink.msgs {
		found[m.Msg] = true
		if m.SystemID != "sys1" || m.Source != "127.0.0.1" {
			t.Fatalf("message attribution: %+v", m)
		}
	}
	if !found["via udp"] || !found["octet counted\nwith newline"] || !found["plain line"] {
		t.Fatalf("missing messages: %v", found)
	}
	if len(sink.msgs) > 51 || srv.Dropped.Load() == 0 {
		t.Fatalf("rate limit: %d stored, %d dropped", len(sink.msgs), srv.Dropped.Load())
	}
}

func TestUnknownSenderRefused(t *testing.T) {
	sink := &memSink{}
	srv := New(sink, slog.New(slog.NewTextHandler(io.Discard, nil)), func(netip.Addr) (string, bool) { return "", false })
	srv.handle(netip.MustParseAddr("192.0.2.9"), []byte("<11>x"))
	if srv.Refused.Load() != 1 || len(srv.queue) != 0 {
		t.Fatal("unknown sender accepted")
	}
}
