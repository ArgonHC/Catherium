package notify

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var msg = Message{Event: "resource.disk", Severity: "critical", State: "firing", System: "nas", Summary: "Volume DataVol1 is 97 % full",
	Detail: "30 GiB free", Started: time.Unix(1700000000, 0), URL: "https://catherium.lab/systems/x", AlertID: 7}

func TestValidate(t *testing.T) {
	bad := []struct {
		kind string
		c    Config
	}{
		{KindEmail, Config{SMTPHost: "mail", From: "x", To: "a@b.c"}},
		{KindEmail, Config{SMTPHost: "mail", From: "a@b.c", To: ""}},
		{KindEmail, Config{SMTPHost: "mail", From: "a@b.c", To: "a@b.c", SMTPSecurity: SMTPNone, SMTPUser: "u"}},
		{KindEmail, Config{SMTPHost: "mail\r\nx", From: "a@b.c", To: "a@b.c"}},
		{KindWebhook, Config{URL: "ftp://x"}},
		{KindWebhook, Config{URL: "https://user:pw@x/"}},
		{KindWebhook, Config{URL: "https://x/", Format: "xml"}},
		{KindNtfy, Config{URL: "https://ntfy.sh/"}},
		{KindGotify, Config{URL: "https://gotify.lab"}},
		{"pager", Config{}},
	}
	for i, b := range bad {
		if err := b.c.Validate(b.kind); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	c := Config{SMTPHost: "mail.lab", From: "Catherium <c@lab>", To: "a@lab; b@lab"}
	if err := c.Validate(KindEmail); err != nil {
		t.Fatal(err)
	}
	if c.SMTPPort != 587 || c.SMTPSecurity != SMTPStartTLS || c.To != "a@lab, b@lab" {
		t.Fatalf("defaults: %+v", c)
	}
}

func TestSubjectHasNoNewlines(t *testing.T) {
	m := msg
	m.Summary = "evil\r\nBcc: x@y"
	if strings.ContainsAny(m.Subject(), "\r\n") {
		t.Fatal(m.Subject())
	}
}

func TestWebhookFormats(t *testing.T) {
	var mu sync.Mutex
	var got []*http.Request
	var bodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got, bodies = append(got, r), append(bodies, b)
		mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/fail") {
			http.Error(w, "nope", http.StatusForbidden)
		}
		if strings.HasSuffix(r.URL.Path, "/redirect") {
			http.Redirect(w, r, "http://example.invalid/", http.StatusFound)
		}
	}))
	defer srv.Close()
	s := NewSender("catherium.lab")
	ctx := context.Background()

	if err := s.Send(ctx, KindWebhook, Config{URL: srv.URL + "/hook", Format: "json", Secret: "s3cret"}, msg); err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	json.Unmarshal(bodies[0], &payload)
	if payload["event"] != "resource.disk" || payload["system"] != "nas" || payload["subject"] == nil {
		t.Fatalf("json payload: %s", bodies[0])
	}
	ts := got[0].Header.Get("X-Catherium-Timestamp")
	if got[0].Header.Get("X-Catherium-Signature") != "sha256="+Sign("s3cret", ts, bodies[0]) {
		t.Fatal("bad signature")
	}

	if err := s.Send(ctx, KindWebhook, Config{URL: srv.URL + "/slack", Format: "slack"}, msg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bodies[1]), `"text"`) || got[1].Header.Get("X-Catherium-Signature") != "" {
		t.Fatalf("slack: %s", bodies[1])
	}
	if err := s.Send(ctx, KindWebhook, Config{URL: srv.URL + "/discord", Format: "discord"}, msg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bodies[2]), `"content"`) || !strings.Contains(string(bodies[2]), `"allowed_mentions"`) {
		t.Fatalf("discord: %s", bodies[2])
	}
	if err := s.Send(ctx, KindWebhook, Config{URL: srv.URL + "/fail", Format: "json"}, msg); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected HTTP 403, got %v", err)
	}
	if err := s.Send(ctx, KindWebhook, Config{URL: srv.URL + "/redirect", Format: "json"}, msg); err == nil {
		t.Fatal("redirect counted as success")
	}
	if len(got) != 5 {
		t.Fatalf("redirect was followed: %d requests", len(got))
	}

	// ntfy
	if err := s.Send(ctx, KindNtfy, Config{URL: srv.URL + "/alerts", Token: "tk"}, msg); err != nil {
		t.Fatal(err)
	}
	r := got[5]
	if r.Header.Get("Priority") != "5" || r.Header.Get("Authorization") != "Bearer tk" || r.Header.Get("Click") != msg.URL ||
		!strings.Contains(string(bodies[5]), "30 GiB free") || !strings.Contains(r.Header.Get("Title"), "DataVol1") {
		t.Fatalf("ntfy: %v %s", r.Header, bodies[5])
	}
	// Gotify
	if err := s.Send(ctx, KindGotify, Config{URL: srv.URL + "/", Token: "app"}, msg); err != nil {
		t.Fatal(err)
	}
	r = got[6]
	if r.URL.Path != "/message" || r.Header.Get("X-Gotify-Key") != "app" || !strings.Contains(string(bodies[6]), `"priority":8`) {
		t.Fatalf("gotify: %s %v %s", r.URL.Path, r.Header, bodies[6])
	}
}

// fakeSMTP is a minimal SMTP server that records one message.
type fakeSMTP struct {
	ln       net.Listener
	mu       sync.Mutex
	from     string
	rcpt     []string
	data     string
	authSeen bool
}

func newFakeSMTP(t *testing.T, tlsCfg *tls.Config) *fakeSMTP {
	var ln net.Listener
	var err error
	if tlsCfg != nil {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.handle(c, tlsCfg != nil)
		}
	}()
	return f
}

func (f *fakeSMTP) handle(c net.Conn, secure bool) {
	defer c.Close()
	r := bufio.NewReader(c)
	say := func(s string) { io.WriteString(c, s+"\r\n") }
	say("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			if secure {
				say("250-fake\r\n250 AUTH PLAIN")
			} else {
				say("250 fake")
			}
		case strings.HasPrefix(cmd, "AUTH PLAIN"):
			f.mu.Lock()
			f.authSeen = true
			f.mu.Unlock()
			say("235 ok")
		case strings.HasPrefix(cmd, "MAIL FROM:"):
			f.mu.Lock()
			f.from = strings.TrimSpace(line[10:])
			f.mu.Unlock()
			say("250 ok")
		case strings.HasPrefix(cmd, "RCPT TO:"):
			f.mu.Lock()
			f.rcpt = append(f.rcpt, strings.TrimSpace(line[8:]))
			f.mu.Unlock()
			say("250 ok")
		case cmd == "DATA":
			say("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.mu.Lock()
			f.data = b.String()
			f.mu.Unlock()
			say("250 queued")
		case cmd == "QUIT":
			say("221 bye")
			return
		default:
			say("502 unknown")
		}
	}
}

func selfSigned(t *testing.T) (*tls.Config, *x509.CertPool) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail.lab"}, DNSNames: []string{"mail.lab"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, pool
}

func TestEmail(t *testing.T) {
	// Plain relay without login.
	f := newFakeSMTP(t, nil)
	_, port, _ := net.SplitHostPort(f.ln.Addr().String())
	p, _ := strconv.Atoi(port)
	s := NewSender("catherium.lab")
	cfg := Config{SMTPHost: "127.0.0.1", SMTPPort: p, SMTPSecurity: SMTPNone, From: "Catherium <c@lab>", To: "a@lab, b@lab"}
	if err := cfg.Validate(KindEmail); err != nil {
		t.Fatal(err)
	}
	if err := s.Send(context.Background(), KindEmail, cfg, msg); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	if f.from != "<c@lab>" || len(f.rcpt) != 2 || !strings.Contains(f.data, "Subject: ") || !strings.Contains(f.data, "Auto-Submitted: auto-generated") {
		t.Fatalf("mail: from %q rcpt %v\n%s", f.from, f.rcpt, f.data)
	}
	f.mu.Unlock()

	// STARTTLS required but not offered.
	cfg.SMTPSecurity = SMTPStartTLS
	if err := s.Send(context.Background(), KindEmail, cfg, msg); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("expected STARTTLS error, got %v", err)
	}

	// Implicit TLS with login; the certificate is verified.
	srvTLS, pool := selfSigned(t)
	ft := newFakeSMTP(t, srvTLS)
	s.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, ft.ln.Addr().String())
	}
	tcfg := Config{SMTPHost: "mail.lab", SMTPPort: 465, SMTPSecurity: SMTPTLS, SMTPUser: "u", SMTPPass: "p", From: "c@lab", To: "a@lab"}
	if err := s.Send(context.Background(), KindEmail, tcfg, msg); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	s.TLSConfig = &tls.Config{RootCAs: pool}
	if err := s.Send(context.Background(), KindEmail, tcfg, msg); err != nil {
		t.Fatal(err)
	}
	ft.mu.Lock()
	defer ft.mu.Unlock()
	if !ft.authSeen || ft.data == "" {
		t.Fatal("no login or message over TLS")
	}
}
