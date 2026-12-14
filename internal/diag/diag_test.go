package diag

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	bad := []Request{
		{Tool: "ping", Target: "-f localhost"}, {Tool: "ping", Target: "a;reboot"}, {Tool: "ping", Target: "$(id)"},
		{Tool: "ping", Target: "a b"}, {Tool: "ping", Target: "'x'"}, {Tool: "port", Target: "h", Port: 0},
		{Tool: "dns", Target: ""}, {Tool: "nmap", Target: "h"},
	}
	for _, r := range bad {
		if r.Validate(true) == nil {
			t.Errorf("accepted %+v", r)
		}
	}
	if (&Request{Tool: "ping", Target: "nas.lab"}).Validate(false) == nil {
		t.Error("ping from Catherium accepted")
	}
	if (&Request{Tool: "tls", Target: "nas.lab", Port: 443}).Validate(true) == nil {
		t.Error("tls on a system accepted")
	}
	r := Request{Tool: "ping", Target: "[2001:db8::1]"}
	if err := r.Validate(true); err != nil || r.Target != "2001:db8::1" || !strings.Contains(r.Script(), "ping -6") {
		t.Fatalf("IPv6: %v %q", err, r.Script())
	}
}

// The scripts must be valid POSIX shell.
func TestScriptsParse(t *testing.T) {
	for _, tool := range []string{"ping", "traceroute", "dns", "port"} {
		r := Request{Tool: tool, Target: "192.0.2.1", Port: 22}
		if out, err := exec.Command("sh", "-n", "-c", r.Script()).CombinedOutput(); err != nil {
			t.Errorf("%s: %v %s", tool, err, out)
		}
	}
}

func TestLocalTools(t *testing.T) {
	ctx := context.Background()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	p := ln.Addr().(*net.TCPAddr).Port
	out, _ := Run(ctx, Request{Tool: "port", Target: "127.0.0.1", Port: p})
	if !strings.Contains(out, "open") {
		t.Fatal(out)
	}
	ln.Close()
	out, _ = Run(ctx, Request{Tool: "port", Target: "127.0.0.1", Port: p})
	if !strings.Contains(out, "closed") {
		t.Fatal(out)
	}
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	_, ps, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	tp, _ := strconv.Atoi(ps)
	out, _ = Run(ctx, Request{Tool: "tls", Target: "127.0.0.1", Port: tp})
	if !strings.Contains(out, "Verification: FAILED") || !strings.Contains(out, "SHA-256") || !strings.Contains(out, "days left") {
		t.Fatal(out)
	}
	out, _ = Run(ctx, Request{Tool: "dns", Target: "localhost"})
	if !strings.Contains(out, "127.0.0.1") && !strings.Contains(out, "::1") {
		t.Fatal(out)
	}
}
