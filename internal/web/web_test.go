package web

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ArgonHC/Catherium/internal/auth"
	"github.com/ArgonHC/Catherium/internal/collect"
	"github.com/ArgonHC/Catherium/internal/config"
	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/selfupdate"
	"github.com/ArgonHC/Catherium/internal/sshx"
	"github.com/ArgonHC/Catherium/internal/testutil"
	"github.com/ArgonHC/Catherium/internal/tlscert"
)

type client struct {
	t    *testing.T
	base string
	hc   *http.Client
	csrf string
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (c *client) do(method, path string, form url.Values) (*http.Response, string) {
	c.t.Helper()
	var body io.Reader
	if form != nil {
		if c.csrf != "" && form.Get("csrf") == "" {
			form.Set("csrf", c.csrf)
		}
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, c.base+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if m := csrfRe.FindStringSubmatch(string(b)); m != nil {
		c.csrf = m[1]
	}
	return resp, string(b)
}

func setup(t *testing.T) (*client, *core.Core, *Server) {
	c, _ := testutil.NewCore(t)
	cfg := config.Default()
	cfg.Server.BaseURL = "https://catherium.test"
	s, err := New(c, cfg, c.Log)
	if err != nil {
		t.Fatal(err)
	}
	s.Pool = sshx.New(c, time.Second, time.Second)
	s.Collector = collect.New(c, s.Pool, c.Log, time.Minute, time.Hour, 1, time.Hour)
	s.TLS, err = tlscert.New(c, []string{"catherium.test"})
	if err != nil {
		t.Fatal(err)
	}
	s.Updates = selfupdate.New("", "v0.1.0", false)
	ts := httptest.NewTLSServer(s.Handler())
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	hc := ts.Client()
	hc.Jar = jar
	return &client{t: t, base: ts.URL, hc: hc}, c, s
}

func login(t *testing.T, cl *client, c *core.Core) {
	cl.do("GET", "/login", nil)
	resp, body := cl.do("POST", "/login", url.Values{"username": {"admin"}, "password": {testutil.Password}})
	if resp.Request.URL.Path != "/account/totp" {
		t.Fatalf("expected TOTP enrolment, got %s", resp.Request.URL)
	}
	m := regexp.MustCompile(`id="totp-secret">([^<]+)<`).FindStringSubmatch(body)
	secret := strings.ReplaceAll(m[1], " ", "")
	code, _ := auth.TOTPCode(secret, time.Now().Unix()/30)
	resp, body = cl.do("POST", "/account/totp", url.Values{"code": {code}})
	if resp.Request.URL.Path != "/account/recovery-codes" || !strings.Contains(body, "shown only now") {
		t.Fatalf("recovery codes not shown: %s", resp.Request.URL)
	}
}

func TestHeadersAndRedirects(t *testing.T) {
	cl, _, _ := setup(t)
	resp, _ := cl.do("GET", "/", nil)
	if resp.Request.URL.Path != "/login" {
		t.Fatalf("anonymous dashboard: %s", resp.Request.URL)
	}
	h := resp.Header
	if !strings.Contains(h.Get("Content-Security-Policy"), "script-src 'self'") || h.Get("X-Frame-Options") != "DENY" ||
		h.Get("Strict-Transport-Security") == "" || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("headers: %v", h)
	}
	if ck := resp.Request.Response; ck == nil {
		_ = ck
	}
	for _, n := range []string{"//evil.example/x", "https://evil.example", `/\evil.example`, "/login"} {
		if got := safeNext(n); got != "/" {
			t.Fatalf("safeNext(%q) = %q", n, got)
		}
	}
	if safeNext("/systems/abc?x=1") != "/systems/abc?x=1" {
		t.Fatal("local next rejected")
	}
}

func TestCSRFAndOrigin(t *testing.T) {
	cl, c, _ := setup(t)
	login(t, cl, c)
	resp, _ := cl.do("POST", "/seal", url.Values{"csrf": {"wrong"}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong CSRF token: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("POST", cl.base+"/seal", strings.NewReader("csrf="+cl.csrf))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	r2, _ := cl.hc.Do(req)
	if r2.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site request: %d", r2.StatusCode)
	}
	if !c.Keys.Unsealed() {
		t.Fatal("sealed by a forged request")
	}
}

func TestPagesRender(t *testing.T) {
	cl, c, _ := setup(t)
	login(t, cl, c)
	sys, err := c.CreateSystem(core.SystemActor, core.SystemInput{Name: "pve-01", Address: "192.0.2.10", Port: 22, Username: "catherium", AuthMethod: core.AuthCatheriumKey, Enabled: true, Tags: "lab"})
	if err != nil {
		t.Fatal(err)
	}
	c.SaveFacts(sys.ID, collect.ParseFacts(collect.Sections([]byte("@@hostname\npve-01\n@@osrelease\nPRETTY_NAME=\"Debian 13\"\n"))))
	cpu := 42.0
	c.SaveSample(core.Sample{SystemID: sys.ID, Time: time.Now(), CPU: &cpu, MemUsed: 1, MemTotal: 2, DiskUsed: 1, DiskTotal: 4})
	for path, want := range map[string]string{
		"/": "pve-01", "/systems/new": "Add system", "/systems/" + sys.ID: "Debian 13", "/systems/" + sys.ID + "/edit": "Remove system",
		"/systems/" + sys.ID + "/setup": "useradd", "/users": "admin", "/settings": "self-signed", "/account": "Active sessions",
		"/audit": "system.create", "/systems/doesnotexist": "does not exist",
	} {
		resp, body := cl.do("GET", path, nil)
		if !strings.Contains(body, want) {
			t.Errorf("%s (%d): %q missing", path, resp.StatusCode, want)
		}
		if strings.Contains(body, "template error") || strings.Contains(body, "ZgotmplZ") {
			t.Errorf("%s: template problem", path)
		}
	}
	// Sensitive actions require step-up re-authentication only after 5 minutes;
	// the fresh login counts, so seal works now.
	resp, _ := cl.do("POST", "/seal", url.Values{})
	if resp.Request.URL.Path != "/" || c.Keys.Unsealed() {
		t.Fatalf("seal: %s", resp.Request.URL)
	}
	resp, body := cl.do("POST", "/unseal", url.Values{"secret": {testutil.Passphrase}})
	if !c.Keys.Unsealed() {
		t.Fatalf("unseal failed: %s", body)
	}
	_ = resp
}

func TestLogoutEndsSession(t *testing.T) {
	cl, c, _ := setup(t)
	login(t, cl, c)
	cl.do("POST", "/logout", url.Values{})
	resp, _ := cl.do("GET", "/settings", nil)
	if resp.Request.URL.Path != "/login" {
		t.Fatal("session still valid after logout")
	}
}
