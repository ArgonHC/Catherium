package web

import (
	"context"
	"github.com/coder/websocket"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ArgonHC/Catherium/internal/auth"
	"github.com/ArgonHC/Catherium/internal/collect"
	"github.com/ArgonHC/Catherium/internal/config"
	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/jobs"
	"github.com/ArgonHC/Catherium/internal/monitor"
	"github.com/ArgonHC/Catherium/internal/notify"
	"github.com/ArgonHC/Catherium/internal/pkgmgr"
	"github.com/ArgonHC/Catherium/internal/selfupdate"
	"github.com/ArgonHC/Catherium/internal/sshx"
	"github.com/ArgonHC/Catherium/internal/syslog"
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
	s.Jobs = jobs.New(c, s.Pool, c.Log)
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
	sys, err := c.CreateSystem(core.SystemActor, core.SystemInput{Name: "pve-01", Address: "192.0.2.10", Port: 22, Username: "catherium", AuthMethod: core.AuthCatheriumKey, Enabled: true, SSHEnabled: true, Tags: "lab"})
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
		"/syslog": "Sending logs to Catherium", "/syslog?q=%3Cscript%3E&sev=3": "match the filter",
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

func TestNotificationPages(t *testing.T) {
	var hits atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer hook.Close()
	cl, c, s := setup(t)
	s.Monitor = monitor.New(c, notify.NewSender("catherium.test"), c.Log, "https://catherium.test")
	login(t, cl, c)
	resp, body := cl.do("GET", "/notifications", nil)
	if resp.StatusCode != 200 || !strings.Contains(body, "No open alerts") {
		t.Fatalf("notifications page: %d", resp.StatusCode)
	}
	for _, k := range []string{"email", "webhook", "ntfy", "gotify"} {
		if _, body := cl.do("GET", "/notifications/targets/new?kind="+k, nil); !strings.Contains(body, "New notification target") || strings.Contains(body, "ZgotmplZ") {
			t.Fatalf("target form %s", k)
		}
	}
	resp, body = cl.do("POST", "/notifications/targets", url.Values{"name": {"Hook"}, "kind": {"webhook"}, "url": {"ftp://x"}, "enabled": {"on"}})
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "http://") {
		t.Fatalf("invalid target accepted: %d", resp.StatusCode)
	}
	cl.do("POST", "/notifications/targets", url.Values{"name": {"Hook"}, "kind": {"webhook"}, "url": {hook.URL}, "format": {"json"}, "secret": {"hmac-key-123"}, "enabled": {"on"}})
	ts, _ := c.Targets()
	if len(ts) != 1 {
		t.Fatal("target not created")
	}
	_, body = cl.do("GET", "/notifications/targets/"+ts[0].ID+"/edit", nil)
	if strings.Contains(body, "hmac-key-123") {
		t.Fatal("edit form shows the secret")
	}
	_, body = cl.do("POST", "/notifications/targets/"+ts[0].ID+"/test", url.Values{})
	if hits.Load() != 1 || !strings.Contains(body, "Test message sent") {
		t.Fatalf("test message: %d hits", hits.Load())
	}
	if _, body = cl.do("GET", "/notifications/rules/new", nil); !strings.Contains(body, "All: Hardware (SNMP)") {
		t.Fatal("rule form")
	}
	cl.do("POST", "/notifications/rules", url.Values{"name": {"Everything"}, "events": {"*"}, "min_severity": {"warning"},
		"targets": {ts[0].ID}, "scope_kind": {"tag"}, "scope_tag": {"Lab"}, "on_resolve": {"on"}, "repeat_hours": {"4"}, "enabled": {"on"}})
	rules, _ := c.Rules()
	if len(rules) != 1 || rules[0].Scope != "tag:lab" || rules[0].RepeatHours != 4 {
		t.Fatalf("rule: %+v", rules)
	}
	if _, body = cl.do("GET", "/notifications/rules/"+rules[0].ID+"/edit", nil); !strings.Contains(body, `value="lab"`) {
		t.Fatal("rule edit form")
	}
	cl.do("POST", "/notifications/thresholds", url.Values{"down_minutes": {"5"}, "cpu_warn": {"80"}, "cpu_minutes": {"15"}, "mem_warn": {"85"},
		"mem_crit": {"95"}, "disk_warn": {"80"}, "disk_crit": {"90"}, "offset_warn": {"1,5"}, "offset_crit": {"10"}, "disk_temp_warn": {"50"},
		"disk_temp_crit": {"60"}, "temp_warn": {"70"}, "temp_crit": {"85"}, "cert_days": {"21"}})
	if th := c.Settings().Thresholds; th.DownMinutes != 5 || th.OffsetWarn != 1.5 || th.CertDays != 21 {
		t.Fatalf("thresholds: %+v", th)
	}
	resp, _ = cl.do("POST", "/notifications/thresholds", url.Values{"down_minutes": {"5"}, "cpu_minutes": {"5"}, "mem_warn": {"95"}, "mem_crit": {"90"}})
	if th := c.Settings().Thresholds; th.MemWarn != 85 {
		t.Fatal("invalid thresholds saved")
	}
	_, body = cl.do("GET", "/notifications", nil)
	if !strings.Contains(body, "Everything") || !strings.Contains(body, "Hook") || strings.Contains(body, "ZgotmplZ") {
		t.Fatal("notifications page does not list target and rule")
	}
	cl.do("POST", "/notifications/rules/"+rules[0].ID+"/delete", url.Values{})
	cl.do("POST", "/notifications/targets/"+ts[0].ID+"/delete", url.Values{})
	if ts, _ := c.Targets(); len(ts) != 0 {
		t.Fatal("target not deleted")
	}
}

func TestSyslogPages(t *testing.T) {
	cl, c, _ := setup(t)
	login(t, cl, c)
	c.SaveSyslog([]syslog.Message{{Received: time.Now(), Source: "192.0.2.1", Severity: 3, Facility: 4, App: "sshd", Msg: "<script>alert(1)</script> failed"}})
	_, body := cl.do("GET", "/syslog", nil)
	if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt; failed") || strings.Contains(body, "<script>alert") {
		t.Fatal("syslog page does not escape messages")
	}
	resp, body := cl.do("GET", "/syslog/rows?sev=7&after=0", nil)
	if resp.Header.Get("X-Newest") == "" || !strings.Contains(body, "&lt;script&gt;") {
		t.Fatalf("rows fragment: %q", body)
	}
	resp, body = cl.do("GET", "/syslog/rows?sev=7&after="+resp.Header.Get("X-Newest"), nil)
	if strings.TrimSpace(body) != "" {
		t.Fatalf("no new rows expected: %q", body)
	}
}

func TestTerminal(t *testing.T) {
	cl, c, s := setup(t)
	login(t, cl, c)
	srv := testutil.NewSSHServer(t)
	srv.Authorize(c.SSHPublicKey())
	host, portS, _ := net.SplitHostPort(srv.Addr)
	port, _ := strconv.Atoi(portS)
	sys, err := c.CreateSystem(core.SystemActor, core.SystemInput{Name: "box", Address: host, Port: port, Username: "catherium",
		AuthMethod: core.AuthCatheriumKey, Enabled: true, SSHEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	key, err := s.Pool.FetchHostKey(ctx, sys)
	if err != nil {
		t.Fatal(err)
	}
	c.SetPendingHostKey(core.SystemActor, sys.ID, key)
	sys, _ = c.System(sys.ID)
	c.TrustHostKey(core.SystemActor, sys.ID, sys.PendingKeyFingerprint())

	if _, body := cl.do("GET", "/systems/"+sys.ID+"/terminal", nil); !strings.Contains(body, "Open terminal") {
		t.Fatal("terminal form")
	}
	resp, body := cl.do("POST", "/systems/"+sys.ID+"/terminal", url.Values{"mode": {"stored"}})
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "style-src 'self' 'unsafe-inline'") {
		t.Fatal("terminal page CSP")
	}
	m := regexp.MustCompile(`data-ticket="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no ticket: %s", body)
	}
	wsURL := "wss" + strings.TrimPrefix(cl.base, "https") + "/systems/" + sys.ID + "/terminal/ws?t=" + url.QueryEscape(m[1])
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(dctx, wsURL, &websocket.DialOptions{HTTPClient: cl.hc})
	if err != nil {
		t.Fatal(err)
	}
	conn.Write(dctx, websocket.MessageText, []byte(`{"cols":120,"rows":40}`))
	conn.Write(dctx, websocket.MessageBinary, []byte("echo hello-$((40+2))\nexit\n"))
	var out strings.Builder
	for !strings.Contains(out.String(), "hello-42") {
		_, data, err := conn.Read(dctx)
		if err != nil {
			t.Fatalf("read: %v (got %q)", err, out.String())
		}
		out.Write(data)
	}
	conn.CloseNow()
	// The ticket is single use.
	if _, _, err := websocket.Dial(dctx, wsURL, &websocket.DialOptions{HTTPClient: cl.hc}); err == nil {
		t.Fatal("ticket reused")
	}
	// A cross-site page cannot open the socket even with a ticket.
	_, body = cl.do("POST", "/systems/"+sys.ID+"/terminal", url.Values{"mode": {"stored"}})
	m = regexp.MustCompile(`data-ticket="([^"]+)"`).FindStringSubmatch(body)
	h := http.Header{"Origin": {"https://evil.example"}}
	if _, _, err := websocket.Dial(dctx, "wss"+strings.TrimPrefix(cl.base, "https")+"/systems/"+sys.ID+"/terminal/ws?t="+url.QueryEscape(m[1]),
		&websocket.DialOptions{HTTPClient: cl.hc, HTTPHeader: h}); err == nil {
		t.Fatal("cross-origin WebSocket accepted")
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if l, _ := c.AuditList("terminal.close", 5, 0); len(l) > 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("terminal.close not audited")
}

func TestTools(t *testing.T) {
	cl, c, _ := setup(t)
	login(t, cl, c)
	if _, body := cl.do("GET", "/tools", nil); !strings.Contains(body, "Network tools") {
		t.Fatal("tools page")
	}
	_, body := cl.do("POST", "/tools", url.Values{"tool": {"dns"}, "from": {"catherium"}, "target": {"localhost"}})
	if !strings.Contains(body, "tool-output") {
		t.Fatalf("dns run: %s", body)
	}
	resp, body := cl.do("POST", "/tools", url.Values{"tool": {"ping"}, "from": {"catherium"}, "target": {"localhost"}})
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "managed system") {
		t.Fatal("ping from Catherium accepted")
	}
	if l, _ := c.AuditList("tool.run", 5, 0); len(l) != 1 {
		t.Fatalf("audit: %d", len(l))
	}
}

func TestUpdatesAndJobs(t *testing.T) {
	cl, c, srv := setup(t)
	login(t, cl, c)
	sys, err := c.CreateSystem(core.SystemActor, core.SystemInput{Name: "deb-01", Address: "192.0.2.10", Port: 22, Username: "catherium", AuthMethod: core.AuthCatheriumKey, Enabled: true, SSHEnabled: true, Tags: "lab"})
	if err != nil {
		t.Fatal(err)
	}
	c.SaveUpdateReport(sys.ID, pkgmgr.Report{Version: 1, Manager: "apt", Packages: []pkgmgr.Package{{Name: "openssl", Current: "3.0.1", New: "3.0.2", Security: true}, {Name: "tzdata", New: "2026f"}}, Reboot: true}, time.Now())
	for path, want := range map[string]string{
		"/updates": "1 security", "/updates/" + sys.ID: "openssl", "/systems/" + sys.ID: "reboot required",
		"/jobs": "No saved jobs", "/jobs/new?kind=command": "sh -c", "/jobs/new?kind=transfer": "Relay through Catherium",
		"/jobs/new?kind=update": "Only security updates", "/jobs/new?kind=reboot": "shutdown -r +1",
	} {
		resp, body := cl.do("GET", path, nil)
		if !strings.Contains(body, want) || resp.StatusCode != 200 {
			t.Errorf("%s (%d): %q missing", path, resp.StatusCode, want)
		}
		if strings.Contains(body, "ZgotmplZ") {
			t.Errorf("%s: template problem", path)
		}
	}
	if _, body := cl.do("GET", "/updates", nil); !strings.Contains(body, "/usr/local/sbin/catherium-pkg") || !strings.Contains(body, "visudo") {
		t.Error("enable command missing")
	}

	// Save a command job (the fresh login counts as recent confirmation).
	form := url.Values{"kind": {"command"}, "name": {"disk usage"}, "command": {"df -h /"}, "systems": {sys.ID}, "timeout": {"5"},
		"when": {"schedule"}, "schedule": {"30 3 * * *"}, "enabled": {"on"}, "action": {"save"}}
	resp, body := cl.do("POST", "/jobs", form)
	if !strings.HasPrefix(resp.Request.URL.Path, "/jobs/") || !strings.Contains(body, "Job saved") {
		t.Fatalf("save job: %s %s", resp.Request.URL, body)
	}
	list, _ := c.Jobs()
	if len(list) != 1 || list[0].Schedule != "30 3 * * *" || list[0].NextRun.IsZero() || list[0].Timeout != 5*time.Minute {
		t.Fatalf("jobs: %+v", list)
	}
	// Run it: the host key is not confirmed, so the system is skipped.
	resp, body = cl.do("POST", "/jobs/"+list[0].ID+"/run", url.Values{})
	if !strings.HasPrefix(resp.Request.URL.Path, "/jobs/runs/") {
		t.Fatalf("run: %s", resp.Request.URL)
	}
	srv.Jobs.Wait()
	_, body = cl.do("GET", resp.Request.URL.Path, nil)
	if !strings.Contains(body, "skipped") || !strings.Contains(body, "host key is not confirmed") {
		t.Errorf("run page: %s", body)
	}

	// Without a recent confirmation, the form is shown again with the input.
	srv.sessions.mu.Lock()
	for _, x := range srv.sessions.m {
		x.ReauthAt = time.Now().Add(-time.Hour)
	}
	srv.sessions.mu.Unlock()
	form.Set("name", "second")
	form.Set("command", "echo keep-me")
	resp, body = cl.do("POST", "/jobs", form)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "echo keep-me") || !strings.Contains(body, "Confirm identity") {
		t.Fatalf("step-up: %d", resp.StatusCode)
	}
	if list, _ := c.Jobs(); len(list) != 1 {
		t.Fatal("job saved without confirmation")
	}
	// Update jobs need no step-up.
	resp, _ = cl.do("POST", "/jobs", url.Values{"kind": {"update"}, "name": {"nightly"}, "all": {"on"}, "timeout": {"60"}, "when": {"manual"}, "action": {"save"}})
	if list, _ := c.Jobs(); len(list) != 2 {
		t.Fatalf("update job not saved: %d", resp.StatusCode)
	}
}
