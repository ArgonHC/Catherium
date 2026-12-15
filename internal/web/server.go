// Package web serves Catherium's HTTPS user interface.
package web

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ArgonHC/Catherium/internal/auth"
	"github.com/ArgonHC/Catherium/internal/backup"
	"github.com/ArgonHC/Catherium/internal/buildinfo"
	"github.com/ArgonHC/Catherium/internal/certacme"
	"github.com/ArgonHC/Catherium/internal/collect"
	"github.com/ArgonHC/Catherium/internal/config"
	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/jobs"
	"github.com/ArgonHC/Catherium/internal/keystore"
	"github.com/ArgonHC/Catherium/internal/monitor"
	"github.com/ArgonHC/Catherium/internal/selfupdate"
	"github.com/ArgonHC/Catherium/internal/sshx"
	"github.com/ArgonHC/Catherium/internal/syslog"
	"github.com/ArgonHC/Catherium/internal/tlscert"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Server is the web interface.
type Server struct {
	Core      *core.Core
	Cfg       *config.Config
	Log       *slog.Logger
	Pool      *sshx.Pool
	Collector *collect.Collector
	TLS       *tlscert.Manager
	Updates   *selfupdate.Checker
	Monitor   *monitor.Monitor
	Syslog    *syslog.Server
	Jobs      *jobs.Runner
	Backups   *backup.Scheduler
	ACME      *certacme.Manager

	sessions   *sessionStore
	term       terminals
	loginLimit *auth.Limiter
	postLimit  *auth.Limiter
	apiFail    *auth.Limiter
	apiLimit   *auth.Limiter
	pages      map[string]*template.Template
	baseHost   string
	proxies    []*net.IPNet
}

// New builds the server.
func New(c *core.Core, cfg *config.Config, log *slog.Logger) (*Server, error) {
	s := &Server{Core: c, Cfg: cfg, Log: log,
		sessions:   newSessionStore(cfg.Session.IdleMinutes, cfg.Session.MaxHours),
		loginLimit: auth.NewLimiter(10, 15*time.Minute),
		postLimit:  auth.NewLimiter(300, 5*time.Minute),
		apiFail:    auth.NewLimiter(20, 15*time.Minute),
		apiLimit:   auth.NewLimiter(600, time.Minute)}
	if u, err := url.Parse(cfg.Server.BaseURL); err == nil {
		s.baseHost = u.Host
	}
	for _, p := range cfg.Server.TrustedProxies {
		if !strings.Contains(p, "/") {
			if strings.Contains(p, ":") {
				p += "/128"
			} else {
				p += "/32"
			}
		}
		if _, n, err := net.ParseCIDR(p); err == nil {
			s.proxies = append(s.proxies, n)
		}
	}
	if err := s.loadTemplates(); err != nil {
		return nil, err
	}
	return s, nil
}

var funcs = template.FuncMap{
	"datetime": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.Local().Format("2006-01-02 15:04")
	},
	"ago":   ago,
	"bytes": humanBytes,
	"rate": func(p *float64) string {
		if p == nil {
			return "—"
		}
		return humanBytes(int64(*p)) + "/s"
	},
	"pct": func(v float64) string { return fmt.Sprintf("%.0f %%", v) },
	"pctp": func(p *float64) string {
		if p == nil {
			return "—"
		}
		return fmt.Sprintf("%.0f %%", *p)
	},
	"num":      func(p *float64) float64 { return deref(p) },
	"uptime":   humanUptime,
	"offset":   humanOffset,
	"offClass": offsetClass,
	"barClass": func(v float64) string {
		switch {
		case v >= 90:
			return "bad"
		case v >= 75:
			return "warn"
		}
		return "ok"
	},
	"fmtf": func(v float64) string { return fmt.Sprintf("%.2f", v) },
	"health": func(st string) string {
		switch st {
		case "ok":
			return "ok"
		case "warning":
			return "warn"
		case "critical":
			return "bad"
		case "info":
			return "info"
		}
		return "neutral"
	},
	"sevclass": sevClass,
	"dict": func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			if k, ok := kv[i].(string); ok {
				m[k] = kv[i+1]
			}
		}
		return m
	},
	"add":       func(a, b int) int { return a + b },
	"sub":       func(a, b int) int { return a - b },
	"join":      strings.Join,
	"lower":     strings.ToLower,
	"kindTitle": core.KindTitle,
	"runClass": func(st string) string {
		switch st {
		case core.RunOK:
			return "ok"
		case core.RunFailed, core.RunInterrupted:
			return "bad"
		case core.RunPartial, core.RunCanceled:
			return "warn"
		case core.RunRunning, core.RunPending:
			return "info"
		}
		return "neutral"
	},
	"dur": func(d time.Duration) string {
		switch {
		case d <= 0:
			return "—"
		case d < time.Second:
			return "< 1s"
		}
		return d.Round(time.Second).String()
	},
	"fsPct": func(f core.FS) float64 {
		if f.Size == 0 {
			return 0
		}
		return float64(f.Used) * 100 / float64(f.Size)
	},
}

func deref(p *float64) float64 {
	if p == nil {
		return 0
	}
	return *p
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func humanUptime(sec int64) string {
	if sec <= 0 {
		return "—"
	}
	d := sec / 86400
	h := (sec % 86400) / 3600
	m := (sec % 3600) / 60
	switch {
	case d > 0:
		return fmt.Sprintf("%dd %dh", d, h)
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	}
	return fmt.Sprintf("%dm", m)
}

func humanOffset(p *float64) string {
	if p == nil {
		return "—"
	}
	v := *p
	switch a := math.Abs(v); {
	case a < 1:
		return fmt.Sprintf("%+.0f ms", v*1000)
	case a < 120:
		return fmt.Sprintf("%+.1f s", v)
	}
	return fmt.Sprintf("%+.0f min", v/60)
}

func offsetClass(p *float64) string {
	if p == nil {
		return "neutral"
	}
	switch a := math.Abs(*p); {
	case a >= 5:
		return "bad"
	case a >= 1:
		return "warn"
	}
	return "ok"
}

func (s *Server) loadTemplates() error {
	base, err := template.New("base").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/partial_*.html")
	if err != nil {
		return err
	}
	s.pages = map[string]*template.Template{}
	entries, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := strings.TrimSuffix(strings.TrimPrefix(e, "templates/"), ".html")
		if name == "layout" || strings.HasPrefix(name, "partial_") {
			continue
		}
		t, err := template.Must(base.Clone()).ParseFS(templateFS, e)
		if err != nil {
			return fmt.Errorf("template %s: %w", name, err)
		}
		s.pages[name] = t
	}
	return nil
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheStatic(http.FileServerFS(static))))
	mux.HandleFunc("GET /healthz", s.healthz)

	mux.Handle("GET /api/v1/status", s.api(core.ScopeRead, s.apiStatus))
	mux.Handle("GET /api/v1/systems", s.api(core.ScopeRead, s.apiSystems))
	mux.Handle("GET /api/v1/systems/{id}", s.api(core.ScopeRead, s.apiSystem))
	mux.Handle("GET /api/v1/alerts", s.api(core.ScopeRead, s.apiAlerts))
	mux.Handle("GET /api/v1/jobs", s.api(core.ScopeRead, s.apiJobs))
	mux.Handle("POST /api/v1/jobs/{id}/run", s.api(core.ScopeRun, s.apiJobRun))
	mux.Handle("GET /api/v1/runs/{id}", s.api(core.ScopeRead, s.apiRun))
	mux.HandleFunc("/api/", s.apiNotFound)

	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.loginPost)
	mux.HandleFunc("GET /login/mfa", s.mfaPage)
	mux.HandleFunc("POST /login/mfa", s.mfaPost)
	mux.HandleFunc("POST /login/passkey/options", s.passkeyLoginOptions)
	mux.HandleFunc("POST /login/passkey", s.passkeyLogin)
	mux.HandleFunc("POST /logout", s.logout)

	a, ai := s.authed, s.authedIncomplete
	mux.Handle("GET /account/totp", ai(s.totpPage))
	mux.Handle("POST /account/totp", ai(s.totpPost))
	mux.Handle("GET /account/password", ai(s.passwordPage))
	mux.Handle("POST /account/password", ai(s.passwordPost))
	mux.Handle("GET /account/recovery-codes", ai(s.recoveryCodesPage))
	mux.Handle("GET /account", a(s.accountPage))
	mux.Handle("POST /account/recovery-codes", a(s.recoveryCodesPost))
	mux.Handle("POST /account/sessions/revoke", a(s.sessionsRevoke))
	mux.Handle("GET /reauth", a(s.reauthPage))
	mux.Handle("POST /reauth", a(s.reauthPost))
	mux.Handle("POST /reauth/passkey/options", a(s.passkeyReauthOptions))
	mux.Handle("POST /reauth/passkey", a(s.passkeyReauth))
	mux.Handle("POST /account/passkeys/options", a(s.passkeyRegisterOptions))
	mux.Handle("POST /account/passkeys", a(s.passkeyRegister))
	mux.Handle("POST /account/passkeys/{id}/{action}", a(s.passkeyAction))
	mux.Handle("POST /account/api-tokens", a(s.apiTokenCreate))
	mux.Handle("POST /account/api-tokens/{id}/delete", a(s.apiTokenDelete))

	mux.Handle("GET /{$}", a(s.dashboard))
	mux.Handle("GET /events", a(s.events))
	mux.Handle("GET /unseal", a(s.unsealPage))
	mux.Handle("POST /unseal", a(s.unsealPost))
	mux.Handle("POST /seal", a(s.sealPost))

	mux.Handle("GET /systems/new", a(s.systemNew))
	mux.Handle("POST /systems", a(s.systemCreate))
	mux.Handle("GET /systems/{id}", a(s.systemDetail))
	mux.Handle("GET /systems/{id}/edit", a(s.systemEdit))
	mux.Handle("POST /systems/{id}/edit", a(s.systemUpdate))
	mux.Handle("POST /systems/{id}/delete", a(s.systemDelete))
	mux.Handle("GET /systems/{id}/setup", a(s.systemSetup))
	mux.Handle("POST /systems/{id}/hostkey/fetch", a(s.hostKeyFetch))
	mux.Handle("POST /systems/{id}/hostkey/trust", a(s.hostKeyTrust))
	mux.Handle("POST /systems/{id}/refresh", a(s.systemRefresh))
	mux.Handle("GET /systems/{id}/terminal", a(s.terminalPage))
	mux.Handle("POST /systems/{id}/terminal", a(s.terminalStart))
	mux.Handle("GET /systems/{id}/terminal/ws", a(s.terminalSocket))

	mux.Handle("GET /updates", a(s.updatesPage))
	mux.Handle("GET /updates/{id}", a(s.updatesSystem))
	mux.Handle("POST /updates/check", a(s.updatesCheck))
	mux.Handle("POST /updates/install", a(s.updatesInstall))
	mux.Handle("POST /updates/reboot", a(s.updatesReboot))
	mux.Handle("GET /jobs", a(s.jobsPage))
	mux.Handle("GET /jobs/new", a(s.jobNew))
	mux.Handle("POST /jobs", a(s.jobCreate))
	mux.Handle("GET /jobs/{id}", a(s.jobEdit))
	mux.Handle("POST /jobs/{id}/edit", a(s.jobUpdate))
	mux.Handle("POST /jobs/{id}/delete", a(s.jobDelete))
	mux.Handle("POST /jobs/{id}/run", a(s.jobRun))
	mux.Handle("GET /jobs/runs/{id}", a(s.runPage))
	mux.Handle("POST /jobs/runs/{id}/cancel", a(s.runCancel))
	mux.Handle("GET /systems/{id}/files", a(s.filesPage))
	mux.Handle("GET /systems/{id}/files/download", a(s.filesDownload))
	mux.Handle("GET /systems/{id}/files/view", a(s.filesView))
	mux.Handle("POST /systems/{id}/files/save", a(s.filesSave))
	mux.Handle("POST /systems/{id}/files/upload", a(s.filesUpload))
	mux.Handle("POST /systems/{id}/files/{action}", a(s.filesAction))
	mux.Handle("GET /tools", a(s.toolsPage))
	mux.Handle("POST /tools", a(s.toolsRun))
	mux.Handle("GET /syslog", a(s.syslogPage))
	mux.Handle("GET /syslog/rows", a(s.syslogRows))
	mux.Handle("GET /notifications", a(s.notificationsPage))
	mux.Handle("POST /notifications/thresholds", a(s.thresholdsPost))
	mux.Handle("POST /alerts/{id}/ack", a(s.alertAck))
	mux.Handle("GET /notifications/targets/new", a(s.targetNew))
	mux.Handle("POST /notifications/targets", a(s.targetCreate))
	mux.Handle("GET /notifications/targets/{id}/edit", a(s.targetEdit))
	mux.Handle("POST /notifications/targets/{id}/edit", a(s.targetUpdate))
	mux.Handle("POST /notifications/targets/{id}/delete", a(s.targetDelete))
	mux.Handle("POST /notifications/targets/{id}/test", a(s.targetTest))
	mux.Handle("GET /notifications/rules/new", a(s.ruleNew))
	mux.Handle("POST /notifications/rules", a(s.ruleCreate))
	mux.Handle("GET /notifications/rules/{id}/edit", a(s.ruleEdit))
	mux.Handle("POST /notifications/rules/{id}/edit", a(s.ruleUpdate))
	mux.Handle("POST /notifications/rules/{id}/delete", a(s.ruleDelete))

	mux.Handle("GET /users", a(s.usersPage))
	mux.Handle("POST /users", a(s.userCreate))
	mux.Handle("POST /users/{id}/{action}", a(s.userAction))

	mux.Handle("GET /settings", a(s.settingsPage))
	mux.Handle("POST /settings", a(s.settingsPost))
	mux.Handle("POST /settings/acme", a(s.acmeSettingsPost))
	mux.Handle("POST /settings/acme/run", a(s.acmeRun))
	mux.Handle("POST /settings/backups", a(s.backupSettingsPost))
	mux.Handle("POST /settings/backups/run", a(s.backupRun))
	mux.Handle("GET /settings/backups/{name}", a(s.backupDownload))
	mux.Handle("POST /settings/storage", a(s.storagePost))
	mux.Handle("POST /settings/tls", a(s.tlsUpload))
	mux.Handle("POST /settings/tls/self-signed", a(s.tlsSelfSigned))
	mux.Handle("POST /settings/passphrase", a(s.passphrasePost))
	mux.Handle("POST /settings/update-check", a(s.updateCheckPost))

	mux.Handle("GET /audit", a(s.auditPage))
	mux.Handle("POST /audit/verify", a(s.auditVerify))

	return s.secure(mux)
}

func cacheStatic(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		h.ServeHTTP(w, r)
	})
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	state := "sealed"
	if s.Core.Keys.Unsealed() {
		state = "unsealed"
	}
	fmt.Fprintf(w, `{"status":"ok","state":%q,"version":%q}`, state, buildinfo.Version)
}

// page is the data passed to every template.
type page struct {
	Title    string
	Nav      string
	User     core.User
	CSRF     string
	Flash    string
	FlashErr string
	Sealed   bool
	Version  string
	Update   selfupdate.Status
	Alerts   *alertBadge
	Data     any
}

// alertBadge is the open-alert counter in the navigation.
type alertBadge struct{ Total, Critical int }

func (s *Server) alertBadge() *alertBadge {
	counts, err := s.Core.AlertCounts()
	if err != nil {
		return nil
	}
	var b alertBadge
	for _, bySev := range counts {
		for sev, n := range bySev {
			if sev == core.SevInfo {
				continue
			}
			b.Total += n
			if sev == core.SevCritical {
				b.Critical += n
			}
		}
	}
	if b.Total == 0 {
		return nil
	}
	return &b
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name, title, nav string, data any) {
	t, ok := s.pages[name]
	if !ok {
		http.Error(w, "template missing: "+name, http.StatusInternalServerError)
		return
	}
	p := page{Title: title, Nav: nav, Data: data, Sealed: !s.Core.Keys.Unsealed(), Version: buildinfo.Version}
	if s.Updates != nil {
		p.Update = s.Updates.Status()
	}
	if sess := sessionFrom(r); sess != nil {
		p.CSRF = sess.CSRF
		p.Flash, p.FlashErr = sess.popFlash()
		if sess.UserID != "" && sess.MFADone {
			if u, err := s.Core.User(sess.UserID); err == nil {
				p.User = u
				p.Alerts = s.alertBadge()
			}
		}
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", p); err != nil {
		s.Log.Error("render", "page", name, "err", err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(buf.Bytes())
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, status int, msg string) {
	w.WriteHeader(status)
	s.render(w, r, "error", "Error", "", map[string]any{"Status": status, "Message": msg})
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	s.fail(w, r, http.StatusNotFound, "This page does not exist (any more).")
}

func (s *Server) flash(r *http.Request, msg string, isErr bool) {
	if sess := sessionFrom(r); sess != nil {
		sess.setFlash(msg, isErr)
	}
}

func (s *Server) flashErr(r *http.Request, err error) {
	msg := err.Error()
	if errors.Is(err, keystore.ErrSealed) {
		msg = "Catherium is sealed: unseal it first to use stored credentials."
	}
	s.flash(r, msg, true)
}

func (s *Server) actor(r *http.Request) core.Actor {
	a := core.Actor{Name: "anonymous", IP: s.clientIP(r)}
	if sess := sessionFrom(r); sess != nil && sess.UserID != "" {
		if u, err := s.Core.User(sess.UserID); err == nil {
			a.Name = u.Username
		}
	}
	return a
}

func (s *Server) currentUser(r *http.Request) (core.User, bool) {
	sess := sessionFrom(r)
	if sess == nil || sess.UserID == "" {
		return core.User{}, false
	}
	u, err := s.Core.User(sess.UserID)
	return u, err == nil
}

// GC drops expired sessions and rate-limit buckets.
func (s *Server) GC() {
	s.sessions.GC()
	s.loginLimit.GC()
	s.postLimit.GC()
	s.apiFail.GC()
	s.apiLimit.GC()
}
