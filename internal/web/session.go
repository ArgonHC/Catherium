package web

import (
	"context"
	"crypto/subtle"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/Catherium/internal/auth"
)

const cookieName = "__Host-catherium"

// session is server-side state; the cookie only carries a random token whose
// SHA-256 is the map key. Sessions live in memory: a restart signs everyone
// out (and Catherium is sealed after a restart anyway).
type session struct {
	mu       sync.Mutex
	key      string
	UserID   string
	MFADone  bool
	Created  time.Time
	LastSeen time.Time
	ReauthAt time.Time
	CSRF     string
	IP       string
	Agent    string
	flash    string
	flashErr bool
	// pending TOTP enrolment secret (never stored before it is verified)
	totpSecret  string
	totpExpires time.Time
	// recovery codes to show once after enrolment
	codes []string
	// API token to show once after creation
	newToken string
	// pending WebAuthn ceremony (single use)
	waChallenge []byte
	waPurpose   string
	waExpires   time.Time
}

func (s *session) setFlash(msg string, isErr bool) {
	s.mu.Lock()
	s.flash, s.flashErr = msg, isErr
	s.mu.Unlock()
}

func (s *session) popFlash() (ok, bad string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, isErr := s.flash, s.flashErr
	s.flash = ""
	if isErr {
		return "", m
	}
	return m, ""
}

type sessionStore struct {
	mu   sync.Mutex
	m    map[string]*session
	idle time.Duration
	max  time.Duration
}

func newSessionStore(idleMin, maxHours int) *sessionStore {
	return &sessionStore{m: map[string]*session{}, idle: time.Duration(idleMin) * time.Minute, max: time.Duration(maxHours) * time.Hour}
}

func (st *sessionStore) get(r *http.Request, touch bool) *session {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" || len(c.Value) > 128 {
		return nil
	}
	key := auth.TokenHash(c.Value)
	st.mu.Lock()
	defer st.mu.Unlock()
	s := st.m[key]
	if s == nil {
		return nil
	}
	now := time.Now()
	if now.Sub(s.LastSeen) > st.idle || now.Sub(s.Created) > st.max {
		delete(st.m, key)
		return nil
	}
	if touch {
		s.LastSeen = now
	}
	return s
}

// create starts a new session (rotating any old one) and sets the cookie.
func (st *sessionStore) create(w http.ResponseWriter, r *http.Request, old *session, ip string) *session {
	tok := auth.RandomToken(32)
	s := &session{key: auth.TokenHash(tok), Created: time.Now(), LastSeen: time.Now(), CSRF: auth.RandomToken(24), IP: ip, Agent: r.UserAgent()}
	st.mu.Lock()
	if old != nil {
		delete(st.m, old.key)
	}
	if len(st.m) > 10_000 {
		st.gcLocked()
	}
	st.m[s.key] = s
	st.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return s
}

func (st *sessionStore) destroy(w http.ResponseWriter, s *session) {
	if s != nil {
		st.mu.Lock()
		delete(st.m, s.key)
		st.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

// dropUser ends all sessions of a user, optionally except one.
func (st *sessionStore) dropUser(userID string, except *session) {
	st.mu.Lock()
	for k, s := range st.m {
		if s.UserID == userID && s != except {
			delete(st.m, k)
		}
	}
	st.mu.Unlock()
}

// list returns the sessions of a user.
func (st *sessionStore) list(userID string) []*session {
	st.mu.Lock()
	defer st.mu.Unlock()
	var out []*session
	for _, s := range st.m {
		if s.UserID == userID && s.MFADone {
			out = append(out, s)
		}
	}
	return out
}

func (st *sessionStore) gcLocked() {
	now := time.Now()
	for k, s := range st.m {
		if now.Sub(s.LastSeen) > st.idle || now.Sub(s.Created) > st.max {
			delete(st.m, k)
		}
	}
}

// GC removes expired sessions.
func (st *sessionStore) GC() {
	st.mu.Lock()
	st.gcLocked()
	st.mu.Unlock()
}

type ctxKey struct{}

func sessionFrom(r *http.Request) *session {
	s, _ := r.Context().Value(ctxKey{}).(*session)
	return s
}

func withSession(r *http.Request, s *session) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), ctxKey{}, s))
}

// CSP: no inline scripts or styles, nothing from other origins.
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// secure adds security headers, loads the session and enforces the CSRF
// token and same-origin checks for every state-changing request.
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-store")
		}
		defer func() {
			if rec := recover(); rec != nil {
				s.Log.Error("panic", "path", r.URL.Path, "err", rec)
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		ip := s.clientIP(r)
		if r.Method == http.MethodPost && !s.postLimit.Allow(ip) {
			http.Error(w, "too many requests, slow down", http.StatusTooManyRequests)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			// Token-authenticated, no cookies: no session and no CSRF.
			h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
			next.ServeHTTP(w, r)
			return
		}
		sess := s.sessions.get(r, r.URL.Path != "/events")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !s.sameOrigin(r) {
				http.Error(w, "cross-origin request blocked", http.StatusForbidden)
				return
			}
			token := ""
			if streamingUpload(r) {
				// File uploads are streamed by their handler (no size limit
				// here, no parsing); the token comes in the URL.
				token = r.URL.Query().Get("csrf")
			} else {
				r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
				if err := r.ParseMultipartForm(1 << 20); err != nil && err != http.ErrNotMultipart {
					http.Error(w, "bad request", http.StatusBadRequest)
					return
				}
				token = r.PostFormValue("csrf")
			}
			if sess == nil || token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(sess.CSRF)) != 1 {
				http.Error(w, "invalid or expired form: reload the page and try again", http.StatusForbidden)
				return
			}
		}
		if sess != nil {
			r = withSession(r, sess)
		}
		next.ServeHTTP(w, r)
	})
}

// sameOrigin implements Fetch-Metadata / Origin based CSRF protection.
func (s *Server) sameOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "":
	default:
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true // non-browser client; the CSRF token still has to match
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return u.Host == r.Host || u.Host == s.baseHost
}

// clientIP returns the peer address, or X-Forwarded-For's last untrusted
// hop when the peer is a configured trusted proxy.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if len(s.proxies) == 0 || !s.trusted(host) {
		return host
	}
	parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		p := strings.TrimSpace(parts[i])
		if net.ParseIP(p) == nil {
			break
		}
		if !s.trusted(p) {
			return p
		}
	}
	return host
}

func (s *Server) trusted(ip string) bool {
	a := net.ParseIP(ip)
	if a == nil {
		return false
	}
	for _, n := range s.proxies {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// authed requires a fully signed-in user (password, TOTP, no pending
// password change).
func (s *Server) authed(h http.HandlerFunc) http.Handler { return s.requireLogin(h, false) }

// authedIncomplete allows users who still have to enrol TOTP or change
// their initial password.
func (s *Server) authedIncomplete(h http.HandlerFunc) http.Handler { return s.requireLogin(h, true) }

func (s *Server) requireLogin(h http.HandlerFunc, allowIncomplete bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := sessionFrom(r)
		if sess == nil || sess.UserID == "" {
			if r.Method == http.MethodGet && r.URL.Path != "/events" {
				http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			} else {
				http.Error(w, "signed out", http.StatusUnauthorized)
			}
			return
		}
		u, err := s.Core.User(sess.UserID)
		if err != nil || u.Disabled {
			s.sessions.destroy(w, sess)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if !sess.MFADone {
			if u.TOTPEnabled {
				http.Redirect(w, r, "/login/mfa", http.StatusSeeOther)
				return
			}
			if !allowIncomplete {
				http.Redirect(w, r, "/account/totp", http.StatusSeeOther)
				return
			}
		}
		if !allowIncomplete && u.MustChangePassword {
			http.Redirect(w, r, "/account/password", http.StatusSeeOther)
			return
		}
		h(w, r)
	})
}

// recentAuth enforces step-up re-authentication (password and TOTP within
// the last five minutes) for sensitive actions. It returns false after
// redirecting to the prompt.
func (s *Server) recentAuth(w http.ResponseWriter, r *http.Request) bool {
	sess := sessionFrom(r)
	if sess != nil && time.Since(sess.ReauthAt) < 5*time.Minute {
		return true
	}
	next := "/"
	if ref, err := url.Parse(r.Referer()); err == nil && ref.Host == r.Host && isLocalPath(ref.Path) {
		next = ref.RequestURI()
	}
	s.flash(r, "Confirm your password and code to continue, then repeat the action.", false)
	http.Redirect(w, r, "/reauth?next="+url.QueryEscape(next), http.StatusSeeOther)
	return false
}

// isLocalPath accepts only absolute paths on this host ("/x", not "//x" or "/\x").
func isLocalPath(p string) bool {
	return strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//") && !strings.HasPrefix(p, `/\`)
}

// alive reports whether s is still a valid session; activity extends it.
func (st *sessionStore) alive(s *session, activity bool) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.m[s.key] != s {
		return false
	}
	now := time.Now()
	if now.Sub(s.LastSeen) > st.idle || now.Sub(s.Created) > st.max {
		delete(st.m, s.key)
		return false
	}
	if activity {
		s.LastSeen = now
	}
	return true
}

// streamingUpload matches POST /systems/{id}/files/upload.
func streamingUpload(r *http.Request) bool {
	p := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	return r.Method == http.MethodPost && len(p) == 4 && p[0] == "systems" && p[2] == "files" && p[3] == "upload"
}
