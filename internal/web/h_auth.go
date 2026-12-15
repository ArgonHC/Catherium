package web

import (
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ArgonHC/Catherium/internal/auth"
	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/qr"
)

func safeNext(v string) string {
	if u, err := url.Parse(v); err == nil && u.Host == "" && u.Scheme == "" && isLocalPath(u.Path) && !strings.HasPrefix(u.Path, "/login") {
		return u.RequestURI()
	}
	return "/"
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if sess := sessionFrom(r); sess != nil && sess.MFADone {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	// A login form needs a CSRF token, so anonymous visitors get a session too.
	sess := sessionFrom(r)
	if sess == nil {
		sess = s.sessions.create(w, r, nil, s.clientIP(r))
		r = withSession(r, sess)
	}
	s.render(w, r, "login", "Sign in", "", map[string]any{"Next": safeNext(r.URL.Query().Get("next"))})
}

func (s *Server) loginPost(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	username := strings.TrimSpace(r.PostFormValue("username"))
	next := safeNext(r.PostFormValue("next"))
	if !s.loginLimit.Allow("ip|"+ip) || !s.loginLimit.Allow("user|"+strings.ToLower(username)) {
		s.flash(r, "Too many sign-in attempts. Wait 15 minutes and try again.", true)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	u, err := s.Core.CheckPassword(s.actor(r), username, r.PostFormValue("password"))
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/login?next="+url.QueryEscape(next), http.StatusSeeOther)
		return
	}
	sess := s.sessions.create(w, r, sessionFrom(r), ip)
	sess.UserID = u.ID
	if u.TOTPEnabled {
		http.Redirect(w, r, "/login/mfa?next="+url.QueryEscape(next), http.StatusSeeOther)
		return
	}
	s.Core.MarkLogin(s.actor(withSession(r, sess)), u)
	sess.setFlash("Set up two-factor authentication to finish signing in.", false)
	http.Redirect(w, r, "/account/totp", http.StatusSeeOther)
}

func (s *Server) mfaPage(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if sess == nil || sess.UserID == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if sess.MFADone {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, r, "mfa", "Two-factor authentication", "", map[string]any{"Next": safeNext(r.URL.Query().Get("next"))})
}

func (s *Server) mfaPost(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if sess == nil || sess.UserID == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	next := safeNext(r.PostFormValue("next"))
	if !s.loginLimit.Allow("mfa|" + sess.UserID) {
		s.sessions.destroy(w, sess)
		s.flash(r, "Too many attempts. Sign in again in 15 minutes.", true)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	u, _ := s.Core.User(sess.UserID)
	actor := s.actor(r)
	actor.Name = u.Username
	if err := s.Core.CheckSecondFactor(actor, sess.UserID, r.PostFormValue("code")); err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/login/mfa?next="+url.QueryEscape(next), http.StatusSeeOther)
		return
	}
	// Rotate the session token once the login is complete.
	ns := s.sessions.create(w, r, sess, s.clientIP(r))
	ns.UserID, ns.MFADone, ns.ReauthAt = sess.UserID, true, time.Now()
	s.loginLimit.Reset("mfa|" + sess.UserID)
	if u.RecoveryCodesLeft() <= 2 {
		ns.setFlash("You have only a few recovery codes left: create new ones under Account.", true)
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if sess := sessionFrom(r); sess != nil && sess.UserID != "" {
		s.Core.Audit(s.actor(r), "logout", "", "", nil)
	}
	s.sessions.destroy(w, sessionFrom(r))
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --- TOTP enrolment ----------------------------------------------------------

func (s *Server) totpPage(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	u, _ := s.currentUser(r)
	if u.TOTPEnabled && !sess.MFADone {
		http.Redirect(w, r, "/login/mfa", http.StatusSeeOther)
		return
	}
	if u.TOTPEnabled {
		s.flash(r, "Two-factor authentication is already set up. An admin can reset it under Users.", false)
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	sess.mu.Lock()
	if sess.totpSecret == "" || time.Now().After(sess.totpExpires) {
		sess.totpSecret, sess.totpExpires = auth.NewTOTPSecret(), time.Now().Add(15*time.Minute)
	}
	secret := sess.totpSecret
	sess.mu.Unlock()
	uri := auth.TOTPURI("Catherium", u.Username+"@"+s.Cfg.Host(), secret)
	var grouped []string
	for i := 0; i < len(secret); i += 4 {
		grouped = append(grouped, secret[i:min(i+4, len(secret))])
	}
	s.render(w, r, "totp", "Set up two-factor authentication", "account", map[string]any{
		"QR": template.HTML(qr.SVGString(uri, 4)), "Secret": strings.Join(grouped, " "), "Username": u.Username,
	})
}

func (s *Server) totpPost(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	u, _ := s.currentUser(r)
	if u.TOTPEnabled {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	sess.mu.Lock()
	secret, expires := sess.totpSecret, sess.totpExpires
	sess.mu.Unlock()
	if secret == "" || time.Now().After(expires) {
		s.flash(r, "The setup expired. Scan the new QR code.", true)
		http.Redirect(w, r, "/account/totp", http.StatusSeeOther)
		return
	}
	if !s.loginLimit.Allow("totp-enrol|" + u.ID) {
		s.flash(r, "Too many attempts. Wait 15 minutes.", true)
		http.Redirect(w, r, "/account/totp", http.StatusSeeOther)
		return
	}
	codes, err := s.Core.EnableTOTP(s.actor(r), u.ID, secret, r.PostFormValue("code"))
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/account/totp", http.StatusSeeOther)
		return
	}
	ns := s.sessions.create(w, r, sess, s.clientIP(r))
	ns.UserID, ns.MFADone, ns.ReauthAt, ns.codes = u.ID, true, time.Now(), codes
	http.Redirect(w, r, "/account/recovery-codes", http.StatusSeeOther)
}

func (s *Server) recoveryCodesPage(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	sess.mu.Lock()
	codes := sess.codes
	sess.codes = nil
	sess.mu.Unlock()
	if len(codes) == 0 {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	u, _ := s.currentUser(r)
	next := "/"
	if u.MustChangePassword {
		next = "/account/password"
	}
	s.render(w, r, "recovery", "Recovery codes", "account", map[string]any{"Codes": codes, "Next": next})
}

func (s *Server) recoveryCodesPost(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	u, _ := s.currentUser(r)
	codes, err := s.Core.RegenerateRecoveryCodes(s.actor(r), u.ID)
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	sess := sessionFrom(r)
	sess.mu.Lock()
	sess.codes = codes
	sess.mu.Unlock()
	http.Redirect(w, r, "/account/recovery-codes", http.StatusSeeOther)
}

// --- password ----------------------------------------------------------------

func (s *Server) passwordPage(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if !sess.MFADone {
		http.Redirect(w, r, "/account/totp", http.StatusSeeOther)
		return
	}
	u, _ := s.currentUser(r)
	s.render(w, r, "password", "Change password", "account", map[string]any{"Forced": u.MustChangePassword})
}

func (s *Server) passwordPost(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if !sess.MFADone {
		http.Redirect(w, r, "/account/totp", http.StatusSeeOther)
		return
	}
	u, _ := s.currentUser(r)
	if r.PostFormValue("new") != r.PostFormValue("repeat") {
		s.flash(r, "The new passwords do not match.", true)
		http.Redirect(w, r, "/account/password", http.StatusSeeOther)
		return
	}
	if err := s.Core.ChangePassword(s.actor(r), u.ID, r.PostFormValue("current"), r.PostFormValue("new")); err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/account/password", http.StatusSeeOther)
		return
	}
	s.sessions.dropUser(u.ID, sess)
	s.flash(r, "Password changed. Other sessions of your account were signed out.", false)
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// --- account -----------------------------------------------------------------

type sessionView struct {
	Current  bool
	IP       string
	Agent    string
	Created  time.Time
	LastSeen time.Time
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request) {
	u, _ := s.currentUser(r)
	cur := sessionFrom(r)
	var list []sessionView
	for _, x := range s.sessions.list(u.ID) {
		list = append(list, sessionView{Current: x == cur, IP: x.IP, Agent: x.Agent, Created: x.Created, LastSeen: x.LastSeen})
	}
	keys, _ := s.Core.Passkeys(u.ID)
	tokens, _ := s.Core.APITokens(u.ID)
	cur.mu.Lock()
	newToken := cur.newToken
	cur.newToken = ""
	cur.mu.Unlock()
	s.render(w, r, "account", "Account", "account", map[string]any{"U": u, "Sessions": list, "Passkeys": keys, "RPID": s.Cfg.Host(),
		"Tokens": tokens, "NewToken": newToken, "Scopes": core.APIScopes, "BaseURL": strings.TrimRight(s.Cfg.Server.BaseURL, "/")})
}

func (s *Server) apiTokenCreate(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	u, _ := s.currentUser(r)
	days, _ := strconv.Atoi(r.PostFormValue("days"))
	_, full, err := s.Core.CreateAPIToken(s.actor(r), u.ID, r.PostFormValue("name"), r.PostFormValue("scope"), days)
	if err != nil {
		s.flashErr(r, err)
	} else {
		sess := sessionFrom(r)
		sess.mu.Lock()
		sess.newToken = full
		sess.mu.Unlock()
	}
	http.Redirect(w, r, "/account#api", http.StatusSeeOther)
}

func (s *Server) apiTokenDelete(w http.ResponseWriter, r *http.Request) {
	u, _ := s.currentUser(r)
	if err := s.Core.DeleteAPIToken(s.actor(r), u.ID, r.PathValue("id")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "API token revoked.", false)
	}
	http.Redirect(w, r, "/account#api", http.StatusSeeOther)
}

func (s *Server) sessionsRevoke(w http.ResponseWriter, r *http.Request) {
	u, _ := s.currentUser(r)
	s.sessions.dropUser(u.ID, sessionFrom(r))
	s.Core.Audit(s.actor(r), "sessions.revoke", u.Username, "all other sessions", nil)
	s.flash(r, "All other sessions were signed out.", false)
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// --- step-up re-authentication ------------------------------------------------

func (s *Server) reauthPage(w http.ResponseWriter, r *http.Request) {
	u, _ := s.currentUser(r)
	keys, _ := s.Core.Passkeys(u.ID)
	s.render(w, r, "reauth", "Confirm it's you", "", map[string]any{"Next": safeNext(r.URL.Query().Get("next")), "HasPasskeys": len(keys) > 0})
}

func (s *Server) reauthPost(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	next := safeNext(r.PostFormValue("next"))
	u, _ := s.currentUser(r)
	if !s.loginLimit.Allow("reauth|" + u.ID) {
		s.sessions.destroy(w, sess)
		s.flash(r, "Too many attempts: you were signed out.", true)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !s.Core.VerifyPassword(u.ID, r.PostFormValue("password")) {
		s.Core.Audit(s.actor(r), "reauth", u.Username, "", errWrongPassword)
		s.flash(r, "Wrong password.", true)
		http.Redirect(w, r, "/reauth?next="+url.QueryEscape(next), http.StatusSeeOther)
		return
	}
	if err := s.Core.CheckSecondFactor(s.actor(r), u.ID, r.PostFormValue("code")); err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/reauth?next="+url.QueryEscape(next), http.StatusSeeOther)
		return
	}
	sess.mu.Lock()
	sess.ReauthAt = time.Now()
	sess.mu.Unlock()
	s.loginLimit.Reset("reauth|" + u.ID)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

type stringError string

func (e stringError) Error() string { return string(e) }

const errWrongPassword = stringError("wrong password")
