package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ArgonHC/Catherium/internal/webauthn"
)

// Passkeys (WebAuthn). The browser side is static/passkey.js; every
// ceremony is two form-encoded POSTs (options, then the response), both
// carrying the CSRF token. Challenges live in the server-side session, are
// bound to one purpose and expire after two minutes.

const challengeTTL = 2 * time.Minute

func (s *Server) relyingParty() webauthn.RP {
	origin := strings.TrimRight(s.Cfg.Server.BaseURL, "/")
	if u, err := url.Parse(origin); err == nil && u.Port() == "443" {
		origin = "https://" + u.Hostname()
	}
	return webauthn.RP{ID: s.Cfg.Host(), Origin: origin, Name: "Catherium"}
}

func issueChallenge(sess *session, purpose string) []byte {
	ch := webauthn.NewChallenge()
	sess.mu.Lock()
	sess.waChallenge, sess.waPurpose, sess.waExpires = ch, purpose, time.Now().Add(challengeTTL)
	sess.mu.Unlock()
	return ch
}

// takeChallenge returns the pending challenge for purpose and clears it.
func takeChallenge(sess *session, purpose string) []byte {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	ch, ok := sess.waChallenge, sess.waPurpose == purpose && time.Now().Before(sess.waExpires)
	sess.waChallenge, sess.waPurpose = nil, ""
	if !ok {
		return nil
	}
	return ch
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func b64Field(r *http.Request, name string) []byte {
	b, err := webauthn.B64.DecodeString(r.PostFormValue(name))
	if err != nil {
		return nil
	}
	return b
}

func (s *Server) passkeyIDs(userID string) []string {
	list, _ := s.Core.Passkeys(userID)
	var ids []string
	for _, p := range list {
		ids = append(ids, p.IDString())
	}
	return ids
}

// --- sign-in -------------------------------------------------------------------

func (s *Server) passkeyLoginOptions(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if sess == nil {
		jsonError(w, http.StatusForbidden, "reload the page and try again")
		return
	}
	if !s.loginLimit.Allow("passkey|" + s.clientIP(r)) {
		jsonError(w, http.StatusTooManyRequests, "Too many sign-in attempts. Wait 15 minutes and try again.")
		return
	}
	writeJSON(w, http.StatusOK, webauthn.RequestOptions(s.relyingParty(), issueChallenge(sess, "login"), nil))
}

func (s *Server) passkeyLogin(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if sess == nil {
		jsonError(w, http.StatusForbidden, "reload the page and try again")
		return
	}
	ch := takeChallenge(sess, "login")
	if ch == nil {
		jsonError(w, http.StatusBadRequest, "The sign-in request expired. Try again.")
		return
	}
	u, err := s.Core.PasskeyLogin(s.actor(r), s.relyingParty(), ch, b64Field(r, "id"), b64Field(r, "userHandle"), "",
		b64Field(r, "clientDataJSON"), b64Field(r, "authenticatorData"), b64Field(r, "signature"))
	if err != nil {
		jsonError(w, http.StatusUnauthorized, err.Error())
		return
	}
	ns := s.sessions.create(w, r, sess, s.clientIP(r))
	ns.UserID, ns.MFADone, ns.ReauthAt = u.ID, true, time.Now()
	s.loginLimit.Reset("passkey|" + s.clientIP(r))
	if u.RecoveryCodesLeft() <= 2 && u.TOTPEnabled {
		ns.setFlash("You have only a few recovery codes left: create new ones under Account.", true)
	}
	writeJSON(w, http.StatusOK, map[string]string{"redirect": safeNext(r.PostFormValue("next"))})
}

// --- step-up -------------------------------------------------------------------

func (s *Server) passkeyReauthOptions(w http.ResponseWriter, r *http.Request) {
	u, _ := s.currentUser(r)
	ids := s.passkeyIDs(u.ID)
	if len(ids) == 0 {
		jsonError(w, http.StatusBadRequest, "You have no passkeys yet.")
		return
	}
	writeJSON(w, http.StatusOK, webauthn.RequestOptions(s.relyingParty(), issueChallenge(sessionFrom(r), "reauth"), ids))
}

func (s *Server) passkeyReauth(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	u, _ := s.currentUser(r)
	if !s.loginLimit.Allow("reauth|" + u.ID) {
		s.sessions.destroy(w, sess)
		jsonError(w, http.StatusTooManyRequests, "Too many attempts: you were signed out.")
		return
	}
	ch := takeChallenge(sess, "reauth")
	if ch == nil {
		jsonError(w, http.StatusBadRequest, "The request expired. Try again.")
		return
	}
	if _, err := s.Core.PasskeyLogin(s.actor(r), s.relyingParty(), ch, b64Field(r, "id"), b64Field(r, "userHandle"), u.ID,
		b64Field(r, "clientDataJSON"), b64Field(r, "authenticatorData"), b64Field(r, "signature")); err != nil {
		jsonError(w, http.StatusUnauthorized, err.Error())
		return
	}
	sess.mu.Lock()
	sess.ReauthAt = time.Now()
	sess.mu.Unlock()
	s.loginLimit.Reset("reauth|" + u.ID)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": safeNext(r.PostFormValue("next"))})
}

// --- registration --------------------------------------------------------------

func (s *Server) passkeyRegisterOptions(w http.ResponseWriter, r *http.Request) {
	if !freshAuth(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Confirm it's you first.", "redirect": "/reauth?next=%2Faccount%23passkeys"})
		return
	}
	u, _ := s.currentUser(r)
	writeJSON(w, http.StatusOK, webauthn.CreationOptions(s.relyingParty(), u.ID, u.Username, issueChallenge(sessionFrom(r), "register"), s.passkeyIDs(u.ID)))
}

func (s *Server) passkeyRegister(w http.ResponseWriter, r *http.Request) {
	if !freshAuth(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Confirm it's you first.", "redirect": "/reauth?next=%2Faccount%23passkeys"})
		return
	}
	u, _ := s.currentUser(r)
	ch := takeChallenge(sessionFrom(r), "register")
	if ch == nil {
		jsonError(w, http.StatusBadRequest, "The request expired. Try again.")
		return
	}
	cred, err := webauthn.VerifyRegistration(s.relyingParty(), ch, b64Field(r, "clientDataJSON"), b64Field(r, "attestationObject"))
	if err == nil {
		_, err = s.Core.AddPasskey(s.actor(r), u.ID, r.PostFormValue("name"), cred)
	} else {
		s.Core.Audit(s.actor(r), "passkey.add", r.PostFormValue("name"), "", err)
	}
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.flash(r, "Passkey added. You can now sign in with it instead of password and code.", false)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": "/account#passkeys"})
}

func (s *Server) passkeyAction(w http.ResponseWriter, r *http.Request) {
	u, _ := s.currentUser(r)
	id, err := webauthn.B64.DecodeString(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	actor := s.actor(r)
	switch r.PathValue("action") {
	case "rename":
		err = s.Core.RenamePasskey(actor, u.ID, id, r.PostFormValue("name"))
	case "delete":
		if !s.recentAuth(w, r) {
			return
		}
		err = s.Core.DeletePasskey(actor, u.ID, id)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Passkey "+r.PathValue("action")+"d.", false)
	}
	http.Redirect(w, r, "/account#passkeys", http.StatusSeeOther)
}
