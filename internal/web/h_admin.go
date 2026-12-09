package web

import (
	"io"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

func marshalKey(k ssh.PublicKey) []byte { return ssh.MarshalAuthorizedKey(k) }

// --- seal / unseal ---------------------------------------------------------

func (s *Server) unsealPage(w http.ResponseWriter, r *http.Request) {
	if s.Core.Keys.Unsealed() {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, r, "unseal", "Unseal", "", nil)
}

func (s *Server) unsealPost(w http.ResponseWriter, r *http.Request) {
	u, _ := s.currentUser(r)
	if !s.loginLimit.Allow("unseal|" + u.ID) {
		s.flash(r, "Too many attempts. Wait 15 minutes.", true)
		http.Redirect(w, r, "/unseal", http.StatusSeeOther)
		return
	}
	if err := s.Core.Unseal(s.actor(r), r.PostFormValue("secret")); err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/unseal", http.StatusSeeOther)
		return
	}
	s.flash(r, "Unsealed. Catherium starts polling your systems now.", false)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) sealPost(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	s.Core.Seal(s.actor(r))
	s.flash(r, "Sealed. Stored credentials are locked until Catherium is unsealed again.", false)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// --- users -------------------------------------------------------------------

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request) {
	users, err := s.Core.Users()
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	me, _ := s.currentUser(r)
	s.render(w, r, "users", "Users", "users", map[string]any{"Users": users, "Me": me.ID})
}

func (s *Server) userCreate(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	u, err := s.Core.CreateUser(s.actor(r), strings.TrimSpace(r.PostFormValue("username")), r.PostFormValue("password"))
	if err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "User "+u.Username+" created. Give them the initial password over a safe channel: they set up TOTP and a new password at first sign-in.", false)
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func (s *Server) userAction(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	id, actor := r.PathValue("id"), s.actor(r)
	me, _ := s.currentUser(r)
	var err error
	msg := ""
	switch r.PathValue("action") {
	case "reset":
		err = s.Core.ResetUser(actor, id, r.PostFormValue("password"))
		msg = "Password and two-factor authentication reset. The user sets up TOTP again at the next sign-in."
	case "disable":
		if id == me.ID {
			err = stringError("you cannot disable your own account")
			break
		}
		err = s.Core.SetUserDisabled(actor, id, true)
		msg = "User disabled."
	case "enable":
		err = s.Core.SetUserDisabled(actor, id, false)
		msg = "User enabled."
	case "delete":
		if id == me.ID {
			err = stringError("you cannot delete your own account")
			break
		}
		err = s.Core.DeleteUser(actor, id)
		msg = "User deleted."
	default:
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.flashErr(r, err)
	} else {
		if r.PathValue("action") != "enable" {
			s.sessions.dropUser(id, nil)
		}
		s.flash(r, msg, false)
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

// --- settings --------------------------------------------------------------

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{"Settings": s.Core.Settings(), "PublicKey": s.Core.SSHPublicKey(), "BaseURL": s.Cfg.Server.BaseURL}
	if s.TLS != nil {
		data["TLS"] = s.TLS.Info()
		data["Hosts"] = s.TLS.Hosts()
	}
	s.render(w, r, "settings", "Settings", "settings", data)
}

func (s *Server) settingsPost(w http.ResponseWriter, r *http.Request) {
	set := s.Core.Settings()
	set.ServiceUser = strings.TrimSpace(r.PostFormValue("service_user"))
	set.SourceAddresses = r.PostFormValue("source_addresses")
	if err := s.Core.SaveSettings(s.actor(r), set); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Settings saved. Setup commands shown from now on use the new values; systems you already set up keep their key until you run the command again.", false)
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

func readUpload(r *http.Request, field string) []byte {
	if f, _, err := r.FormFile(field); err == nil {
		defer f.Close()
		b, _ := io.ReadAll(io.LimitReader(f, 256<<10))
		if len(b) > 0 {
			return b
		}
	}
	return []byte(r.PostFormValue(field + "_text"))
}

func (s *Server) tlsUpload(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	info, err := s.TLS.Import(s.actor(r), readUpload(r, "cert"), readUpload(r, "key"), readUpload(r, "chain"))
	if err != nil {
		s.flash(r, "The certificate was not installed: "+err.Error(), true)
	} else {
		s.flash(r, "Certificate installed (valid until "+info.NotAfter.Local().Format("2006-01-02")+"). New connections use it immediately.", false)
	}
	http.Redirect(w, r, "/settings#tls", http.StatusSeeOther)
}

func (s *Server) tlsSelfSigned(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	if err := s.TLS.RegenerateSelfSigned(s.actor(r)); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "A new self-signed certificate is active.", false)
	}
	http.Redirect(w, r, "/settings#tls", http.StatusSeeOther)
}

func (s *Server) passphrasePost(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	if r.PostFormValue("new") != r.PostFormValue("repeat") {
		s.flash(r, "The new passphrases do not match.", true)
	} else if err := s.Core.ChangePassphrase(s.actor(r), r.PostFormValue("current"), r.PostFormValue("new")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Unseal passphrase changed. The recovery key stays valid.", false)
	}
	http.Redirect(w, r, "/settings#passphrase", http.StatusSeeOther)
}

func (s *Server) updateCheckPost(w http.ResponseWriter, r *http.Request) {
	if s.Updates != nil {
		st := s.Updates.Check()
		switch {
		case st.Err != "":
			s.flash(r, "Update check failed: "+st.Err, true)
		case st.Available:
			s.flash(r, "Catherium "+st.Latest.Tag+" is available.", false)
		default:
			s.flash(r, "Catherium is up to date.", false)
		}
	}
	http.Redirect(w, r, "/settings#updates", http.StatusSeeOther)
}

// --- audit -------------------------------------------------------------------

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	pageNo, _ := strconv.Atoi(r.URL.Query().Get("page"))
	pageNo = max(pageNo, 0)
	const per = 100
	entries, err := s.Core.AuditList(q, per+1, pageNo*per)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	more := len(entries) > per
	if more {
		entries = entries[:per]
	}
	s.render(w, r, "audit", "Audit log", "audit", map[string]any{"Entries": entries, "Q": q, "Page": pageNo, "More": more})
}

func (s *Server) auditVerify(w http.ResponseWriter, r *http.Request) {
	n, broken, err := s.Core.AuditVerify()
	switch {
	case err != nil:
		s.flashErr(r, err)
	case broken != 0:
		s.flash(r, "The audit chain is BROKEN at entry "+strconv.FormatInt(broken, 10)+": entries were changed or deleted outside Catherium.", true)
	default:
		s.flash(r, "The audit chain is intact ("+strconv.FormatInt(n, 10)+" entries).", false)
	}
	s.Core.Audit(s.actor(r), "audit.verify", "", "", err)
	http.Redirect(w, r, "/audit", http.StatusSeeOther)
}
