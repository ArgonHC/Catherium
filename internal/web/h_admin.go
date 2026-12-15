package web

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ArgonHC/Catherium/internal/backup"
	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/spool"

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
	set := s.Core.Settings()
	data := map[string]any{"Settings": set, "PublicKey": s.Core.SSHPublicKey(), "BaseURL": s.Cfg.Server.BaseURL}
	info, err := spool.Check(set.TempDir)
	spoolState := map[string]any{"Info": info}
	if err != nil {
		spoolState["Err"] = err.Error()
	}
	data["Spool"] = spoolState
	bk := map[string]any{"Dir": set.Backup.BackupDir(), "Last": time.Time{}}
	if list, err := backup.List(set.Backup.BackupDir()); err != nil {
		bk["ListErr"] = err.Error()
	} else {
		bk["Files"] = list
	}
	if s.Backups != nil {
		last, err := s.Backups.Status()
		bk["Last"] = last
		if err != nil {
			bk["Err"] = err.Error()
		}
	}
	data["Backup"] = bk
	if s.ACME != nil {
		data["ACME"] = s.ACME.Status()
	}
	eab, _ := s.Core.ACMEEABKey()
	data["HasEAB"] = len(eab) > 0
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

func (s *Server) storagePost(w http.ResponseWriter, r *http.Request) {
	set := s.Core.Settings()
	set.TempDir = strings.TrimRight(strings.TrimSpace(r.PostFormValue("temp_dir")), "/")
	if set.TempDir != "" {
		if err := spool.ValidPath(set.TempDir); err != nil {
			s.flashErr(r, err)
			http.Redirect(w, r, "/settings#storage", http.StatusSeeOther)
			return
		}
		if _, err := spool.Check(set.TempDir); err != nil {
			s.flash(r, "The directory was not saved: "+err.Error(), true)
			http.Redirect(w, r, "/settings#storage", http.StatusSeeOther)
			return
		}
	}
	if err := s.Core.SaveSettings(s.actor(r), set); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Temporary directory saved.", false)
	}
	http.Redirect(w, r, "/settings#storage", http.StatusSeeOther)
}

func (s *Server) acmeSettingsPost(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	set := s.Core.Settings()
	a := &set.ACME
	a.Enabled = r.PostFormValue("enabled") == "on"
	a.DirectoryURL = strings.TrimSpace(r.PostFormValue("directory_url"))
	a.Email = strings.TrimSpace(r.PostFormValue("email"))
	a.Challenge = r.PostFormValue("challenge")
	a.HTTPAddr = strings.TrimSpace(r.PostFormValue("http_addr"))
	if a.HTTPAddr == ":80" {
		a.HTTPAddr = ""
	}
	a.RootCAs = strings.TrimSpace(r.PostFormValue("root_cas"))
	a.EABKeyID = strings.TrimSpace(r.PostFormValue("eab_kid"))
	if err := s.Core.SaveSettings(s.actor(r), set); err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/settings#acme", http.StatusSeeOther)
		return
	}
	if hmac := strings.TrimSpace(r.PostFormValue("eab_hmac")); hmac != "" {
		key, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(hmac, "="))
		if err != nil {
			s.flash(r, "Settings saved, but the EAB HMAC key is not base64url: it was not stored.", true)
			http.Redirect(w, r, "/settings#acme", http.StatusSeeOther)
			return
		}
		s.Core.SetACMEEABKey(s.actor(r), key)
	} else if a.EABKeyID == "" {
		if old, _ := s.Core.ACMEEABKey(); old != nil {
			s.Core.SetACMEEABKey(s.actor(r), nil)
		}
	}
	msg := "ACME settings saved."
	if a.Enabled && s.ACME != nil && s.ACME.Due() {
		s.ACME.Start(context.WithoutCancel(r.Context()), s.actor(r))
		msg += " Requesting a certificate now: reload this page in a minute."
	}
	s.flash(r, msg, false)
	http.Redirect(w, r, "/settings#acme", http.StatusSeeOther)
}

func (s *Server) acmeRun(w http.ResponseWriter, r *http.Request) {
	if s.ACME == nil || !s.Core.Settings().ACME.Enabled {
		s.flash(r, "Enable ACME first.", true)
	} else if s.ACME.Start(context.WithoutCancel(r.Context()), s.actor(r)) {
		s.flash(r, "Requesting a certificate: reload this page in a minute.", false)
	} else {
		s.flash(r, "A request is already running.", true)
	}
	http.Redirect(w, r, "/settings#acme", http.StatusSeeOther)
}

func (s *Server) backupSettingsPost(w http.ResponseWriter, r *http.Request) {
	set := s.Core.Settings()
	b := &set.Backup
	b.Enabled = r.PostFormValue("enabled") == "on"
	b.Hour, _ = strconv.Atoi(r.PostFormValue("hour"))
	b.Keep, _ = strconv.Atoi(r.PostFormValue("keep"))
	b.Dir = strings.TrimRight(strings.TrimSpace(r.PostFormValue("dir")), "/")
	if b.Dir == core.DefaultBackupDir {
		b.Dir = ""
	}
	if err := s.Core.SaveSettings(s.actor(r), set); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Backup settings saved.", false)
	}
	http.Redirect(w, r, "/settings#backups", http.StatusSeeOther)
}

func (s *Server) backupRun(w http.ResponseWriter, r *http.Request) {
	if s.Backups == nil {
		s.fail(w, r, http.StatusServiceUnavailable, "Backups are not available.")
		return
	}
	f, err := s.Backups.RunNow(true)
	s.Core.Audit(s.actor(r), "backup.manual", f.Name, "", err)
	if err != nil {
		s.flash(r, "The backup failed: "+err.Error(), true)
	} else {
		s.flash(r, "Backup written: "+f.Name+" ("+humanBytes(f.Size)+").", false)
	}
	if s.Monitor != nil {
		s.Monitor.Trigger()
	}
	http.Redirect(w, r, "/settings#backups", http.StatusSeeOther)
}

func (s *Server) backupDownload(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !backup.ValidName(name) {
		s.notFound(w, r)
		return
	}
	if !s.recentAuth(w, r) {
		return
	}
	p := filepath.Join(s.Core.Settings().Backup.BackupDir(), name)
	f, err := os.Open(p)
	if err != nil {
		s.notFound(w, r)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		s.notFound(w, r)
		return
	}
	s.Core.Audit(s.actor(r), "backup.download", name, "", nil)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Type", "application/vnd.sqlite3")
	http.ServeContent(w, r, name, fi.ModTime(), f)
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
