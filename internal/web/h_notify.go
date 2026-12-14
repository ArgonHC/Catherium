package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/notify"
	"github.com/ArgonHC/Catherium/internal/store"
)

func (s *Server) notificationsPage(w http.ResponseWriter, r *http.Request) {
	open, err := s.Core.OpenAlerts("")
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	recent, _ := s.Core.RecentAlerts(50)
	targets, _ := s.Core.Targets()
	rules, _ := s.Core.Rules()
	deliveries, _ := s.Core.Deliveries(30)
	names := map[string]string{}
	for _, t := range targets {
		names[t.ID] = t.Name
	}
	systems, _ := s.Core.Systems()
	sysNames := map[string]string{}
	for _, x := range systems {
		sysNames[x.ID] = x.Name
	}
	s.render(w, r, "notifications", "Alerts & notifications", "notifications", map[string]any{
		"Open": open, "Recent": recent, "Targets": targets, "Rules": rules, "Deliveries": deliveries,
		"TargetNames": names, "SystemNames": sysNames, "Thresholds": s.Core.Settings().Thresholds,
	})
}

func formFloat(r *http.Request, name string) float64 {
	v, _ := strconv.ParseFloat(strings.ReplaceAll(strings.TrimSpace(r.PostFormValue(name)), ",", "."), 64)
	return v
}

func formInt(r *http.Request, name string) int {
	v, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue(name)))
	return v
}

func (s *Server) thresholdsPost(w http.ResponseWriter, r *http.Request) {
	set := s.Core.Settings()
	set.Thresholds = core.Thresholds{
		DownMinutes: formInt(r, "down_minutes"), CPUWarn: formFloat(r, "cpu_warn"), CPUMinutes: formInt(r, "cpu_minutes"),
		MemWarn: formFloat(r, "mem_warn"), MemCrit: formFloat(r, "mem_crit"), DiskWarn: formFloat(r, "disk_warn"), DiskCrit: formFloat(r, "disk_crit"),
		OffsetWarn: formFloat(r, "offset_warn"), OffsetCrit: formFloat(r, "offset_crit"),
		DiskTempWarn: formFloat(r, "disk_temp_warn"), DiskTempCrit: formFloat(r, "disk_temp_crit"),
		TempWarn: formFloat(r, "temp_warn"), TempCrit: formFloat(r, "temp_crit"), CertDays: formInt(r, "cert_days"),
	}
	if err := s.Core.SaveSettings(s.actor(r), set); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Thresholds saved.", false)
		if s.Monitor != nil {
			s.Monitor.Trigger()
		}
	}
	http.Redirect(w, r, "/notifications#thresholds", http.StatusSeeOther)
}

func (s *Server) alertAck(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err := s.Core.AckAlert(s.actor(r), id); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Alert acknowledged: no more reminders for it.", false)
	}
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}

// --- targets ----------------------------------------------------------------

func targetForm(r *http.Request) core.TargetInput {
	f := r.PostFormValue
	return core.TargetInput{
		Name: f("name"), Kind: f("kind"), Enabled: f("enabled") == "on",
		Config: notify.Config{
			SMTPHost: f("smtp_host"), SMTPPort: formInt(r, "smtp_port"), SMTPSecurity: f("smtp_security"),
			SMTPUser: f("smtp_user"), SMTPPass: f("smtp_pass"), From: f("from"), To: f("to"),
			URL: f("url"), Format: f("format"), Secret: f("secret"), Token: f("token"),
		},
	}
}

func (s *Server) renderTarget(w http.ResponseWriter, r *http.Request, t *core.Target, in core.TargetInput) {
	title := "New notification target"
	if t != nil {
		title = "Edit " + t.Name
	}
	in.Config = in.Config.Redacted()
	s.render(w, r, "target_form", title, "notifications", map[string]any{"Target": t, "In": in, "Kinds": notify.Kinds, "Formats": notify.WebhookFormats})
}

func (s *Server) targetNew(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	if !slices.Contains(notify.Kinds, kind) {
		kind = notify.KindEmail
	}
	s.renderTarget(w, r, nil, core.TargetInput{Kind: kind, Enabled: true,
		Config: notify.Config{SMTPSecurity: notify.SMTPStartTLS, SMTPPort: 587, Format: "json"}})
}

func (s *Server) targetCreate(w http.ResponseWriter, r *http.Request) {
	in := targetForm(r)
	if _, err := s.Core.CreateTarget(s.actor(r), in); err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.flashErr(r, err)
		s.renderTarget(w, r, nil, in)
		return
	}
	s.flash(r, "Target added. Send a test message to check it.", false)
	http.Redirect(w, r, "/notifications#targets", http.StatusSeeOther)
}

func (s *Server) targetEdit(w http.ResponseWriter, r *http.Request) {
	t, cfg, err := s.Core.TargetConfig(r.PathValue("id"))
	if err != nil {
		s.notFound(w, r)
		return
	}
	s.renderTarget(w, r, &t, core.TargetInput{Name: t.Name, Kind: t.Kind, Enabled: t.Enabled, Config: cfg})
}

func (s *Server) targetUpdate(w http.ResponseWriter, r *http.Request) {
	t, _, err := s.Core.TargetConfig(r.PathValue("id"))
	if err != nil {
		s.notFound(w, r)
		return
	}
	in := targetForm(r)
	in.Kind = t.Kind
	if err := s.Core.UpdateTarget(s.actor(r), t.ID, in); err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.flashErr(r, err)
		s.renderTarget(w, r, &t, in)
		return
	}
	s.flash(r, "Target saved.", false)
	http.Redirect(w, r, "/notifications#targets", http.StatusSeeOther)
}

func (s *Server) targetDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.Core.DeleteTarget(s.actor(r), r.PathValue("id")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Target removed.", false)
	}
	http.Redirect(w, r, "/notifications#targets", http.StatusSeeOther)
}

func (s *Server) targetTest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.Monitor == nil {
		s.flash(r, "Notifications are not running.", true)
	} else {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		a := s.actor(r)
		err := s.Monitor.Test(ctx, id, a.Name)
		t, _, _ := s.Core.TargetConfig(id)
		s.Core.Audit(a, "notify.target.test", t.Name, "", err)
		if errors.Is(err, store.ErrNotFound) {
			s.notFound(w, r)
			return
		}
		if err != nil {
			s.flash(r, "The test message to "+t.Name+" failed: "+err.Error(), true)
		} else {
			s.flash(r, "Test message sent to "+t.Name+".", false)
		}
	}
	http.Redirect(w, r, "/notifications#targets", http.StatusSeeOther)
}

// --- rules ------------------------------------------------------------------

func ruleForm(r *http.Request) core.Rule {
	r.ParseForm()
	rule := core.Rule{
		Name: r.PostFormValue("name"), Enabled: r.PostFormValue("enabled") == "on",
		Events: r.PostForm["events"], MinSeverity: r.PostFormValue("min_severity"), Targets: r.PostForm["targets"],
		OnResolve: r.PostFormValue("on_resolve") == "on", RepeatHours: formInt(r, "repeat_hours"),
	}
	switch r.PostFormValue("scope_kind") {
	case "tag":
		rule.Scope = "tag:" + strings.ToLower(strings.TrimSpace(r.PostFormValue("scope_tag")))
	case "system":
		rule.Scope = "system:" + r.PostFormValue("scope_system")
	}
	return rule
}

func (s *Server) renderRule(w http.ResponseWriter, r *http.Request, rule core.Rule, isNew bool) {
	targets, _ := s.Core.Targets()
	systems, _ := s.Core.Systems()
	title := "New notification rule"
	if !isNew {
		title = "Edit rule " + rule.Name
	}
	scopeKind, scopeVal := "", ""
	if k, v, ok := strings.Cut(rule.Scope, ":"); ok {
		scopeKind, scopeVal = k, v
	}
	s.render(w, r, "rule_form", title, "notifications", map[string]any{
		"Rule": rule, "New": isNew, "Targets": targets, "Systems": systems, "Events": core.Events, "Groups": core.EventGroups,
		"Severities": core.Severities, "ScopeKind": scopeKind, "ScopeVal": scopeVal,
		"Has": func(list []string, v string) bool { return slices.Contains(list, v) },
	})
}

func (s *Server) ruleNew(w http.ResponseWriter, r *http.Request) {
	s.renderRule(w, r, core.Rule{Enabled: true, Events: []string{"*"}, MinSeverity: core.SevWarning, OnResolve: true}, true)
}

func (s *Server) ruleCreate(w http.ResponseWriter, r *http.Request) {
	rule := ruleForm(r)
	if _, err := s.Core.SaveRule(s.actor(r), rule); err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.flashErr(r, err)
		s.renderRule(w, r, rule, true)
		return
	}
	s.flash(r, "Rule added.", false)
	http.Redirect(w, r, "/notifications#rules", http.StatusSeeOther)
}

func (s *Server) ruleEdit(w http.ResponseWriter, r *http.Request) {
	rule, err := s.Core.Rule(r.PathValue("id"))
	if err != nil {
		s.notFound(w, r)
		return
	}
	s.renderRule(w, r, rule, false)
}

func (s *Server) ruleUpdate(w http.ResponseWriter, r *http.Request) {
	if _, err := s.Core.Rule(r.PathValue("id")); err != nil {
		s.notFound(w, r)
		return
	}
	rule := ruleForm(r)
	rule.ID = r.PathValue("id")
	if _, err := s.Core.SaveRule(s.actor(r), rule); err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.flashErr(r, err)
		s.renderRule(w, r, rule, false)
		return
	}
	s.flash(r, "Rule saved.", false)
	http.Redirect(w, r, "/notifications#rules", http.StatusSeeOther)
}

func (s *Server) ruleDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.Core.DeleteRule(s.actor(r), r.PathValue("id")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Rule removed.", false)
	}
	http.Redirect(w, r, "/notifications#rules", http.StatusSeeOther)
}
