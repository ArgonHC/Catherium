package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ArgonHC/Catherium/internal/buildinfo"
	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/jobs"
	"github.com/ArgonHC/Catherium/internal/store"
)

// REST API (v1): JSON over HTTPS with personal access tokens
// ("Authorization: Bearer cat_…"). No cookies, so no CSRF token; the
// session middleware skips /api/. See docs/API.md.

type apiCtxKey struct{}

type apiCaller struct {
	Token core.APIToken
	User  core.User
}

func apiFrom(r *http.Request) apiCaller {
	c, _ := r.Context().Value(apiCtxKey{}).(apiCaller)
	return c
}

func (s *Server) apiActor(r *http.Request) core.Actor {
	c := apiFrom(r)
	return core.Actor{Name: c.User.Username + " (API: " + c.Token.Name + ")", IP: s.clientIP(r)}
}

// api authenticates the bearer token and checks the scope.
func (s *Server) api(scope string, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := s.clientIP(r)
		if s.apiFail.Blocked(ip) {
			apiError(w, http.StatusTooManyRequests, "too many failed authentications, wait 15 minutes")
			return
		}
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="Catherium"`)
			apiError(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		t, u, err := s.Core.CheckAPIToken(strings.TrimSpace(token), ip)
		if err != nil {
			s.apiFail.Allow(ip)
			w.Header().Set("WWW-Authenticate", `Bearer realm="Catherium", error="invalid_token"`)
			apiError(w, http.StatusUnauthorized, err.Error())
			return
		}
		if !s.apiLimit.Allow(t.ID) {
			apiError(w, http.StatusTooManyRequests, "rate limit: at most 600 requests per minute")
			return
		}
		if !t.Allows(scope) {
			apiError(w, http.StatusForbidden, "the token's scope does not allow this ("+scope+" needed)")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		h(w, r.WithContext(context.WithValue(r.Context(), apiCtxKey{}, apiCaller{t, u})))
	})
}

func apiError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func ts(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

type apiSystem struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Address   string     `json:"address"`
	Tags      []string   `json:"tags"`
	Enabled   bool       `json:"enabled"`
	Status    string     `json:"status"`
	StatusMsg string     `json:"status_text"`
	LastSeen  *time.Time `json:"last_seen"`
	LastError string     `json:"last_error,omitempty"`
	OS        string     `json:"os,omitempty"`
	Kernel    string     `json:"kernel,omitempty"`
	Metrics   *apiSample `json:"metrics,omitempty"`
	Updates   *apiUpd    `json:"updates,omitempty"`
}

type apiSample struct {
	Time      time.Time `json:"time"`
	CPU       *float64  `json:"cpu_percent"`
	MemUsed   int64     `json:"mem_used"`
	MemTotal  int64     `json:"mem_total"`
	DiskUsed  int64     `json:"disk_used"`
	DiskTotal int64     `json:"disk_total"`
	Load1     float64   `json:"load1"`
	Load5     float64   `json:"load5"`
	Load15    float64   `json:"load15"`
	Uptime    int64     `json:"uptime_seconds"`
}

type apiUpd struct {
	Checked  *time.Time `json:"checked"`
	Manager  string     `json:"manager"`
	Total    int        `json:"total"`
	Security int        `json:"security"`
	Reboot   bool       `json:"reboot_required"`
	Error    string     `json:"error,omitempty"`
	Packages any        `json:"packages,omitempty"`
}

func toAPISystem(x row, upd *core.UpdateStatus, withPkgs bool) apiSystem {
	sys := x.System
	if sys.Tags == nil {
		sys.Tags = []string{}
	}
	out := apiSystem{ID: sys.ID, Name: sys.Name, Address: sys.Address, Tags: sys.Tags, Enabled: sys.Enabled,
		Status: x.Status, StatusMsg: x.Label, LastSeen: ts(sys.LastSeen), LastError: sys.LastError,
		OS: sys.Facts.OSName, Kernel: sys.Facts.Kernel}
	if x.Has {
		sm := x.Sample
		out.Metrics = &apiSample{Time: sm.Time.UTC(), CPU: sm.CPU, MemUsed: sm.MemUsed, MemTotal: sm.MemTotal,
			DiskUsed: sm.DiskUsed, DiskTotal: sm.DiskTotal, Load1: sm.Load1, Load5: sm.Load5, Load15: sm.Load15, Uptime: sm.Uptime}
	}
	if upd != nil {
		out.Updates = &apiUpd{Checked: ts(upd.Checked), Manager: upd.Manager, Total: upd.Total, Security: upd.Security, Reboot: upd.Reboot, Error: upd.Error}
		if withPkgs {
			out.Updates.Packages = upd.Packages
		}
	}
	return out
}

func (s *Server) apiStatus(w http.ResponseWriter, r *http.Request) {
	c := apiFrom(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"version": buildinfo.Version, "sealed": !s.Core.Keys.Unsealed(), "user": c.User.Username,
		"token": map[string]any{"name": c.Token.Name, "scope": c.Token.Scope, "expires": ts(c.Token.Expires)},
	})
}

func (s *Server) apiSystems(w http.ResponseWriter, r *http.Request) {
	rows, err := s.rows()
	if err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	upd, _ := s.Core.UpdateStatuses()
	out := make([]apiSystem, 0, len(rows))
	for _, x := range rows {
		var u *core.UpdateStatus
		if v, ok := upd[x.System.ID]; ok {
			u = &v
		}
		out = append(out, toAPISystem(x, u, false))
	}
	writeJSON(w, http.StatusOK, map[string]any{"systems": out})
}

func (s *Server) apiSystem(w http.ResponseWriter, r *http.Request) {
	rows, err := s.rows()
	if err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, x := range rows {
		if x.System.ID == r.PathValue("id") {
			var u *core.UpdateStatus
			if v, ok, _ := s.Core.UpdateStatusOf(x.System.ID); ok {
				u = &v
			}
			alerts, _ := s.Core.OpenAlerts(x.System.ID)
			writeJSON(w, http.StatusOK, map[string]any{"system": toAPISystem(x, u, true), "alerts": toAPIAlerts(alerts)})
			return
		}
	}
	apiError(w, http.StatusNotFound, "no such system")
}

type apiAlert struct {
	ID       int64      `json:"id"`
	SystemID string     `json:"system_id"`
	System   string     `json:"system"`
	Event    string     `json:"event"`
	Severity string     `json:"severity"`
	State    string     `json:"state"`
	Summary  string     `json:"summary"`
	Started  *time.Time `json:"started"`
	Resolved *time.Time `json:"resolved"`
	AckedBy  string     `json:"acked_by,omitempty"`
}

func toAPIAlerts(list []core.Alert) []apiAlert {
	out := make([]apiAlert, 0, len(list))
	for _, a := range list {
		out = append(out, apiAlert{a.ID, a.SystemID, a.SystemName, a.Event, a.Severity, a.State, a.Summary, ts(a.Started), ts(a.Resolved), a.AckedBy})
	}
	return out
}

func (s *Server) apiAlerts(w http.ResponseWriter, r *http.Request) {
	var list []core.Alert
	var err error
	if r.URL.Query().Get("state") == "all" {
		list, err = s.Core.RecentAlerts(200)
	} else {
		list, err = s.Core.OpenAlerts("")
	}
	if err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": toAPIAlerts(list)})
}

type apiJob struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Kind       string     `json:"kind"`
	Schedule   string     `json:"schedule"`
	Enabled    bool       `json:"enabled"`
	NextRun    *time.Time `json:"next_run"`
	LastRunID  int64      `json:"last_run_id,omitempty"`
	LastStatus string     `json:"last_status,omitempty"`
	StepUp     bool       `json:"needs_run_all_scope"`
}

func (s *Server) apiJobs(w http.ResponseWriter, r *http.Request) {
	list, err := s.Core.Jobs()
	if err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]apiJob, 0, len(list))
	for _, j := range list {
		out = append(out, apiJob{j.ID, j.Name, j.Kind, j.Schedule, j.Enabled, ts(j.NextRun), j.LastRunID, j.LastStatus, needsStepUp(j.Kind)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": out})
}

func (s *Server) apiJobRun(w http.ResponseWriter, r *http.Request) {
	j, err := s.Core.Job(r.PathValue("id"))
	if err != nil {
		apiError(w, http.StatusNotFound, "no such job")
		return
	}
	c := apiFrom(r)
	if needsStepUp(j.Kind) && !c.Token.Allows(core.ScopeRunAll) {
		apiError(w, http.StatusForbidden, "this job runs commands, transfers or reboots: the token needs the run-all scope")
		return
	}
	if s.Jobs == nil {
		apiError(w, http.StatusServiceUnavailable, "the job runner is not running")
		return
	}
	id, err := s.Jobs.Start(j, jobs.TriggerAPI, s.apiActor(r))
	if err != nil {
		apiError(w, http.StatusConflict, err.Error())
		return
	}
	w.Header().Set("Location", "/api/v1/runs/"+strconv.FormatInt(id, 10))
	writeJSON(w, http.StatusAccepted, map[string]any{"run_id": id})
}

type apiResult struct {
	SystemID string     `json:"system_id"`
	Name     string     `json:"name"`
	Status   string     `json:"status"`
	ExitCode int        `json:"exit_code"`
	Started  *time.Time `json:"started"`
	Finished *time.Time `json:"finished"`
	Output   string     `json:"output"`
	Error    string     `json:"error,omitempty"`
}

func (s *Server) apiRun(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	run, err := s.Core.Run(id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "no such run")
		return
	} else if err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	res := make([]apiResult, 0, len(run.Results))
	for _, x := range run.Results {
		res = append(res, apiResult{x.SystemID, x.Name, x.Status, x.ExitCode, ts(x.Started), ts(x.Finished), x.Output, x.Error})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": run.ID, "job_id": run.JobID, "name": run.Name, "kind": run.Kind, "trigger": run.Trigger, "actor": run.Actor,
		"status": run.Status, "running": run.Running(), "started": ts(run.Started), "finished": ts(run.Finished),
		"counts": run.Counts, "results": res,
	})
}

func (s *Server) apiNotFound(w http.ResponseWriter, r *http.Request) {
	apiError(w, http.StatusNotFound, "unknown API endpoint")
}
