package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/onboard"
	"github.com/ArgonHC/Catherium/internal/store"
)

// row is one line of the dashboard table.
type row struct {
	System core.System
	Sample core.Sample
	Has    bool
	Status string // ok, down, stale, hostkey, changed, sealed, disabled, new
	Label  string
}

func (s *Server) status(sys core.System, sm core.Sample, has bool) (string, string) {
	switch {
	case !sys.Enabled:
		return "disabled", "Disabled"
	case sys.HostKeyStatus == core.HostKeyChanged:
		return "changed", "Host key changed"
	case sys.HostKeyStatus != core.HostKeyTrusted:
		return "hostkey", "Confirm host key"
	case !s.Core.Keys.Unsealed():
		return "sealed", "Sealed"
	case sys.LastError != "" && sys.LastErrorAt.After(sys.LastSeen):
		return "down", "Unreachable"
	case sys.LastSeen.IsZero():
		return "new", "Waiting for first poll"
	case time.Since(sys.LastSeen) > 3*s.Cfg.Collect.MetricsInterval.Duration+time.Minute:
		return "stale", "No recent data"
	}
	return "ok", "Online"
}

func (s *Server) rows() ([]row, error) {
	systems, err := s.Core.Systems()
	if err != nil {
		return nil, err
	}
	latest, err := s.Core.LatestSamples()
	if err != nil {
		return nil, err
	}
	out := make([]row, 0, len(systems))
	for _, sys := range systems {
		sm, has := latest[sys.ID]
		st, label := s.status(sys, sm, has)
		out = append(out, row{System: sys, Sample: sm, Has: has, Status: st, Label: label})
	}
	return out, nil
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	rows, err := s.rows()
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	counts := map[string]int{}
	for _, x := range rows {
		counts[x.Status]++
	}
	s.render(w, r, "dashboard", "Dashboard", "dashboard", map[string]any{
		"Rows": rows, "Total": len(rows), "Online": counts["ok"], "Down": counts["down"] + counts["stale"],
		"Attention": counts["hostkey"] + counts["changed"], "Interval": s.Cfg.Collect.MetricsInterval.Duration,
	})
}

// liveRow is the JSON sent to the dashboard after every poll round.
type liveRow struct {
	ID     string   `json:"id"`
	Status string   `json:"status"`
	Label  string   `json:"label"`
	CPU    *float64 `json:"cpu"`
	Mem    float64  `json:"mem"`
	Disk   float64  `json:"disk"`
	Load   string   `json:"load"`
	Net    string   `json:"net"`
	Uptime string   `json:"uptime"`
	Offset string   `json:"offset"`
	OffCls string   `json:"off_class"`
	Seen   string   `json:"seen"`
}

// events streams dashboard updates as Server-Sent Events.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	if s.Collector == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	ch, cancel := s.Collector.Subscribe()
	defer cancel()
	sess := sessionFrom(r)
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	send := func(payload string) bool {
		rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if _, err := fmt.Fprint(w, payload); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !send("retry: 10000\n\n") {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			if s.sessions.get(r, false) != sess { // signed out or expired
				return
			}
			if !send(": ping\n\n") {
				return
			}
		case <-ch:
			rows, err := s.rows()
			if err != nil {
				continue
			}
			live := make([]liveRow, 0, len(rows))
			for _, x := range rows {
				lr := liveRow{ID: x.System.ID, Status: x.Status, Label: x.Label, Seen: ago(x.System.LastSeen)}
				if x.Has {
					lr.CPU, lr.Mem, lr.Disk = x.Sample.CPU, x.Sample.MemPct(), x.Sample.DiskPct()
					lr.Load = fmt.Sprintf("%.2f", x.Sample.Load1)
					lr.Net = funcs["rate"].(func(*float64) string)(x.Sample.NetRx) + " ↓ " + funcs["rate"].(func(*float64) string)(x.Sample.NetTx) + " ↑"
					lr.Uptime, lr.Offset, lr.OffCls = humanUptime(x.Sample.Uptime), humanOffset(x.Sample.TimeOff), offsetClass(x.Sample.TimeOff)
				}
				live = append(live, lr)
			}
			b, _ := json.Marshal(live)
			if !send("event: dashboard\ndata: " + string(b) + "\n\n") {
				return
			}
		}
	}
}

// --- systems ---------------------------------------------------------------

func (s *Server) loadSystem(w http.ResponseWriter, r *http.Request) (core.System, bool) {
	sys, err := s.Core.System(r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return sys, false
	}
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err.Error())
		return sys, false
	}
	return sys, true
}

func (s *Server) systemNew(w http.ResponseWriter, r *http.Request) {
	in := core.SystemInput{Port: 22, Username: s.Core.Settings().ServiceUser, AuthMethod: core.AuthCatheriumKey, Enabled: true}
	s.render(w, r, "system_form", "Add system", "systems", map[string]any{"In": in, "New": true})
}

func formInput(r *http.Request) core.SystemInput {
	port, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("port")))
	secret := r.PostFormValue("secret_pw")
	if r.PostFormValue("auth") == core.AuthPrivateKey {
		secret = r.PostFormValue("secret_key")
	}
	return core.SystemInput{
		Name: r.PostFormValue("name"), Address: r.PostFormValue("address"), Port: port, Username: r.PostFormValue("username"),
		AuthMethod: r.PostFormValue("auth"), Secret: secret, KeyPass: r.PostFormValue("key_pass"),
		Tags: r.PostFormValue("tags"), Notes: r.PostFormValue("notes"), Enabled: r.PostFormValue("enabled") == "on",
	}
}

func (s *Server) systemCreate(w http.ResponseWriter, r *http.Request) {
	in := formInput(r)
	sys, err := s.Core.CreateSystem(s.actor(r), in)
	if err != nil {
		in.Secret, in.KeyPass = "", ""
		s.flashErr(r, err)
		s.render(w, r, "system_form", "Add system", "systems", map[string]any{"In": in, "New": true})
		return
	}
	if sys.AuthMethod == core.AuthCatheriumKey {
		s.flash(r, "System added. Run the setup command on it, then fetch and confirm its host key.", false)
		http.Redirect(w, r, "/systems/"+sys.ID+"/setup", http.StatusSeeOther)
		return
	}
	s.flash(r, "System added. Fetch and confirm its host key next.", false)
	http.Redirect(w, r, "/systems/"+sys.ID, http.StatusSeeOther)
}

func (s *Server) systemEdit(w http.ResponseWriter, r *http.Request) {
	sys, ok := s.loadSystem(w, r)
	if !ok {
		return
	}
	in := core.SystemInput{Name: sys.Name, Address: sys.Address, Port: sys.Port, Username: sys.Username, AuthMethod: sys.AuthMethod,
		Tags: strings.Join(sys.Tags, ", "), Notes: sys.Notes, Enabled: sys.Enabled}
	s.render(w, r, "system_form", "Edit "+sys.Name, "systems", map[string]any{"In": in, "Sys": sys})
}

func (s *Server) systemUpdate(w http.ResponseWriter, r *http.Request) {
	sys, ok := s.loadSystem(w, r)
	if !ok {
		return
	}
	in := formInput(r)
	if err := s.Core.UpdateSystem(s.actor(r), sys.ID, in); err != nil {
		in.Secret, in.KeyPass = "", ""
		s.flashErr(r, err)
		s.render(w, r, "system_form", "Edit "+sys.Name, "systems", map[string]any{"In": in, "Sys": sys})
		return
	}
	s.Pool.Drop(sys.ID)
	s.flash(r, "Saved.", false)
	http.Redirect(w, r, "/systems/"+sys.ID, http.StatusSeeOther)
}

func (s *Server) systemDelete(w http.ResponseWriter, r *http.Request) {
	sys, ok := s.loadSystem(w, r)
	if !ok {
		return
	}
	if !s.recentAuth(w, r) {
		return
	}
	if r.PostFormValue("confirm") != sys.Name {
		s.flash(r, "Type the system name to confirm the deletion.", true)
		http.Redirect(w, r, "/systems/"+sys.ID+"/edit", http.StatusSeeOther)
		return
	}
	s.Pool.Drop(sys.ID)
	if err := s.Core.DeleteSystem(s.actor(r), sys.ID); err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/systems/"+sys.ID, http.StatusSeeOther)
		return
	}
	s.flash(r, fmt.Sprintf("%s was removed from Catherium. Remove the service user on the system if it is no longer needed.", sys.Name), false)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) systemDetail(w http.ResponseWriter, r *http.Request) {
	sys, ok := s.loadSystem(w, r)
	if !ok {
		return
	}
	samples, _ := s.Core.Samples(sys.ID, time.Now().Add(-2*time.Hour))
	var last core.Sample
	has := len(samples) > 0
	if has {
		last = samples[len(samples)-1]
	}
	st, label := s.status(sys, last, has)
	cpu := make([]float64, 0, len(samples))
	mem := make([]float64, 0, len(samples))
	for _, x := range samples {
		cpu = append(cpu, deref(x.CPU))
		mem = append(mem, x.MemPct())
	}
	s.render(w, r, "system", sys.Name, "systems", map[string]any{
		"Sys": sys, "Last": last, "Has": has, "Status": st, "Label": label,
		"CPUSpark": sparkline(cpu, 100), "MemSpark": sparkline(mem, 100),
		"Samples": len(samples),
	})
}

func (s *Server) systemSetup(w http.ResponseWriter, r *http.Request) {
	sys, ok := s.loadSystem(w, r)
	if !ok {
		return
	}
	set := s.Core.Settings()
	p := onboard.Params{SystemName: sys.Name, User: sys.Username, PublicKey: s.Core.SSHPublicKey(), Sources: set.SourceList()}
	script, err := onboard.SetupScript(p)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, "The setup command cannot be generated: "+err.Error())
		return
	}
	line, _ := onboard.AuthorizedKeyLine(p)
	remove, _ := onboard.RemoveScript(sys.Username)
	s.render(w, r, "system_setup", "Set up "+sys.Name, "systems", map[string]any{
		"Sys": sys, "Script": script, "KeyLine": line, "Remove": remove, "Sources": set.SourceList(),
		"UsesCatheriumKey": sys.AuthMethod == core.AuthCatheriumKey,
	})
}

func (s *Server) hostKeyFetch(w http.ResponseWriter, r *http.Request) {
	sys, ok := s.loadSystem(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	key, err := s.Pool.FetchHostKey(ctx, sys)
	if err == nil {
		err = s.Core.SetPendingHostKey(s.actor(r), sys.ID, key)
	}
	if err != nil {
		s.flash(r, "Fetching the host key failed: "+err.Error(), true)
	} else if sys.HostKey != "" && core.Fingerprint(sys.HostKey) == core.Fingerprint(strings.TrimSpace(string(marshalKey(key)))) {
		s.flash(r, "The system still presents the trusted host key.", false)
	}
	http.Redirect(w, r, "/systems/"+sys.ID+"#hostkey", http.StatusSeeOther)
}

func (s *Server) hostKeyTrust(w http.ResponseWriter, r *http.Request) {
	sys, ok := s.loadSystem(w, r)
	if !ok {
		return
	}
	if sys.HostKeyStatus == core.HostKeyChanged && !s.recentAuth(w, r) {
		return
	}
	if err := s.Core.TrustHostKey(s.actor(r), sys.ID, r.PostFormValue("fingerprint")); err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/systems/"+sys.ID+"#hostkey", http.StatusSeeOther)
		return
	}
	s.Pool.Drop(sys.ID)
	sys, _ = s.Core.System(sys.ID)
	if msg, err := s.pollNow(r.Context(), sys); err != nil {
		s.flash(r, "Host key trusted, but the first connection failed: "+err.Error(), true)
	} else {
		s.flash(r, "Host key trusted. "+msg, false)
	}
	http.Redirect(w, r, "/systems/"+sys.ID, http.StatusSeeOther)
}

func (s *Server) systemRefresh(w http.ResponseWriter, r *http.Request) {
	sys, ok := s.loadSystem(w, r)
	if !ok {
		return
	}
	if msg, err := s.pollNow(r.Context(), sys); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, msg, false)
	}
	http.Redirect(w, r, "/systems/"+sys.ID, http.StatusSeeOther)
}

func (s *Server) pollNow(ctx context.Context, sys core.System) (string, error) {
	if s.Collector == nil {
		return "", errors.New("the collector is not running")
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	start := time.Now()
	f, err := s.Collector.PollFacts(ctx, sys)
	if err != nil {
		s.Core.RecordError(sys.ID, err)
		return "", err
	}
	if _, err := s.Collector.PollMetrics(ctx, sys); err != nil {
		s.Core.RecordError(sys.ID, err)
		return "", err
	}
	return fmt.Sprintf("Connected in %s: %s, kernel %s.", time.Since(start).Round(10*time.Millisecond), f.OS(), f.Kernel), nil
}

// sparkline renders values (0..maxV) as a small inline SVG.
func sparkline(vals []float64, maxV float64) template.HTML {
	if len(vals) < 2 {
		return ""
	}
	const w, h = 240.0, 40.0
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="spark" viewBox="0 0 %.0f %.0f" preserveAspectRatio="none" role="img" aria-hidden="true"><polyline fill="none" stroke="currentColor" stroke-width="1.5" points="`, w, h)
	for i, v := range vals {
		x := float64(i) * w / float64(len(vals)-1)
		y := h - min(max(v, 0), maxV)/maxV*(h-2) - 1
		fmt.Fprintf(&b, "%.1f,%.1f ", x, y)
	}
	b.WriteString(`"/></svg>`)
	return template.HTML(b.String())
}
