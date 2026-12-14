package web

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/pkgmgr"
)

type updateRow struct {
	Sys      core.System
	St       core.UpdateStatus
	Checked  bool
	Checking bool
	Ready    bool
}

func (s *Server) updateRows() ([]updateRow, error) {
	systems, err := s.Core.Systems()
	if err != nil {
		return nil, err
	}
	st, err := s.Core.UpdateStatuses()
	if err != nil {
		return nil, err
	}
	var rows []updateRow
	for _, x := range systems {
		if !x.SSHEnabled {
			continue
		}
		u, ok := st[x.ID]
		rows = append(rows, updateRow{Sys: x, St: u, Checked: ok, Checking: s.Jobs != nil && s.Jobs.Checking(x.ID), Ready: x.Enabled && x.SSHReady()})
	}
	// Security updates first, then other updates, then the rest by name.
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i].St, rows[j].St
		if (a.Security > 0) != (b.Security > 0) {
			return a.Security > 0
		}
		if (a.Total > 0) != (b.Total > 0) {
			return a.Total > 0
		}
		return false
	})
	return rows, nil
}

func (s *Server) enableScripts() map[string]string {
	user := s.Core.Settings().ServiceUser
	script, err := pkgmgr.SetupScript(user)
	if err != nil {
		script = "# " + err.Error()
	}
	return map[string]string{"User": user, "Script": script, "Root": pkgmgr.RootSetupScript(), "Remove": pkgmgr.RemoveScript()}
}

func (s *Server) updatesPage(w http.ResponseWriter, r *http.Request) {
	rows, err := s.updateRows()
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	var total, security, reboot, notEnabled int
	for _, x := range rows {
		total += x.St.Total
		security += x.St.Security
		if x.St.Reboot {
			reboot++
		}
		if x.St.NotEnabled() {
			notEnabled++
		}
	}
	interval := ""
	if s.Jobs != nil && s.Jobs.CheckEvery > 0 {
		interval = shortDuration(s.Jobs.CheckEvery)
	}
	s.render(w, r, "updates", "Updates", "updates", map[string]any{
		"Rows": rows, "Total": total, "Security": security, "Reboot": reboot, "NotEnabled": notEnabled,
		"Enable": s.enableScripts(), "Interval": interval, "Version": pkgmgr.Version,
	})
}

func (s *Server) updatesSystem(w http.ResponseWriter, r *http.Request) {
	sys, ok := s.loadSystem(w, r)
	if !ok {
		return
	}
	u, checked, _ := s.Core.UpdateStatusOf(sys.ID)
	runs, _ := s.Core.SystemRuns(sys.ID, 10)
	s.render(w, r, "update_system", "Updates: "+sys.Name, "updates", map[string]any{
		"Sys": sys, "St": u, "Checked": checked, "Checking": s.Jobs != nil && s.Jobs.Checking(sys.ID), "Ready": sys.Enabled && sys.SSHReady(),
		"Runs": runs, "Enable": s.enableScripts(),
	})
}

func (s *Server) updatesCheck(w http.ResponseWriter, r *http.Request) {
	if s.Jobs == nil {
		s.fail(w, r, http.StatusServiceUnavailable, "The job runner is not running.")
		return
	}
	id := r.PostFormValue("system")
	systems, _ := s.Core.Systems()
	var list []core.System
	for _, x := range systems {
		if x.Enabled && x.SSHReady() && (id == "all" || id == x.ID) {
			list = append(list, x)
		}
	}
	s.Jobs.CheckAsync(list)
	s.Core.Audit(s.actor(r), "updates.check", id, "", nil)
	s.flash(r, "Checking for updates. This takes up to a few minutes; reload the page to see the result.", false)
	back := "/updates"
	if id != "all" {
		back = "/updates/" + id
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// updatesInstall installs updates on one system or on all systems that
// have (security) updates.
func (s *Server) updatesInstall(w http.ResponseWriter, r *http.Request) {
	id := r.PostFormValue("system")
	security := r.PostFormValue("security") == "on"
	reboot := r.PostFormValue("reboot") == "on"
	j := core.Job{Kind: core.JobUpdate, Spec: core.JobSpec{SecurityOnly: security, RebootIfNeeded: reboot}, Timeout: 2 * time.Hour}
	j.Name = "Install updates"
	if security {
		j.Name = "Install security updates"
	}
	if id == "all" {
		rows, _ := s.updateRows()
		for _, x := range rows {
			if x.Ready && (x.St.Security > 0 || (!security && x.St.Total > 0)) {
				j.Targets.Systems = append(j.Targets.Systems, x.Sys.ID)
			}
		}
		if len(j.Targets.Systems) == 0 {
			s.flash(r, "No system has updates to install.", true)
			http.Redirect(w, r, "/updates", http.StatusSeeOther)
			return
		}
	} else {
		sys, err := s.Core.System(id)
		if err != nil {
			s.notFound(w, r)
			return
		}
		j.Targets.Systems = []string{sys.ID}
		j.Name += " on " + sys.Name
	}
	if err := s.Core.ValidateJob(&j); err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/updates", http.StatusSeeOther)
		return
	}
	s.startRun(w, r, j, s.actor(r))
}

func (s *Server) updatesReboot(w http.ResponseWriter, r *http.Request) {
	sys, err := s.Core.System(r.PostFormValue("system"))
	if err != nil {
		s.notFound(w, r)
		return
	}
	if !s.recentAuth(w, r) {
		return
	}
	j := core.Job{Name: "Reboot " + sys.Name, Kind: core.JobReboot, Targets: core.JobTargets{Systems: []string{sys.ID}}}
	if err := s.Core.ValidateJob(&j); err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/updates/"+sys.ID, http.StatusSeeOther)
		return
	}
	s.startRun(w, r, j, s.actor(r))
}

// shortDuration writes 6h instead of 6h0m0s.
func shortDuration(d time.Duration) string {
	out := d.String()
	for _, suffix := range []string{"0s", "0m"} {
		if strings.HasSuffix(out, "m"+suffix) || strings.HasSuffix(out, "h"+suffix) {
			out = strings.TrimSuffix(out, suffix)
		}
	}
	return out
}
