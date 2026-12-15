package web

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/jobs"
)

// needsStepUp lists the job kinds that require a recent password and code
// confirmation: they run arbitrary commands, overwrite files or reboot.
func needsStepUp(kind string) bool {
	return kind == core.JobCommand || kind == core.JobTransfer || kind == core.JobReboot
}

// freshAuth reports whether the session confirmed the password recently.
func freshAuth(r *http.Request) bool {
	sess := sessionFrom(r)
	return sess != nil && time.Since(sess.ReauthAt) < 5*time.Minute
}

func (s *Server) jobsPage(w http.ResponseWriter, r *http.Request) {
	list, err := s.Core.Jobs()
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	runs, _ := s.Core.Runs("", 30)
	systems, _ := s.Core.Systems()
	s.render(w, r, "jobs", "Jobs", "jobs", map[string]any{"Jobs": list, "Runs": runs, "Names": systemNames(systems), "Kinds": core.JobKinds})
}

func systemNames(systems []core.System) map[string]string {
	m := map[string]string{}
	for _, x := range systems {
		m[x.ID] = x.Name
	}
	return m
}

func jobFromForm(r *http.Request) core.Job {
	r.ParseForm()
	f := r.PostForm
	j := core.Job{
		Name: f.Get("name"), Kind: f.Get("kind"), Schedule: f.Get("schedule"), Enabled: f.Get("enabled") == "on",
		Spec: core.JobSpec{
			Command: f.Get("command"), SecurityOnly: f.Get("security_only") == "on", RebootIfNeeded: f.Get("reboot_if_needed") == "on",
			Source: f.Get("source"), SourcePath: f.Get("source_path"), Dest: f.Get("dest"), DestPath: f.Get("dest_path"),
			Mode: f.Get("mode"), Delete: f.Get("delete") == "on", Buffer: f.Get("buffer") == "on" && f.Get("mode") == core.TransferRelay,
		},
		Targets: core.JobTargets{All: f.Get("all") == "on", Systems: f["systems"], Tags: strings.FieldsFunc(f.Get("tags"), func(r rune) bool { return r == ',' || r == ' ' })},
	}
	if f.Get("when") != "schedule" {
		j.Schedule = ""
	}
	if m, err := strconv.Atoi(f.Get("timeout")); err == nil {
		j.Timeout = time.Duration(m) * time.Minute
	}
	return j
}

func (s *Server) renderJob(w http.ResponseWriter, r *http.Request, j core.Job, isNew bool) {
	systems, _ := s.Core.Systems()
	var tags []string
	for _, x := range systems {
		for _, t := range x.Tags {
			if !slices.Contains(tags, t) {
				tags = append(tags, t)
			}
		}
	}
	slices.Sort(tags)
	title := "New job"
	var runs []core.JobRun
	if !isNew {
		title = j.Name
		runs, _ = s.Core.Runs(j.ID, 20)
	}
	if j.Timeout == 0 {
		j.Timeout = 30 * time.Minute
	}
	when := "manual"
	if j.Schedule != "" {
		when = "schedule"
	}
	s.render(w, r, "job_form", title, "jobs", map[string]any{
		"Job": j, "New": isNew, "Systems": systems, "Tags": tags, "Kinds": core.JobKinds, "Runs": runs, "When": when,
		"Minutes": int(j.Timeout / time.Minute), "Fresh": freshAuth(r), "StepUp": needsStepUp(j.Kind),
		"ReauthURL": "/reauth?next=" + url.QueryEscape(r.URL.RequestURI()),
		"Has":       func(list []string, v string) bool { return slices.Contains(list, v) },
	})
}

func (s *Server) jobNew(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	if !slices.ContainsFunc(core.JobKinds, func(k struct{ Name, Title string }) bool { return k.Name == kind }) {
		kind = core.JobCommand
	}
	j := core.Job{Kind: kind, Enabled: true, Spec: core.JobSpec{Mode: core.TransferRelay}}
	if id := r.URL.Query().Get("system"); id != "" {
		j.Targets.Systems = []string{id}
		j.Spec.Source = id
	}
	s.renderJob(w, r, j, true)
}

// saveOrRun handles the job form: "save" stores the job, "run" runs the
// form's content once without saving it.
func (s *Server) saveOrRun(w http.ResponseWriter, r *http.Request, j core.Job, isNew bool) {
	action := r.PostFormValue("action")
	if needsStepUp(j.Kind) && !freshAuth(r) {
		w.WriteHeader(http.StatusForbidden)
		s.flash(r, "For commands, transfers and reboots Catherium asks for your password and code again: use \"Confirm identity\" below, then press the button again. Your input is kept.", true)
		s.renderJob(w, r, j, isNew)
		return
	}
	actor := s.actor(r)
	if action == "run" {
		adhoc := j
		adhoc.ID = ""
		if adhoc.Name == "" {
			adhoc.Name = core.KindTitle(adhoc.Kind)
		}
		if err := s.Core.ValidateJob(&adhoc); err != nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			s.flashErr(r, err)
			s.renderJob(w, r, j, isNew)
			return
		}
		s.startRun(w, r, adhoc, actor)
		return
	}
	id, err := s.Core.SaveJob(actor, j)
	if err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.flashErr(r, err)
		s.renderJob(w, r, j, isNew)
		return
	}
	if action == "save-run" {
		saved, err := s.Core.Job(id)
		if err == nil {
			s.startRun(w, r, saved, actor)
			return
		}
	}
	s.flash(r, "Job saved.", false)
	http.Redirect(w, r, "/jobs/"+id, http.StatusSeeOther)
}

func (s *Server) startRun(w http.ResponseWriter, r *http.Request, j core.Job, actor core.Actor) {
	if s.Jobs == nil {
		s.fail(w, r, http.StatusServiceUnavailable, "The job runner is not running.")
		return
	}
	id, err := s.Jobs.Start(j, jobs.TriggerManual, actor)
	if err != nil {
		s.flashErr(r, err)
		back := "/jobs"
		if j.ID != "" {
			back = "/jobs/" + j.ID
		}
		if ref, perr := url.Parse(r.Referer()); perr == nil && ref.Host == r.Host && isLocalPath(ref.Path) {
			back = ref.RequestURI()
		}
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/jobs/runs/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

func (s *Server) jobCreate(w http.ResponseWriter, r *http.Request) {
	s.saveOrRun(w, r, jobFromForm(r), true)
}

func (s *Server) jobEdit(w http.ResponseWriter, r *http.Request) {
	j, err := s.Core.Job(r.PathValue("id"))
	if err != nil {
		s.notFound(w, r)
		return
	}
	s.renderJob(w, r, j, false)
}

func (s *Server) jobUpdate(w http.ResponseWriter, r *http.Request) {
	old, err := s.Core.Job(r.PathValue("id"))
	if err != nil {
		s.notFound(w, r)
		return
	}
	j := jobFromForm(r)
	j.ID = old.ID
	j.Kind = old.Kind // the kind of a saved job does not change
	s.saveOrRun(w, r, j, false)
}

func (s *Server) jobDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.Core.DeleteJob(s.actor(r), r.PathValue("id")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Job deleted. Its run history stays available.", false)
	}
	http.Redirect(w, r, "/jobs", http.StatusSeeOther)
}

func (s *Server) jobRun(w http.ResponseWriter, r *http.Request) {
	j, err := s.Core.Job(r.PathValue("id"))
	if err != nil {
		s.notFound(w, r)
		return
	}
	if needsStepUp(j.Kind) && !s.recentAuth(w, r) {
		return
	}
	s.startRun(w, r, j, s.actor(r))
}

func (s *Server) runPage(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	run, err := s.Core.Run(id)
	if err != nil {
		s.notFound(w, r)
		return
	}
	systems, _ := s.Core.Systems()
	var job *core.Job
	if run.JobID != "" {
		if j, err := s.Core.Job(run.JobID); err == nil {
			job = &j
		}
	}
	s.render(w, r, "job_run", "Run #"+r.PathValue("id"), "jobs", map[string]any{"Run": run, "Job": job, "Names": systemNames(systems)})
}

func (s *Server) runCancel(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if s.Jobs != nil && s.Jobs.Cancel(id) {
		s.Core.Audit(s.actor(r), "job.cancel", "run "+r.PathValue("id"), "", nil)
		s.flash(r, "Canceling: running commands are stopped.", false)
	} else {
		s.flash(r, "The run is not running anymore.", true)
	}
	http.Redirect(w, r, "/jobs/runs/"+r.PathValue("id"), http.StatusSeeOther)
}
