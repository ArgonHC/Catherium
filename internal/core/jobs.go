package core

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ArgonHC/Catherium/internal/cron"
	"github.com/ArgonHC/Catherium/internal/keystore"
	"github.com/ArgonHC/Catherium/internal/store"
)

// Job kinds.
const (
	JobCommand  = "command"  // a shell script, run as the service user
	JobUpdate   = "update"   // install package updates (catherium-pkg)
	JobReboot   = "reboot"   // reboot (catherium-pkg)
	JobTransfer = "transfer" // copy files from one system to another
)

// JobKinds lists the kinds with a title for the UI.
var JobKinds = []struct{ Name, Title string }{
	{JobCommand, "Run a command"},
	{JobUpdate, "Install package updates"},
	{JobReboot, "Reboot"},
	{JobTransfer, "Transfer files"},
}

// Transfer modes.
const (
	TransferRelay  = "relay"  // streamed through Catherium (tar over two SSH sessions)
	TransferDirect = "direct" // rsync from source to destination with a one-time key
)

// Run and result states.
const (
	RunPending     = "pending"
	RunRunning     = "running"
	RunOK          = "ok"
	RunFailed      = "failed"
	RunPartial     = "partial" // some systems failed
	RunSkipped     = "skipped" // system disabled, unreachable or not ready
	RunInterrupted = "interrupted"
	RunCanceled    = "canceled"
)

// JobSpec holds the kind-specific settings.
type JobSpec struct {
	Command        string `json:"command,omitempty"`
	SecurityOnly   bool   `json:"security_only,omitempty"`
	RebootIfNeeded bool   `json:"reboot_if_needed,omitempty"`
	Source         string `json:"source,omitempty"` // system ID
	SourcePath     string `json:"source_path,omitempty"`
	Dest           string `json:"dest,omitempty"` // system ID
	DestPath       string `json:"dest_path,omitempty"`
	Mode           string `json:"mode,omitempty"`
	Delete         bool   `json:"delete,omitempty"`
	Buffer         bool   `json:"buffer,omitempty"` // relay: copy into Catherium's temporary directory first
}

// JobTargets selects the systems of a command, update or reboot job.
type JobTargets struct {
	All     bool     `json:"all,omitempty"`
	Systems []string `json:"systems,omitempty"`
	Tags    []string `json:"tags,omitempty"`
}

// Empty reports whether nothing is selected.
func (t JobTargets) Empty() bool { return !t.All && len(t.Systems) == 0 && len(t.Tags) == 0 }

// Job is a saved task, run on demand or on a schedule.
type Job struct {
	ID        string
	Name      string
	Kind      string
	Spec      JobSpec
	Targets   JobTargets
	Schedule  string // cron expression, "" = only on demand
	Timeout   time.Duration
	Enabled   bool
	Created   time.Time
	Updated   time.Time
	CreatedBy string
	NextRun   time.Time

	LastRunID   int64
	LastStatus  string
	LastStarted time.Time
}

// KindTitle returns the human-readable kind.
func KindTitle(kind string) string {
	for _, k := range JobKinds {
		if k.Name == kind {
			return k.Title
		}
	}
	return kind
}

// Limits for jobs.
const (
	MaxCommandSize = 64 << 10
	MinJobTimeout  = time.Minute
	MaxJobTimeout  = 24 * time.Hour
)

var unsafePathRe = func(p string) bool {
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func checkPath(p, what string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" || !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("the %s must be an absolute path", what)
	}
	if len(p) > 4096 || !utf8.ValidString(p) || unsafePathRe(p) {
		return "", fmt.Errorf("the %s contains invalid characters", what)
	}
	c := path.Clean(p)
	if c == "/" && what == "source path" {
		return "", errors.New("copying the whole file system is not supported: choose a directory")
	}
	return c, nil
}

// Validate checks and normalises a job (or an ad-hoc run).
func (c *Core) ValidateJob(j *Job) error {
	j.Name = strings.TrimSpace(j.Name)
	if j.Name == "" || len(j.Name) > 100 {
		return errors.New("enter a name (max. 100 characters)")
	}
	if j.Timeout == 0 {
		j.Timeout = 30 * time.Minute
	}
	if j.Timeout < MinJobTimeout || j.Timeout > MaxJobTimeout {
		return errors.New("the time limit must be between 1 minute and 24 hours")
	}
	j.Schedule = strings.Join(strings.Fields(j.Schedule), " ")
	if j.Schedule != "" {
		sc, err := cron.Parse(j.Schedule)
		if err != nil {
			return err
		}
		if _, err := sc.Next(time.Now()); err != nil {
			return err
		}
	}
	sp := &j.Spec
	switch j.Kind {
	case JobCommand:
		*sp = JobSpec{Command: strings.ReplaceAll(sp.Command, "\r\n", "\n")}
		if strings.TrimSpace(sp.Command) == "" {
			return errors.New("enter the command to run")
		}
		if len(sp.Command) > MaxCommandSize || strings.ContainsRune(sp.Command, 0) || !utf8.ValidString(sp.Command) {
			return errors.New("the command is too long (max. 64 KiB) or contains invalid characters")
		}
	case JobUpdate:
		*sp = JobSpec{SecurityOnly: sp.SecurityOnly, RebootIfNeeded: sp.RebootIfNeeded}
	case JobReboot:
		*sp = JobSpec{}
	case JobTransfer:
		*sp = JobSpec{Source: sp.Source, SourcePath: sp.SourcePath, Dest: sp.Dest, DestPath: sp.DestPath, Mode: sp.Mode, Delete: sp.Delete, Buffer: sp.Buffer}
		j.Targets = JobTargets{}
		if sp.Source == "" || sp.Dest == "" {
			return errors.New("choose the source and the destination system")
		}
		if sp.Source == sp.Dest {
			return errors.New("source and destination must be different systems")
		}
		for _, id := range []string{sp.Source, sp.Dest} {
			if _, err := c.System(id); err != nil {
				return errors.New("unknown system in the transfer")
			}
		}
		var err error
		if sp.SourcePath, err = checkPath(sp.SourcePath, "source path"); err != nil {
			return err
		}
		if sp.DestPath, err = checkPath(sp.DestPath, "destination directory"); err != nil {
			return err
		}
		switch sp.Mode {
		case TransferRelay:
			if sp.Delete {
				return errors.New("deleting extra files at the destination needs the direct (rsync) mode")
			}
		case TransferDirect:
			if sp.Buffer {
				return errors.New("buffering on Catherium is only possible in the relay mode")
			}
		default:
			return errors.New("choose a transfer mode")
		}
		return nil
	default:
		return errors.New("unknown job type")
	}
	// Targets of the other kinds.
	t := &j.Targets
	if t.All {
		t.Systems, t.Tags = nil, nil
	}
	tags, err := parseTags(strings.Join(t.Tags, ","))
	if err != nil {
		return err
	}
	t.Tags = tags
	systems, err := c.Systems()
	if err != nil {
		return err
	}
	var ids []string
	for _, id := range t.Systems {
		if slices.ContainsFunc(systems, func(s System) bool { return s.ID == id }) && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	t.Systems = ids
	if t.Empty() {
		return errors.New("choose at least one system or tag")
	}
	return nil
}

// TargetSystems resolves the targets to systems (sorted by name), including
// disabled ones, which the runner reports as skipped.
func (c *Core) TargetSystems(t JobTargets) ([]System, error) {
	all, err := c.Systems()
	if err != nil {
		return nil, err
	}
	var out []System
	for _, s := range all {
		match := t.All || slices.Contains(t.Systems, s.ID)
		for _, tag := range t.Tags {
			match = match || slices.Contains(s.Tags, tag)
		}
		if match {
			out = append(out, s)
		}
	}
	return out, nil
}

func describeJob(j Job) string {
	d := fmt.Sprintf("kind=%s schedule=%q enabled=%v timeout=%s", j.Kind, j.Schedule, j.Enabled, j.Timeout)
	switch j.Kind {
	case JobCommand:
		cmd := j.Spec.Command
		if len(cmd) > 1000 {
			cmd = cmd[:1000] + "…"
		}
		d += fmt.Sprintf(" command=%q", cmd)
	case JobUpdate:
		d += fmt.Sprintf(" security_only=%v reboot_if_needed=%v", j.Spec.SecurityOnly, j.Spec.RebootIfNeeded)
	case JobTransfer:
		d += fmt.Sprintf(" %s:%s -> %s:%s mode=%s delete=%v buffer=%v", j.Spec.Source, j.Spec.SourcePath, j.Spec.Dest, j.Spec.DestPath, j.Spec.Mode, j.Spec.Delete, j.Spec.Buffer)
	}
	if j.Kind != JobTransfer {
		d += fmt.Sprintf(" targets(all=%v systems=%v tags=%v)", j.Targets.All, j.Targets.Systems, j.Targets.Tags)
	}
	return d
}

func nextRun(schedule string, enabled bool, from time.Time) int64 {
	if schedule == "" || !enabled {
		return 0
	}
	sc, err := cron.Parse(schedule)
	if err != nil {
		return 0
	}
	t, err := sc.Next(from)
	if err != nil {
		return 0
	}
	return t.Unix()
}

// SaveJob creates (empty ID) or updates a job and returns its ID.
func (c *Core) SaveJob(actor Actor, j Job) (string, error) {
	action := "job.update"
	if j.ID == "" {
		action = "job.create"
	}
	err := func() error {
		if err := c.ValidateJob(&j); err != nil {
			return err
		}
		spec, _ := json.Marshal(j.Spec)
		targets, _ := json.Marshal(j.Targets)
		now := time.Now()
		next := nextRun(j.Schedule, j.Enabled, now)
		if j.ID == "" {
			j.ID = keystore.RandomID()
			_, err := c.DB.Exec(`INSERT INTO jobs(id, name, kind, spec, targets, schedule, timeout, enabled, created, updated, created_by, next_run) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
				j.ID, j.Name, j.Kind, string(spec), string(targets), j.Schedule, int64(j.Timeout.Seconds()), j.Enabled, now.Unix(), now.Unix(), actor.Name, next)
			return uniqueErr(err, "job")
		}
		res, err := c.DB.Exec(`UPDATE jobs SET name = ?, kind = ?, spec = ?, targets = ?, schedule = ?, timeout = ?, enabled = ?, updated = ?, next_run = ? WHERE id = ?`,
			j.Name, j.Kind, string(spec), string(targets), j.Schedule, int64(j.Timeout.Seconds()), j.Enabled, now.Unix(), next, j.ID)
		if err != nil {
			return uniqueErr(err, "job")
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return store.ErrNotFound
		}
		return nil
	}()
	c.Audit(actor, action, j.Name, describeJob(j), err)
	return j.ID, err
}

// DeleteJob deletes a job; its run history stays.
func (c *Core) DeleteJob(actor Actor, id string) error {
	j, err := c.Job(id)
	if err != nil {
		return err
	}
	_, err = c.DB.Exec(`DELETE FROM jobs WHERE id = ?`, id)
	c.Audit(actor, "job.delete", j.Name, "", err)
	return err
}

const jobCols = `j.id, j.name, j.kind, j.spec, j.targets, j.schedule, j.timeout, j.enabled, j.created, j.updated, j.created_by, j.next_run,
	COALESCE(r.id, 0), COALESCE(r.status, ''), COALESCE(r.started, 0)`

const jobFrom = ` FROM jobs j LEFT JOIN job_runs r ON r.id = (SELECT MAX(id) FROM job_runs WHERE job_id = j.id)`

func scanJob(row interface{ Scan(...any) error }) (Job, error) {
	var j Job
	var spec, targets string
	var timeout, created, updated, next, lastStarted int64
	err := row.Scan(&j.ID, &j.Name, &j.Kind, &spec, &targets, &j.Schedule, &timeout, &j.Enabled, &created, &updated, &j.CreatedBy, &next,
		&j.LastRunID, &j.LastStatus, &lastStarted)
	if err != nil {
		return j, store.NotFound(err)
	}
	json.Unmarshal([]byte(spec), &j.Spec)
	json.Unmarshal([]byte(targets), &j.Targets)
	j.Timeout = time.Duration(timeout) * time.Second
	j.Created, j.Updated, j.NextRun, j.LastStarted = unixOrZero(created), unixOrZero(updated), unixOrZero(next), unixOrZero(lastStarted)
	return j, nil
}

// Job returns one job.
func (c *Core) Job(id string) (Job, error) {
	return scanJob(c.DB.QueryRow(`SELECT `+jobCols+jobFrom+` WHERE j.id = ?`, id))
}

func (c *Core) queryJobs(where string, args ...any) ([]Job, error) {
	rows, err := c.DB.Query(`SELECT `+jobCols+jobFrom+` `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// Jobs returns all jobs by name.
func (c *Core) Jobs() ([]Job, error) { return c.queryJobs(`ORDER BY j.name COLLATE NOCASE`) }

// DueJobs returns enabled scheduled jobs whose next run is due.
func (c *Core) DueJobs(now time.Time) ([]Job, error) {
	return c.queryJobs(`WHERE j.enabled = 1 AND j.schedule != '' AND j.next_run > 0 AND j.next_run <= ? ORDER BY j.next_run`, now.Unix())
}

// AdvanceJob sets the next run of a scheduled job after now.
func (c *Core) AdvanceJob(id string, now time.Time) error {
	j, err := c.Job(id)
	if err != nil {
		return err
	}
	_, err = c.DB.Exec(`UPDATE jobs SET next_run = ? WHERE id = ?`, nextRun(j.Schedule, j.Enabled, now), id)
	return err
}

// ---- runs ------------------------------------------------------------------

// JobRun is one execution of a job or of an ad-hoc task.
type JobRun struct {
	ID       int64
	JobID    string // "" for ad-hoc runs
	Name     string
	Kind     string
	Spec     JobSpec
	Trigger  string // "manual", "schedule"
	Actor    string
	Started  time.Time
	Finished time.Time
	Status   string
	Results  []JobResult
	Counts   map[string]int
}

// Running reports whether the run has not finished.
func (r JobRun) Running() bool { return r.Status == RunRunning || r.Status == RunPending }

// Duration of the run so far.
func (r JobRun) Duration() time.Duration {
	if r.Finished.IsZero() {
		return time.Since(r.Started)
	}
	return r.Finished.Sub(r.Started)
}

// JobResult is the outcome on one system.
type JobResult struct {
	RunID    int64
	SystemID string
	Name     string
	Started  time.Time
	Finished time.Time
	Status   string
	ExitCode int
	Output   string
	Error    string
}

// Duration on this system.
func (r JobResult) Duration() time.Duration {
	if r.Started.IsZero() {
		return 0
	}
	if r.Finished.IsZero() {
		return time.Since(r.Started)
	}
	return r.Finished.Sub(r.Started)
}

// RunTarget is a system (or, for transfers, a source and destination pair)
// that a run works on.
type RunTarget struct {
	SystemID string
	Name     string
}

// StartRun records a new run with a pending result per target.
func (c *Core) StartRun(j Job, trigger string, actor Actor, targets []RunTarget) (int64, error) {
	spec, _ := json.Marshal(j.Spec)
	var id int64
	err := c.DB.Tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`INSERT INTO job_runs(job_id, name, kind, spec, trigger, actor, started, status) VALUES(?,?,?,?,?,?,?,?)`,
			j.ID, j.Name, j.Kind, string(spec), trigger, actor.Name, time.Now().UnixMilli(), RunRunning)
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		for _, t := range targets {
			if _, err := tx.Exec(`INSERT INTO job_results(run_id, system_id, name, status) VALUES(?,?,?,?)`, id, t.SystemID, t.Name, RunPending); err != nil {
				return err
			}
		}
		return nil
	})
	return id, err
}

// StartResult marks a target as running.
func (c *Core) StartResult(runID int64, systemID string) error {
	_, err := c.DB.Exec(`UPDATE job_results SET status = ?, started = ? WHERE run_id = ? AND system_id = ?`, RunRunning, time.Now().UnixMilli(), runID, systemID)
	return err
}

// ProgressResult stores the output so far of a running target.
func (c *Core) ProgressResult(runID int64, systemID, output string) error {
	_, err := c.DB.Exec(`UPDATE job_results SET output = ? WHERE run_id = ? AND system_id = ? AND status = ?`, output, runID, systemID, RunRunning)
	return err
}

// FinishResult stores the outcome on one target.
func (c *Core) FinishResult(runID int64, systemID, status string, exit int, output, errMsg string) error {
	now := time.Now().UnixMilli()
	_, err := c.DB.Exec(`UPDATE job_results SET status = ?, exit_code = ?, output = ?, error = ?, finished = ?,
		started = CASE WHEN started = 0 THEN ? ELSE started END WHERE run_id = ? AND system_id = ?`,
		status, exit, output, clipStr(errMsg, 4000), now, now, runID, systemID)
	return err
}

// FinishRun derives the run status from its results and returns it.
func (c *Core) FinishRun(runID int64, canceled bool) (string, error) {
	r, err := c.Run(runID)
	if err != nil {
		return "", err
	}
	ok, bad := 0, 0
	for _, res := range r.Results {
		switch res.Status {
		case RunOK:
			ok++
		case RunSkipped:
		default:
			bad++
		}
	}
	status := RunOK
	switch {
	case canceled:
		status = RunCanceled
	case bad > 0 && ok == 0:
		status = RunFailed
	case bad > 0:
		status = RunPartial
	case ok == 0 && len(r.Results) > 0:
		status = RunFailed // everything skipped
	}
	_, err = c.DB.Exec(`UPDATE job_runs SET status = ?, finished = ? WHERE id = ?`, status, time.Now().UnixMilli(), runID)
	return status, err
}

// InterruptRuns marks runs left over from a previous process as interrupted.
func (c *Core) InterruptRuns() error {
	now := time.Now().UnixMilli()
	return c.DB.Tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE job_results SET status = ?, finished = ?, error = 'Catherium was restarted while this was running' WHERE status IN (?, ?)`,
			RunInterrupted, now, RunPending, RunRunning); err != nil {
			return err
		}
		_, err := tx.Exec(`UPDATE job_runs SET status = ?, finished = ? WHERE status IN (?, ?)`, RunInterrupted, now, RunPending, RunRunning)
		return err
	})
}

func millisOrZero(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v)
}

const runCols = `id, job_id, name, kind, spec, trigger, actor, started, finished, status`

func scanRun(row interface{ Scan(...any) error }) (JobRun, error) {
	var r JobRun
	var spec string
	var started, finished int64
	if err := row.Scan(&r.ID, &r.JobID, &r.Name, &r.Kind, &spec, &r.Trigger, &r.Actor, &started, &finished, &r.Status); err != nil {
		return r, store.NotFound(err)
	}
	json.Unmarshal([]byte(spec), &r.Spec)
	r.Started, r.Finished = millisOrZero(started), millisOrZero(finished)
	return r, nil
}

// Run returns a run with its results.
func (c *Core) Run(id int64) (JobRun, error) {
	r, err := scanRun(c.DB.QueryRow(`SELECT `+runCols+` FROM job_runs WHERE id = ?`, id))
	if err != nil {
		return r, err
	}
	rows, err := c.DB.Query(`SELECT run_id, system_id, name, started, finished, status, exit_code, output, error FROM job_results WHERE run_id = ? ORDER BY name COLLATE NOCASE`, id)
	if err != nil {
		return r, err
	}
	defer rows.Close()
	r.Counts = map[string]int{}
	for rows.Next() {
		var x JobResult
		var st, fin int64
		if err := rows.Scan(&x.RunID, &x.SystemID, &x.Name, &st, &fin, &x.Status, &x.ExitCode, &x.Output, &x.Error); err != nil {
			return r, err
		}
		x.Started, x.Finished = millisOrZero(st), millisOrZero(fin)
		r.Results = append(r.Results, x)
		r.Counts[x.Status]++
	}
	return r, rows.Err()
}

// Runs returns recent runs (of one job when jobID is set), newest first,
// with result counts but without output.
func (c *Core) Runs(jobID string, limit int) ([]JobRun, error) {
	if jobID != "" {
		return c.queryRuns(`WHERE job_id = ?`, limit, jobID)
	}
	return c.queryRuns(``, limit)
}

// SystemRuns returns recent runs that worked on the system.
func (c *Core) SystemRuns(systemID string, limit int) ([]JobRun, error) {
	return c.queryRuns(`WHERE id IN (SELECT run_id FROM job_results WHERE system_id = ?)`, limit, systemID)
}

func (c *Core) queryRuns(where string, limit int, args ...any) ([]JobRun, error) {
	rows, err := c.DB.Query(`SELECT `+runCols+` FROM job_runs `+where+` ORDER BY id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	var out []JobRun
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		r.Counts = map[string]int{}
		out = append(out, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(out) == 0 {
		return out, err
	}
	idx := map[int64]int{}
	ids := make([]string, len(out))
	for i, r := range out {
		idx[r.ID] = i
		ids[i] = fmt.Sprint(r.ID)
	}
	cr, err := c.DB.Query(`SELECT run_id, status, COUNT(*) FROM job_results WHERE run_id IN (` + strings.Join(ids, ",") + `) GROUP BY run_id, status`)
	if err != nil {
		return nil, err
	}
	defer cr.Close()
	for cr.Next() {
		var id int64
		var st string
		var n int
		if err := cr.Scan(&id, &st, &n); err != nil {
			return nil, err
		}
		out[idx[id]].Counts[st] = n
	}
	return out, cr.Err()
}

// RunningJob reports whether a run of the job is in progress.
func (c *Core) RunningJob(jobID string) (bool, error) {
	var n int
	err := c.DB.QueryRow(`SELECT COUNT(*) FROM job_runs WHERE job_id = ? AND status IN (?, ?)`, jobID, RunPending, RunRunning).Scan(&n)
	return n > 0, err
}

// PruneRuns deletes finished runs started before the cutoff.
func (c *Core) PruneRuns(before time.Time) error {
	_, err := c.DB.Exec(`DELETE FROM job_runs WHERE started < ? AND status NOT IN (?, ?)`, before.UnixMilli(), RunPending, RunRunning)
	return err
}
