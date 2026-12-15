// Package jobs runs Catherium's jobs (commands, package updates, reboots and
// file transfers) on managed systems, starts scheduled jobs and checks the
// systems for package updates.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/pkgmgr"
	"github.com/ArgonHC/Catherium/internal/spool"
	"github.com/ArgonHC/Catherium/internal/sshx"
)

// Triggers of a run.
const (
	TriggerManual   = "manual"
	TriggerSchedule = "schedule"
	TriggerAPI      = "api"
)

// Runner executes jobs.
type Runner struct {
	Core *core.Core
	Pool *sshx.Pool
	Log  *slog.Logger

	Workers     int           // systems worked on in parallel per run
	CheckEvery  time.Duration // package update checks (0 = off)
	Retain      time.Duration // run history
	MaxOutput   int           // bytes of output kept per system
	CheckLimit  time.Duration // time limit of one update check
	OnFinish    func()        // called after a run or check (e.g. to re-evaluate alerts)
	TempDir     func() string // Catherium's temporary directory for buffered transfers
	Now         func() time.Time
	checkSem    chan struct{}
	baseMu      sync.Mutex
	base        context.Context
	mu          sync.Mutex
	cancels     map[int64]context.CancelFunc
	sysLocks    map[string]*sync.Mutex
	checking    map[string]bool
	wg          sync.WaitGroup
	lastPruning time.Time
}

// New creates a runner.
func New(c *core.Core, p *sshx.Pool, log *slog.Logger) *Runner {
	return &Runner{Core: c, Pool: p, Log: log, Workers: 4, CheckEvery: 6 * time.Hour, Retain: 90 * 24 * time.Hour,
		MaxOutput: 256 << 10, CheckLimit: 10 * time.Minute, Now: time.Now,
		checkSem: make(chan struct{}, 2), cancels: map[int64]context.CancelFunc{}, sysLocks: map[string]*sync.Mutex{}, checking: map[string]bool{}}
}

func (r *Runner) ctx() context.Context {
	r.baseMu.Lock()
	defer r.baseMu.Unlock()
	if r.base == nil {
		return context.Background()
	}
	return r.base
}

// Run starts due jobs and update checks until ctx ends, then cancels
// running jobs and waits for them.
func (r *Runner) Run(ctx context.Context) {
	r.baseMu.Lock()
	r.base = ctx
	r.baseMu.Unlock()
	if err := r.Core.InterruptRuns(); err != nil {
		r.Log.Error("jobs: marking interrupted runs", "err", err)
	}
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		r.Tick()
		select {
		case <-ctx.Done():
			r.wg.Wait()
			return
		case <-t.C:
		}
	}
}

// Wait waits for running jobs and checks.
func (r *Runner) Wait() { r.wg.Wait() }

// Tick starts due scheduled jobs and update checks once.
func (r *Runner) Tick() {
	now := r.Now()
	if r.Core.Keys.Unsealed() {
		due, err := r.Core.DueJobs(now)
		if err != nil {
			r.Log.Error("jobs: listing due jobs", "err", err)
		}
		for _, j := range due {
			if err := r.Core.AdvanceJob(j.ID, now); err != nil {
				r.Log.Error("jobs: scheduling", "job", j.Name, "err", err)
				continue
			}
			if busy, _ := r.Core.RunningJob(j.ID); busy {
				r.Log.Warn("jobs: previous run still in progress, skipping this one", "job", j.Name)
				continue
			}
			if _, err := r.Start(j, TriggerSchedule, core.SystemActor); err != nil {
				r.Log.Error("jobs: starting scheduled job", "job", j.Name, "err", err)
			}
		}
		if r.CheckEvery > 0 {
			r.scheduleChecks(now)
		}
	}
	if now.Sub(r.lastPruning) >= time.Hour {
		r.lastPruning = now
		if err := r.Core.PruneRuns(now.Add(-r.Retain)); err != nil {
			r.Log.Error("jobs: pruning history", "err", err)
		}
		if r.TempDir != nil {
			spool.Cleanup(r.TempDir(), 24*time.Hour)
		}
	}
}

func (r *Runner) scheduleChecks(now time.Time) {
	systems, err := r.Core.Systems()
	if err != nil {
		return
	}
	st, err := r.Core.UpdateStatuses()
	if err != nil {
		return
	}
	var due []core.System
	for _, s := range systems {
		if !s.Enabled || !s.SSHReady() || (s.LastError != "" && s.LastErrorAt.After(s.LastSeen)) {
			continue
		}
		if u, ok := st[s.ID]; ok && now.Sub(u.Checked) < r.CheckEvery {
			continue
		}
		due = append(due, s)
	}
	r.CheckAsync(due)
}

// CheckAsync checks the systems for updates in the background.
func (r *Runner) CheckAsync(systems []core.System) {
	for _, s := range systems {
		r.mu.Lock()
		if r.checking[s.ID] {
			r.mu.Unlock()
			continue
		}
		r.checking[s.ID] = true
		r.mu.Unlock()
		r.wg.Add(1)
		go func(s core.System) {
			defer r.wg.Done()
			defer func() { r.mu.Lock(); delete(r.checking, s.ID); r.mu.Unlock() }()
			select {
			case r.checkSem <- struct{}{}:
			case <-r.ctx().Done():
				return
			}
			defer func() { <-r.checkSem }()
			if err := r.CheckUpdates(r.ctx(), s); err != nil {
				r.Log.Info("update check failed", "system", s.Name, "err", err)
			}
			if r.OnFinish != nil {
				r.OnFinish()
			}
		}(s)
	}
}

// Checking reports whether a check of the system is in progress.
func (r *Runner) Checking(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.checking[id]
}

func (r *Runner) lock(id string) *sync.Mutex {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.sysLocks[id]
	if m == nil {
		m = &sync.Mutex{}
		r.sysLocks[id] = m
	}
	return m
}

// CheckUpdates asks the system for available updates and stores the result.
func (r *Runner) CheckUpdates(ctx context.Context, s core.System) error {
	l := r.lock(s.ID)
	l.Lock()
	defer l.Unlock()
	res, err := r.Pool.RunTimeout(ctx, s, pkgmgr.Command(pkgmgr.ActionCheck), nil, 4<<20, r.CheckLimit)
	now := r.Now()
	if err != nil {
		if code := sshx.ExitCode(err); code > 0 {
			err = pkgmgr.Classify(code, string(res.Stderr))
		}
		if serr := r.Core.SaveUpdateError(s.ID, err, now); serr != nil {
			r.Log.Error("saving update check", "err", serr)
		}
		return err
	}
	rep, err := pkgmgr.Parse(string(res.Stdout))
	if err == nil {
		err = r.Core.SaveUpdateReport(s.ID, rep, now)
	} else {
		r.Core.SaveUpdateError(s.ID, err, now)
	}
	return err
}

// Cancel stops a running run.
func (r *Runner) Cancel(runID int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c := r.cancels[runID]; c != nil {
		c()
		return true
	}
	return false
}

type target struct {
	sys      core.System
	dst      core.System // transfers
	id, name string
	skip     string
}

func (r *Runner) targets(j core.Job) ([]target, error) {
	if j.Kind == core.JobTransfer {
		src, err := r.Core.System(j.Spec.Source)
		if err != nil {
			return nil, errors.New("the source system no longer exists")
		}
		dst, err := r.Core.System(j.Spec.Dest)
		if err != nil {
			return nil, errors.New("the destination system no longer exists")
		}
		t := target{sys: src, dst: dst, id: src.ID, name: src.Name + " → " + dst.Name}
		for _, s := range []core.System{src, dst} {
			if why := notReady(s); why != "" && t.skip == "" {
				t.skip = s.Name + ": " + why
			}
		}
		return []target{t}, nil
	}
	systems, err := r.Core.TargetSystems(j.Targets)
	if err != nil {
		return nil, err
	}
	if len(systems) == 0 {
		return nil, errors.New("no system matches the job's targets")
	}
	var out []target
	for _, s := range systems {
		out = append(out, target{sys: s, id: s.ID, name: s.Name, skip: notReady(s)})
	}
	return out, nil
}

func notReady(s core.System) string {
	switch {
	case !s.Enabled:
		return "the system is disabled"
	case !s.SSHEnabled:
		return "SSH is switched off for this system"
	case s.HostKeyStatus != core.HostKeyTrusted:
		return "the SSH host key is not confirmed"
	}
	return ""
}

// Start records a run of j and executes it in the background.
func (r *Runner) Start(j core.Job, trigger string, actor core.Actor) (int64, error) {
	if !r.Core.Keys.Unsealed() {
		return 0, errors.New("Catherium is sealed: unseal it first")
	}
	ts, err := r.targets(j)
	if err != nil {
		r.Core.Audit(actor, "job.run", j.Name, "trigger="+trigger, err)
		return 0, err
	}
	rts := make([]core.RunTarget, len(ts))
	for i, t := range ts {
		rts[i] = core.RunTarget{SystemID: t.id, Name: t.name}
	}
	id, err := r.Core.StartRun(j, trigger, actor, rts)
	r.Core.Audit(actor, "job.run", j.Name, fmt.Sprintf("run=%d trigger=%s kind=%s systems=%d", id, trigger, j.Kind, len(ts)), err)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithCancel(r.ctx())
	r.mu.Lock()
	r.cancels[id] = cancel
	r.mu.Unlock()
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer cancel()
		r.execute(ctx, id, j, ts)
		r.mu.Lock()
		delete(r.cancels, id)
		r.mu.Unlock()
		status, err := r.Core.FinishRun(id, ctx.Err() != nil && r.ctx().Err() == nil)
		if err != nil {
			r.Log.Error("jobs: finishing run", "run", id, "err", err)
		}
		r.Log.Info("job finished", "job", j.Name, "run", id, "status", status)
		if r.OnFinish != nil {
			r.OnFinish()
		}
	}()
	return id, nil
}

func (r *Runner) execute(ctx context.Context, runID int64, j core.Job, ts []target) {
	sem := make(chan struct{}, max(1, r.Workers))
	var wg sync.WaitGroup
	for _, t := range ts {
		if t.skip != "" {
			r.Core.FinishResult(runID, t.id, core.RunSkipped, 0, "", t.skip)
			continue
		}
		wg.Add(1)
		go func(t target) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				r.Core.FinishResult(runID, t.id, core.RunCanceled, 0, "", "canceled before it started")
				return
			}
			defer func() { <-sem }()
			r.runOne(ctx, runID, j, t)
		}(t)
	}
	wg.Wait()
}

func (r *Runner) runOne(ctx context.Context, runID int64, j core.Job, t target) {
	r.Core.StartResult(runID, t.id)
	out := &sshx.TailBuffer{Limit: r.MaxOutput}
	stop := make(chan struct{})
	flushed := make(chan struct{})
	go func() { // show progress while it runs
		defer close(flushed)
		tk := time.NewTicker(2 * time.Second)
		defer tk.Stop()
		last := ""
		for {
			select {
			case <-stop:
				return
			case <-tk.C:
				if s := out.String(); s != last {
					last = s
					r.Core.ProgressResult(runID, t.id, s)
				}
			}
		}
	}()
	var err error
	switch j.Kind {
	case core.JobCommand:
		err = r.Pool.RunStream(ctx, t.sys, "sh -c "+shq(j.Spec.Command), nil, out, j.Timeout)
	case core.JobUpdate:
		err = r.update(ctx, t.sys, j, out)
	case core.JobReboot:
		err = r.reboot(ctx, t.sys, out)
	case core.JobTransfer:
		err = r.transfer(ctx, runID, t.sys, t.dst, j, out)
	default:
		err = fmt.Errorf("unknown job type %q", j.Kind)
	}
	close(stop)
	<-flushed
	status, code, msg := core.RunOK, 0, ""
	if err != nil {
		status, code, msg = core.RunFailed, sshx.ExitCode(err), err.Error()
		var exit interface{ ExitStatus() int }
		if errors.As(err, &exit) {
			msg = fmt.Sprintf("exit code %d", code)
		}
		if ctx.Err() != nil && r.ctx().Err() == nil {
			status, msg = core.RunCanceled, "canceled"
		}
	}
	if code < 0 {
		code = 0
	}
	if ferr := r.Core.FinishResult(runID, t.id, status, code, out.String(), msg); ferr != nil {
		r.Log.Error("jobs: saving result", "run", runID, "err", ferr)
	}
}

func (r *Runner) update(ctx context.Context, s core.System, j core.Job, out io.Writer) error {
	l := r.lock(s.ID)
	l.Lock()
	action := pkgmgr.ActionUpgrade
	if j.Spec.SecurityOnly {
		action = pkgmgr.ActionUpgradeSecurity
	}
	var buf sshx.TailBuffer
	buf.Limit = 64 << 10
	err := r.Pool.RunStream(ctx, s, pkgmgr.Command(action), nil, io.MultiWriter(out, &buf), j.Timeout)
	if code := sshx.ExitCode(err); code > 0 {
		if cerr := pkgmgr.Classify(code, buf.String()); errors.Is(cerr, pkgmgr.ErrNotEnabled) || errors.Is(cerr, pkgmgr.ErrUnsupported) {
			err = cerr
		}
	}
	reboot, found := pkgmgr.ParseReboot(buf.String())
	if found {
		r.Core.SetRebootRequired(s.ID, reboot)
	}
	l.Unlock()
	defer r.CheckAsync([]core.System{s}) // refresh the list of updates
	if err != nil {
		return err
	}
	if j.Spec.RebootIfNeeded && reboot {
		fmt.Fprintln(out, "\n== A reboot is required: rebooting in one minute ==")
		return r.reboot(ctx, s, out)
	}
	return nil
}

func (r *Runner) reboot(ctx context.Context, s core.System, out io.Writer) error {
	err := r.Pool.RunStream(ctx, s, pkgmgr.Command(pkgmgr.ActionReboot), nil, out, 2*time.Minute)
	if code := sshx.ExitCode(err); code > 0 {
		if cerr := pkgmgr.Classify(code, ""); errors.Is(cerr, pkgmgr.ErrNotEnabled) {
			return fmt.Errorf("%w (exit code %d)", cerr, code)
		}
	}
	if err == nil {
		r.Core.SetRebootRequired(s.ID, false)
		fmt.Fprintln(out, "Reboot scheduled in one minute.")
	}
	return err
}

// shq quotes s for a POSIX shell.
func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
