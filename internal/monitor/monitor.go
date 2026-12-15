// Package monitor evaluates alert conditions after every collector round
// and once a minute, keeps the alerts table in step and hands state changes
// to the notification targets selected by the rules.
package monitor

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/notify"
	"github.com/ArgonHC/Catherium/internal/snmp"
)

// Sender delivers one message (notify.Sender in production).
type Sender interface {
	Send(ctx context.Context, kind string, c notify.Config, m notify.Message) error
}

// Monitor evaluates alerts and dispatches notifications.
type Monitor struct {
	Core    *core.Core
	Sender  Sender
	Log     *slog.Logger
	BaseURL string
	// CertExpiry returns when Catherium's HTTPS certificate expires (zero = unknown).
	CertExpiry func() time.Time
	// UpdateAvailable returns the newer release tag, or "".
	UpdateAvailable func() string
	// BackupError returns the error of the last scheduled backup, or "".
	BackupError func() string
	// CertError returns a problem with automatic certificate renewal, or "".
	CertError func() string
	// Fresh is how old data may be before checks on it are skipped.
	Fresh time.Duration
	// Retries are the waits between delivery attempts.
	Retries []time.Duration
	// Now is replaceable in tests.
	Now func() time.Time

	trigger     chan struct{}
	mu          sync.Mutex // serialises Evaluate
	sealedSince time.Time
	sem         chan struct{}
	wg          sync.WaitGroup
}

// New creates a monitor.
func New(c *core.Core, s Sender, log *slog.Logger, baseURL string) *Monitor {
	return &Monitor{Core: c, Sender: s, Log: log, BaseURL: strings.TrimRight(baseURL, "/"),
		Fresh: 15 * time.Minute, Retries: []time.Duration{30 * time.Second, 2 * time.Minute},
		Now: time.Now, trigger: make(chan struct{}, 1), sem: make(chan struct{}, 4)}
}

// Trigger asks for an evaluation soon (non-blocking).
func (m *Monitor) Trigger() {
	select {
	case m.trigger <- struct{}{}:
	default:
	}
}

// Run evaluates until ctx is cancelled and then waits for pending deliveries.
func (m *Monitor) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	defer m.wg.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.trigger:
		case <-prune.C:
			if err := m.Core.PruneAlerts(90 * 24 * time.Hour); err != nil {
				m.Log.Error("pruning alerts", "err", err)
			}
			continue
		}
		m.Evaluate(ctx)
	}
}

// Evaluate checks all conditions once and dispatches notifications.
func (m *Monitor) Evaluate(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.Now()
	th := m.Core.Settings().Thresholds
	systems, err := m.Core.Systems()
	if err != nil {
		m.Log.Error("monitor: listing systems", "err", err)
		return
	}
	latest, err := m.Core.LatestSamples()
	if err != nil {
		m.Log.Error("monitor: reading samples", "err", err)
		return
	}
	severeLast, severeCount, err := m.Core.SyslogSevere(now.Add(-15 * time.Minute))
	if err != nil {
		m.Log.Error("monitor: reading syslog", "err", err)
	}
	updates, uerr := m.Core.UpdateStatuses()
	if uerr != nil {
		m.Log.Error("monitor: reading update status", "err", uerr)
	}
	var changes []core.AlertChange
	byID := map[string]*core.System{}
	for i := range systems {
		s := &systems[i]
		byID[s.ID] = s
		if !s.Enabled {
			if err := m.Core.ResolveSystemAlerts(s.ID); err != nil {
				m.Log.Error("monitor: resolving alerts", "err", err)
			}
			continue
		}
		evaluated, conds := m.checkSystem(*s, latest[s.ID], th, now)
		if err == nil {
			evaluated = append(evaluated, "system.syslog")
			if n := severeCount[s.ID]; n > 0 {
				e := severeLast[s.ID]
				detail := e.Msg
				if e.App != "" {
					detail = e.App + ": " + detail
				}
				conds = append(conds, cond("system.syslog", "", core.SevWarning,
					fmt.Sprintf("%d critical syslog message(s) in the last 15 minutes", n), detail))
			}
		}
		if u, ok := updates[s.ID]; ok && uerr == nil {
			ev, cs := updateConditions(u)
			evaluated, conds = append(evaluated, ev...), append(conds, cs...)
		}
		ch, err := m.Core.SyncAlerts(s.ID, evaluated, conds, now)
		if err != nil {
			m.Log.Error("monitor: saving alerts", "system", s.Name, "err", err)
			continue
		}
		changes = append(changes, ch...)
	}
	evaluated, conds := m.checkCatherium(systems, th, now)
	if ev, cs := m.jobConditions(); ev != nil {
		evaluated, conds = append(evaluated, ev...), append(conds, cs...)
	}
	if ch, err := m.Core.SyncAlerts("", evaluated, conds, now); err != nil {
		m.Log.Error("monitor: saving alerts", "err", err)
	} else {
		changes = append(changes, ch...)
	}
	m.dispatch(ctx, changes, byID, now)
}

// updateConditions turns the last update check into conditions. A failed
// check keeps the alerts as they are, unless update management is missing.
func updateConditions(u core.UpdateStatus) ([]string, []core.Condition) {
	if u.Error != "" && !u.NotEnabled() && !u.Unsupported() {
		return nil, nil
	}
	evaluated := []string{"updates.security", "updates.available", "updates.reboot"}
	var conds []core.Condition
	if u.Security > 0 {
		conds = append(conds, cond("updates.security", "", core.SevWarning, fmt.Sprintf("%d security update(s) available", u.Security),
			fmt.Sprintf("%d update(s) in total. Install them on the Updates page.", u.Total)))
	}
	if n := u.Total - u.Security; n > 0 {
		conds = append(conds, cond("updates.available", "", core.SevInfo, fmt.Sprintf("%d package update(s) available", n), ""))
	}
	if u.Reboot {
		conds = append(conds, cond("updates.reboot", "", core.SevWarning, "A reboot is required to finish updates", "Updated packages (for example the kernel) take effect after a reboot."))
	}
	return evaluated, conds
}

// jobConditions reports saved jobs whose last run did not succeed.
func (m *Monitor) jobConditions() ([]string, []core.Condition) {
	jobs, err := m.Core.Jobs()
	if err != nil {
		m.Log.Error("monitor: reading jobs", "err", err)
		return nil, nil
	}
	var conds []core.Condition
	for _, j := range jobs {
		if !j.Enabled {
			continue
		}
		switch j.LastStatus {
		case core.RunFailed, core.RunPartial, core.RunInterrupted:
			what := map[string]string{core.RunFailed: "failed", core.RunPartial: "failed on some systems", core.RunInterrupted: "was interrupted"}[j.LastStatus]
			conds = append(conds, cond("job.failed", j.ID, core.SevWarning, fmt.Sprintf("Job %q %s", j.Name, what),
				fmt.Sprintf("Run #%d started %s. Details: %s/jobs/runs/%d", j.LastRunID, j.LastStarted.Format("2006-01-02 15:04"), m.BaseURL, j.LastRunID)))
		}
	}
	return []string{"job.failed"}, conds
}

func cond(event, key, sev, summary, detail string) core.Condition {
	return core.Condition{Event: event, Key: key, Severity: sev, Summary: summary, Detail: detail}
}

func level(v, warn, crit float64) string {
	switch {
	case crit > 0 && v >= crit:
		return core.SevCritical
	case warn > 0 && v >= warn:
		return core.SevWarning
	}
	return ""
}

func (m *Monitor) checkSystem(s core.System, smp core.Sample, th core.Thresholds, now time.Time) ([]string, []core.Condition) {
	evaluated := []string{"system.down", "system.hostkey", "system.snmp"}
	var conds []core.Condition

	// Reachability.
	down := false
	since := s.LastSeen
	if since.IsZero() {
		since = s.Created
	}
	if s.LastError != "" && s.LastErrorAt.After(s.LastSeen) && now.Sub(since) >= time.Duration(th.DownMinutes)*time.Minute {
		down = true
		what := "since " + since.Format("2006-01-02 15:04 MST")
		if s.LastSeen.IsZero() {
			what = "never reached"
		}
		conds = append(conds, cond("system.down", "", core.SevCritical, "System is unreachable ("+what+")", s.LastError))
	}
	if s.SSHEnabled && s.HostKeyStatus == core.HostKeyChanged {
		conds = append(conds, cond("system.hostkey", "", core.SevCritical, "The SSH host key changed: connections are blocked",
			"Check the system and confirm the new key in Catherium if the change is expected."))
	}
	if s.SNMPVersion != "" && s.SSHReady() && s.SNMPError != "" {
		conds = append(conds, cond("system.snmp", "", core.SevWarning, "SNMP does not answer", s.SNMPError))
	}
	if down {
		return evaluated, conds // keep the other alerts as they are
	}

	// Resources from the latest sample.
	if !smp.Time.IsZero() && now.Sub(smp.Time) <= m.Fresh {
		evaluated = append(evaluated, "resource.cpu", "resource.memory", "resource.time")
		if th.CPUWarn > 0 {
			if avg, n := m.cpuAverage(s.ID, now, th.CPUMinutes); n >= 3 && avg >= th.CPUWarn {
				conds = append(conds, cond("resource.cpu", "", core.SevWarning,
					fmt.Sprintf("CPU %.0f %% busy on average over %d minutes", avg, th.CPUMinutes), ""))
			}
		}
		if smp.MemTotal > 0 {
			p := smp.MemPct()
			if sev := level(p, th.MemWarn, th.MemCrit); sev != "" {
				conds = append(conds, cond("resource.memory", "", sev, fmt.Sprintf("Memory %.0f %% used", p),
					fmt.Sprintf("%s of %s used", bytes(smp.MemUsed), bytes(smp.MemTotal))))
			}
		}
		if smp.TimeOff != nil {
			off := math.Abs(*smp.TimeOff)
			if sev := level(off, th.OffsetWarn, th.OffsetCrit); sev != "" {
				conds = append(conds, cond("resource.time", "", sev, fmt.Sprintf("Clock is off by %.1f s", *smp.TimeOff),
					"Check the NTP configuration of the system (and of the Catherium host)."))
			}
		}
	}

	// File systems and volumes.
	type space struct {
		key        string
		used, size int64
	}
	var spaces []space
	diskData := false
	if !s.FactsAt.IsZero() && now.Sub(s.FactsAt) <= 2*time.Hour && len(s.Facts.Filesystems) > 0 {
		diskData = true
		for _, f := range s.Facts.Filesystems {
			spaces = append(spaces, space{f.Mount, f.Used, f.Size})
		}
	}
	if !smp.Time.IsZero() && now.Sub(smp.Time) <= m.Fresh && smp.DiskTotal > 0 && s.SSHReady() {
		diskData = true
		// The root file system from the sample is newer than the facts.
		found := false
		for i := range spaces {
			if spaces[i].key == "/" {
				spaces[i].used, spaces[i].size, found = smp.DiskUsed, smp.DiskTotal, true
			}
		}
		if !found {
			spaces = append(spaces, space{"/", smp.DiskUsed, smp.DiskTotal})
		}
	}
	d := s.SNMPData
	snmpFresh := d != nil && s.SNMPError == "" && now.Sub(s.SNMPAt) <= m.Fresh
	if snmpFresh {
		if len(d.Volumes) > 0 {
			diskData = true
			for _, v := range d.Volumes {
				if v.Capacity > 0 {
					spaces = append(spaces, space{"Volume " + v.Name, v.Capacity - v.Free, v.Capacity})
				}
			}
		} else if !s.SSHReady() {
			for _, st := range d.Storage {
				if st.Kind == "disk" && st.Size > 0 {
					diskData = true
					spaces = append(spaces, space{st.Descr, st.Used, st.Size})
				}
			}
		}
	}
	if diskData {
		evaluated = append(evaluated, "resource.disk")
		for _, sp := range spaces {
			if sp.size <= 0 {
				continue
			}
			p := float64(sp.used) * 100 / float64(sp.size)
			if sev := level(p, th.DiskWarn, th.DiskCrit); sev != "" {
				conds = append(conds, cond("resource.disk", sp.key, sev, fmt.Sprintf("%s is %.0f %% full", sp.key, p),
					fmt.Sprintf("%s free of %s", bytes(sp.size-sp.used), bytes(sp.size))))
			}
		}
	}

	// Hardware (SNMP). With SNMP turned off, old hardware alerts resolve.
	if snmpFresh || s.SNMPVersion == "" {
		evaluated = append(evaluated, "hardware.disk", "hardware.raid", "hardware.pool", "hardware.volume", "hardware.fan", "hardware.psu", "hardware.temp")
	}
	if snmpFresh && s.SNMPVersion != "" {
		conds = append(conds, hardware(d, th)...)
	}
	return evaluated, conds
}

func statusSev(status string) string {
	switch status {
	case snmp.Critical:
		return core.SevCritical
	case snmp.Warning:
		return core.SevWarning
	}
	return ""
}

func hardware(d *snmp.Data, th core.Thresholds) []core.Condition {
	var out []core.Condition
	for _, x := range d.Disks {
		if sev := statusSev(x.Status); sev != "" {
			detail := strings.TrimSpace(x.Model)
			if x.Smart != "" {
				detail += " (SMART: " + x.Smart + ")"
			}
			out = append(out, cond("hardware.disk", x.Slot, sev, "Disk "+x.Slot+" reports a problem", strings.TrimSpace(detail)))
		}
		if sev := level(x.Celsius, th.DiskTempWarn, th.DiskTempCrit); sev != "" {
			out = append(out, cond("hardware.temp", "Disk "+x.Slot, sev, fmt.Sprintf("Disk %s is at %.0f °C", x.Slot, x.Celsius), x.Model))
		}
	}
	for _, x := range d.RAIDs {
		if sev := statusSev(x.Status); sev != "" {
			out = append(out, cond("hardware.raid", x.Name, sev, fmt.Sprintf("RAID group %s is %s", x.Name, strings.ToLower(x.State)), x.Level))
		}
	}
	for _, x := range d.Pools {
		if sev := statusSev(x.Status); sev != "" {
			out = append(out, cond("hardware.pool", x.Name, sev, "Storage pool "+x.Name+" reports a problem", ""))
		}
	}
	for _, x := range d.Volumes {
		if sev := statusSev(x.Status); sev != "" {
			out = append(out, cond("hardware.volume", x.Name, sev, fmt.Sprintf("Volume %s is %s", x.Name, strings.ToLower(x.State)), ""))
		}
	}
	for _, x := range d.Fans {
		if sev := statusSev(x.Status); sev != "" {
			out = append(out, cond("hardware.fan", x.Name, sev, fmt.Sprintf("Fan %s reports a problem (%d rpm)", x.Name, x.RPM), ""))
		}
	}
	for _, x := range d.PSUs {
		if sev := statusSev(x.Status); sev != "" {
			out = append(out, cond("hardware.psu", x.Name, sev, "Power supply "+x.Name+" reports a problem", ""))
		}
	}
	for _, x := range d.Temps {
		if sev := level(x.Celsius, th.TempWarn, th.TempCrit); sev != "" {
			out = append(out, cond("hardware.temp", x.Name, sev, fmt.Sprintf("%s is at %.0f °C", x.Name, x.Celsius), ""))
		}
	}
	return out
}

func (m *Monitor) cpuAverage(id string, now time.Time, minutes int) (float64, int) {
	smps, err := m.Core.Samples(id, now.Add(-time.Duration(minutes)*time.Minute))
	if err != nil {
		return 0, 0
	}
	var sum float64
	n := 0
	for _, s := range smps {
		if s.CPU != nil {
			sum += *s.CPU
			n++
		}
	}
	if n == 0 {
		return 0, 0
	}
	return sum / float64(n), n
}

func (m *Monitor) checkCatherium(systems []core.System, th core.Thresholds, now time.Time) ([]string, []core.Condition) {
	evaluated := []string{"catherium.sealed", "catherium.cert", "catherium.update", "catherium.backup", "catherium.acme"}
	var conds []core.Condition
	needsKeys := false
	for _, s := range systems {
		needsKeys = needsKeys || (s.Enabled && s.SSHEnabled)
	}
	if m.Core.Keys.Unsealed() {
		m.sealedSince = time.Time{}
	} else if m.sealedSince.IsZero() {
		m.sealedSince = now
	}
	if needsKeys && !m.sealedSince.IsZero() && now.Sub(m.sealedSince) >= 10*time.Minute {
		conds = append(conds, cond("catherium.sealed", "", core.SevWarning, "Catherium is sealed: SSH monitoring is paused",
			"Unseal Catherium with the passphrase or a recovery key. SNMP monitoring and notifications keep working."))
	}
	if m.CertExpiry != nil && th.CertDays > 0 {
		if exp := m.CertExpiry(); !exp.IsZero() {
			left := exp.Sub(now)
			if left <= time.Duration(th.CertDays)*24*time.Hour {
				sev := core.SevWarning
				if left <= 3*24*time.Hour {
					sev = core.SevCritical
				}
				summary := fmt.Sprintf("Catherium's HTTPS certificate expires in %d days", int(left.Hours()/24))
				if left <= 0 {
					summary = "Catherium's HTTPS certificate has expired"
				}
				conds = append(conds, cond("catherium.cert", "", sev, summary, "Expires "+exp.UTC().Format(time.RFC1123)+". Upload a renewed certificate under Settings."))
			}
		}
	}
	if m.UpdateAvailable != nil {
		if tag := m.UpdateAvailable(); tag != "" {
			conds = append(conds, cond("catherium.update", tag, core.SevInfo, "Catherium "+tag+" is available",
				"Run 'sudo catherium-update' (see docs/INSTALL.md)."))
		}
	}
	if m.BackupError != nil {
		if e := m.BackupError(); e != "" {
			conds = append(conds, cond("catherium.backup", "", core.SevWarning, "Catherium's database backup failed", e+" (Settings → Backups)"))
		}
	}
	if m.CertError != nil {
		if e := m.CertError(); e != "" {
			conds = append(conds, cond("catherium.acme", "", core.SevWarning, "Catherium could not renew its certificate", e+" (Settings → HTTPS certificate)"))
		}
	}
	return evaluated, conds
}

// ---- dispatch --------------------------------------------------------------

type delivery struct {
	target core.Target
	cfg    notify.Config
	rule   string
}

func (m *Monitor) message(a core.Alert, state string) notify.Message {
	msg := notify.Message{Event: a.Event, Severity: a.Severity, State: state, System: a.SystemName, Summary: a.Summary,
		Detail: a.Detail, Started: a.Started, Time: m.Now(), AlertID: a.ID}
	if m.BaseURL != "" {
		if a.SystemID != "" {
			msg.URL = m.BaseURL + "/systems/" + a.SystemID
		} else {
			msg.URL = m.BaseURL + "/notifications"
		}
	}
	return msg
}

// targetsFor returns the deliveries for an alert, one per target.
func (m *Monitor) targetsFor(a core.Alert, sys *core.System, rules []core.Rule, targets map[string]delivery, want func(core.Rule) bool) []delivery {
	var out []delivery
	seen := map[string]bool{}
	for _, r := range rules {
		if !r.Matches(a.Event, a.Severity, sys) || !want(r) {
			continue
		}
		for _, id := range r.Targets {
			d, ok := targets[id]
			if !ok || seen[id] || !d.target.Enabled {
				continue
			}
			seen[id] = true
			d.rule = r.ID
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].target.Name < out[j].target.Name })
	return out
}

func (m *Monitor) loadTargets() map[string]delivery {
	out := map[string]delivery{}
	ts, err := m.Core.Targets()
	if err != nil {
		m.Log.Error("monitor: listing targets", "err", err)
		return out
	}
	for _, t := range ts {
		full, cfg, err := m.Core.TargetConfig(t.ID)
		if err != nil {
			m.Log.Error("monitor: reading target", "target", t.Name, "err", err)
			continue
		}
		out[t.ID] = delivery{target: full, cfg: cfg}
	}
	return out
}

func (m *Monitor) dispatch(ctx context.Context, changes []core.AlertChange, systems map[string]*core.System, now time.Time) {
	rules, err := m.Core.Rules()
	if err != nil || len(rules) == 0 {
		return
	}
	targets := m.loadTargets()
	if len(targets) == 0 {
		return
	}
	for _, ch := range changes {
		a := ch.Alert
		sys := systems[a.SystemID]
		switch ch.Kind {
		case "new", "escalated":
			ds := m.targetsFor(a, sys, rules, targets, func(core.Rule) bool { return true })
			if len(ds) > 0 {
				m.send(ctx, ds, m.message(a, core.AlertFiring))
				m.Core.MarkNotified(a.ID, now)
			}
		case "resolved":
			if a.Notified.IsZero() {
				continue // nobody heard about it
			}
			ds := m.targetsFor(a, sys, rules, targets, func(r core.Rule) bool { return r.OnResolve })
			m.send(ctx, ds, m.message(a, core.AlertResolved))
		}
	}
	// Reminders for alerts that are still firing.
	open, err := m.Core.OpenAlerts("")
	if err != nil {
		return
	}
	for _, a := range open {
		if a.AckedBy != "" || a.Notified.IsZero() {
			continue
		}
		ds := m.targetsFor(a, systems[a.SystemID], rules, targets, func(r core.Rule) bool {
			return r.RepeatHours > 0 && now.Sub(a.Notified) >= time.Duration(r.RepeatHours)*time.Hour
		})
		if len(ds) > 0 {
			m.send(ctx, ds, m.message(a, core.AlertFiring))
			m.Core.MarkNotified(a.ID, now)
		}
	}
}

// send delivers in the background with retries.
func (m *Monitor) send(ctx context.Context, ds []delivery, msg notify.Message) {
	for _, d := range ds {
		m.wg.Add(1)
		go func(d delivery) {
			defer m.wg.Done()
			select {
			case m.sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-m.sem }()
			var err error
			for attempt := 0; ; attempt++ {
				err = m.Sender.Send(ctx, d.target.Kind, d.cfg, msg)
				if err == nil || attempt >= len(m.Retries) {
					break
				}
				select {
				case <-time.After(m.Retries[attempt]):
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				m.Log.Warn("notification failed", "target", d.target.Name, "err", err)
			}
			m.Core.RecordDelivery(d.target.ID, d.rule, msg.AlertID, msg.Subject(), err)
		}(d)
	}
}

// Wait blocks until background deliveries are done (for tests).
func (m *Monitor) Wait() { m.wg.Wait() }

// Test sends a test message to one target and records the result.
func (m *Monitor) Test(ctx context.Context, targetID, by string) error {
	t, cfg, err := m.Core.TargetConfig(targetID)
	if err != nil {
		return err
	}
	msg := notify.Message{Event: "test", Severity: core.SevInfo, State: "test", Summary: "Test notification from Catherium",
		Detail: "Sent by " + by + ". If you can read this, the target \"" + t.Name + "\" works.", Time: m.Now(), URL: m.BaseURL}
	if m.BaseURL != "" {
		msg.URL = m.BaseURL + "/notifications"
	}
	err = m.Sender.Send(ctx, t.Kind, cfg, msg)
	m.Core.RecordDelivery(t.ID, "", 0, msg.Subject(), err)
	return err
}

func bytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
