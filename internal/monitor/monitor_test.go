package monitor

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/notify"
	"github.com/ArgonHC/Catherium/internal/snmp"
	"github.com/ArgonHC/Catherium/internal/syslog"
	"github.com/ArgonHC/Catherium/internal/testutil"
)

type sent struct {
	target string
	msg    notify.Message
}

type fakeSender struct {
	mu   sync.Mutex
	got  []sent
	fail bool
}

func (f *fakeSender) Send(_ context.Context, _ string, c notify.Config, m notify.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, sent{c.URL, m})
	if f.fail {
		return errors.New("boom")
	}
	return nil
}

func (f *fakeSender) take() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := f.got
	f.got = nil
	sort.Slice(g, func(i, j int) bool { return g[i].msg.Event+g[i].msg.State < g[j].msg.Event+g[j].msg.State })
	return g
}

var actor = core.Actor{Name: "test", IP: "127.0.0.1"}

func f(v float64) *float64 { return &v }

func TestMonitor(t *testing.T) {
	c, _ := testutil.NewCore(t)
	sys, err := c.CreateSystem(actor, core.SystemInput{Name: "nas", Address: "192.168.1.20", Port: 22, Username: "catherium",
		AuthMethod: core.AuthCatheriumKey, Tags: "storage", Enabled: true, SSHEnabled: true,
		SNMPVersion: "2c", SNMPPort: 161, SNMP: snmp.Config{Version: "2c", Community: "homelab-ro"}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	mustSample := func(mem int64, off float64) {
		t.Helper()
		if err := c.SaveSample(core.Sample{SystemID: sys.ID, Time: time.Now(), CPU: f(5), MemUsed: mem, MemTotal: 100, TimeOff: f(off)}); err != nil {
			t.Fatal(err)
		}
	}
	mustSample(98, 5)
	c.SaveSNMP(sys.ID, &snmp.Data{
		Disks: []snmp.Disk{{Slot: "1", Status: snmp.OK, Celsius: 38}, {Slot: "3", Status: snmp.Critical, Smart: "Abnormal", Celsius: 55}},
		RAIDs: []snmp.RAID{{Name: "RAID 1", State: "Degraded", Status: snmp.Critical}},
		Fans:  []snmp.Fan{{Name: "System fan 1", RPM: 900, Status: snmp.OK}},
	}, nil)

	tA, err := c.CreateTarget(actor, core.TargetInput{Name: "A", Kind: notify.KindWebhook, Enabled: true, Config: notify.Config{URL: "https://a.lab/hook"}})
	if err != nil {
		t.Fatal(err)
	}
	tB, _ := c.CreateTarget(actor, core.TargetInput{Name: "B", Kind: notify.KindNtfy, Enabled: true, Config: notify.Config{URL: "https://b.lab/topic"}})
	if _, err := c.SaveRule(actor, core.Rule{Name: "all", Enabled: true, Events: []string{"*"}, MinSeverity: core.SevWarning,
		Targets: []string{tA}, OnResolve: true}); err != nil {
		t.Fatal(err)
	}
	// Two rules pointing at A must not send twice; B only gets hardware alerts of tag "storage".
	c.SaveRule(actor, core.Rule{Name: "dup", Enabled: true, Events: []string{"resource.*"}, MinSeverity: core.SevInfo, Targets: []string{tA}})
	c.SaveRule(actor, core.Rule{Name: "hw", Enabled: true, Events: []string{"hardware.*"}, Scope: "tag:storage", MinSeverity: core.SevCritical, Targets: []string{tB}})
	c.SaveRule(actor, core.Rule{Name: "other", Enabled: true, Events: []string{"*"}, Scope: "tag:web", MinSeverity: core.SevInfo, Targets: []string{tB}})

	fs := &fakeSender{}
	m := New(c, fs, slog.New(slog.NewTextHandler(io.Discard, nil)), "https://catherium.lab/")
	m.Retries = nil
	m.Now = func() time.Time { return now }
	ctx := context.Background()

	m.Evaluate(ctx)
	m.Wait()
	open, _ := c.OpenAlerts("")
	events := map[string]string{}
	for _, a := range open {
		events[a.Event+"/"+a.Key] = a.Severity
	}
	want := map[string]string{"resource.memory/": "critical", "resource.time/": "warning", "hardware.disk/3": "critical",
		"hardware.raid/RAID 1": "critical", "hardware.temp/Disk 3": "warning"}
	for k, v := range want {
		if events[k] != v {
			t.Errorf("alert %s: got %q, want %q (all: %v)", k, events[k], v, events)
		}
	}
	if len(events) != len(want) {
		t.Errorf("unexpected alerts: %v", events)
	}
	got := fs.take()
	var toA, toB int
	for _, s := range got {
		switch s.target {
		case "https://a.lab/hook":
			toA++
		case "https://b.lab/topic":
			toB++
			if !strings.HasPrefix(s.msg.Event, "hardware.") || s.msg.Severity != core.SevCritical {
				t.Errorf("B got %s/%s", s.msg.Event, s.msg.Severity)
			}
		}
		if s.msg.URL != "https://catherium.lab/systems/"+sys.ID || s.msg.System != "nas" {
			t.Errorf("message: %+v", s.msg)
		}
	}
	if toA != 5 || toB != 2 {
		t.Fatalf("deliveries: A %d (want 5), B %d (want 2)", toA, toB)
	}

	// Nothing changed: nothing is sent again.
	m.Evaluate(ctx)
	m.Wait()
	if g := fs.take(); len(g) != 0 {
		t.Fatalf("repeated without change: %d", len(g))
	}

	// Memory recovers: the alert resolves and A is told.
	mustSample(40, 5)
	m.Evaluate(ctx)
	m.Wait()
	g := fs.take()
	if len(g) != 1 || g[0].msg.State != core.AlertResolved || g[0].msg.Event != "resource.memory" {
		t.Fatalf("resolve: %+v", g)
	}
	if r, _ := c.RecentAlerts(10); len(r) != 1 {
		t.Fatalf("resolved alerts: %d", len(r))
	}

	// Acknowledged alerts get no reminders; others do after repeat_hours.
	rules, _ := c.Rules()
	for _, r := range rules {
		if r.Name == "all" {
			r.RepeatHours = 1
			if _, err := c.SaveRule(actor, r); err != nil {
				t.Fatal(err)
			}
		}
	}
	open, _ = c.OpenAlerts(sys.ID)
	for _, a := range open {
		if a.Event != "resource.time" {
			c.AckAlert(actor, a.ID)
		}
	}
	now = now.Add(61 * time.Minute)
	mustSample(40, 5)
	c.SaveSNMP(sys.ID, &snmp.Data{
		Disks: []snmp.Disk{{Slot: "3", Status: snmp.Critical, Celsius: 55}}, RAIDs: []snmp.RAID{{Name: "RAID 1", State: "Degraded", Status: snmp.Critical}},
	}, nil)
	m.Fresh = 2 * time.Hour
	m.Evaluate(ctx)
	m.Wait()
	g = fs.take()
	if len(g) != 1 || g[0].msg.Event != "resource.time" {
		t.Fatalf("reminder: %+v", g)
	}

	// Delivery failures are recorded on the target.
	fs.fail = true
	now = now.Add(5 * time.Minute)
	c.RecordError(sys.ID, errors.New("dial tcp: i/o timeout"))
	m.Evaluate(ctx)
	m.Wait()
	ts, _ := c.Targets()
	for _, x := range ts {
		if x.Name == "A" && x.LastError != "boom" {
			t.Fatalf("target error not recorded: %+v", x)
		}
	}
	open, _ = c.OpenAlerts(sys.ID)
	down := false
	for _, a := range open {
		down = down || a.Event == "system.down"
	}
	if !down {
		t.Fatal("system.down did not fire")
	}
	fs.take()

	// Sealed for 10 minutes raises a Catherium alert.
	fs.fail = false
	c.Seal(actor)
	m.Evaluate(ctx)
	now = now.Add(11 * time.Minute)
	m.Evaluate(ctx)
	m.Wait()
	cat, _ := c.OpenAlerts("")
	sealed := false
	for _, a := range cat {
		sealed = sealed || (a.Event == "catherium.sealed" && a.SystemID == "")
	}
	if !sealed {
		t.Fatal("catherium.sealed did not fire")
	}

	// Deleting a system removes its alerts.
	if err := c.DeleteSystem(actor, sys.ID); err != nil {
		t.Fatal(err)
	}
	if a, _ := c.OpenAlerts(sys.ID); len(a) != 0 {
		t.Fatal("alerts of a deleted system remain")
	}
}

func TestRuleValidation(t *testing.T) {
	c, _ := testutil.NewCore(t)
	tA, _ := c.CreateTarget(actor, core.TargetInput{Name: "A", Kind: notify.KindWebhook, Enabled: true, Config: notify.Config{URL: "https://a.lab/"}})
	bad := []core.Rule{
		{Name: "", Events: []string{"*"}, MinSeverity: "warning", Targets: []string{tA}},
		{Name: "x", Events: []string{"nonsense"}, MinSeverity: "warning", Targets: []string{tA}},
		{Name: "x", Events: []string{"*"}, MinSeverity: "loud", Targets: []string{tA}},
		{Name: "x", Events: []string{"*"}, MinSeverity: "warning", Targets: []string{"missing"}},
		{Name: "x", Events: []string{"*"}, MinSeverity: "warning", Targets: []string{tA}, Scope: "system:missing"},
		{Name: "x", Events: []string{"*"}, MinSeverity: "warning", Targets: []string{tA}, Scope: "host:x"},
		{Name: "x", Events: []string{"*"}, MinSeverity: "warning", Targets: []string{tA}, RepeatHours: 1000},
	}
	for i, r := range bad {
		if _, err := c.SaveRule(actor, r); err == nil {
			t.Errorf("rule %d accepted", i)
		}
	}
	id, err := c.SaveRule(actor, core.Rule{Name: "ok", Events: []string{"hardware.*", "system.down"}, MinSeverity: "warning", Targets: []string{tA}})
	if err != nil {
		t.Fatal(err)
	}
	// Deleting the target removes it from the rule.
	if err := c.DeleteTarget(actor, tA); err != nil {
		t.Fatal(err)
	}
	r, _ := c.Rule(id)
	if len(r.Targets) != 0 {
		t.Fatal("deleted target still in rule")
	}
}

func TestTargetSecretsKept(t *testing.T) {
	c, _ := testutil.NewCore(t)
	id, err := c.CreateTarget(actor, core.TargetInput{Name: "Mail", Kind: notify.KindEmail, Enabled: true,
		Config: notify.Config{SMTPHost: "mail.lab", SMTPUser: "u", SMTPPass: "secret-pw", From: "c@lab", To: "a@lab"}})
	if err != nil {
		t.Fatal(err)
	}
	ts, _ := c.Targets()
	if ts[0].Config.SMTPPass != "" || !ts[0].HasSecret {
		t.Fatal("list leaks the password")
	}
	if err := c.UpdateTarget(actor, id, core.TargetInput{Name: "Mail", Enabled: true,
		Config: notify.Config{SMTPHost: "mail.lab", SMTPUser: "u", From: "c@lab", To: "b@lab"}}); err != nil {
		t.Fatal(err)
	}
	_, cfg, _ := c.TargetConfig(id)
	if cfg.SMTPPass != "secret-pw" || cfg.To != "b@lab" {
		t.Fatalf("update: %+v", cfg)
	}
	// A different user name must not inherit the old password.
	c.UpdateTarget(actor, id, core.TargetInput{Name: "Mail", Enabled: true,
		Config: notify.Config{SMTPHost: "mail.lab", SMTPUser: "other", From: "c@lab", To: "b@lab"}})
	_, cfg, _ = c.TargetConfig(id)
	if cfg.SMTPPass != "" {
		t.Fatal("password kept for a different user")
	}
	// Secrets never appear in the audit log.
	entries, _ := c.AuditList("", 100, 0)
	for _, e := range entries {
		if strings.Contains(e.Detail, "secret-pw") {
			t.Fatal("password in the audit log")
		}
	}
}

func TestSyslogAlertAndQuery(t *testing.T) {
	c, _ := testutil.NewCore(t)
	sys, err := c.CreateSystem(actor, core.SystemInput{Name: "pve", Address: "192.0.2.5", Port: 22, Username: "catherium",
		AuthMethod: core.AuthCatheriumKey, Enabled: true, SSHEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c.SaveSyslog([]syslog.Message{
		{Received: now, Source: "192.0.2.5", SystemID: sys.ID, Facility: 3, Severity: 6, App: "cron", Msg: "job ran"},
		{Received: now, Source: "192.0.2.5", SystemID: sys.ID, Facility: 0, Severity: 2, App: "kernel", Msg: "EXT4-fs error on sda1 50%_done"},
		{Received: now, Source: "192.0.2.77", Facility: 1, Severity: 3, Msg: "from an allowed network"},
	})
	if l, _ := c.Logs(core.LogFilter{Severity: 7}); len(l) != 3 || l[0].SystemName != "" || l[1].SystemName != "pve" {
		t.Fatalf("all logs: %+v", l)
	}
	if l, _ := c.Logs(core.LogFilter{Severity: 3, SystemID: sys.ID}); len(l) != 1 || l[0].SeverityName() != "crit" || l[0].FacilityName() != "kern" {
		t.Fatalf("filtered: %+v", l)
	}
	if l, _ := c.Logs(core.LogFilter{Severity: 7, Text: "50%_"}); len(l) != 1 {
		t.Fatalf("LIKE escaping: %d", len(l))
	}
	if l, _ := c.Logs(core.LogFilter{Severity: 7, SystemID: "-"}); len(l) != 1 {
		t.Fatalf("unknown senders: %d", len(l))
	}
	m := New(c, &fakeSender{}, slog.New(slog.NewTextHandler(io.Discard, nil)), "")
	m.Evaluate(context.Background())
	open, _ := c.OpenAlerts(sys.ID)
	if len(open) != 1 || open[0].Event != "system.syslog" || !strings.Contains(open[0].Detail, "EXT4") {
		t.Fatalf("syslog alert: %+v", open)
	}
	m.Now = func() time.Time { return now.Add(20 * time.Minute) }
	m.Evaluate(context.Background())
	if open, _ = c.OpenAlerts(sys.ID); len(open) != 0 {
		t.Fatal("syslog alert did not resolve")
	}
	if err := c.PruneSyslog(time.Hour); err != nil {
		t.Fatal(err)
	}
}
