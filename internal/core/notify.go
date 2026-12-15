package core

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ArgonHC/Catherium/internal/keystore"
	"github.com/ArgonHC/Catherium/internal/notify"
	"github.com/ArgonHC/Catherium/internal/store"
)

// Severities, lowest first.
const (
	SevInfo     = "info"
	SevWarning  = "warning"
	SevCritical = "critical"
)

// Severities lists the severities, lowest first.
var Severities = []string{SevInfo, SevWarning, SevCritical}

// SeverityRank orders severities (unknown values rank lowest).
func SeverityRank(s string) int { return slices.Index(Severities, s) }

// Alert states.
const (
	AlertFiring   = "firing"
	AlertResolved = "resolved"
)

// EventInfo describes an alert event for the UI.
type EventInfo struct {
	Name  string
	Group string // prefix such as "system"
	Title string
}

// EventGroup is a family of events that a rule can select with "<prefix>.*".
type EventGroup struct {
	Prefix string
	Title  string
}

// EventGroups lists the families in display order.
var EventGroups = []EventGroup{{"system", "Systems"}, {"resource", "Resources"}, {"hardware", "Hardware (SNMP)"}, {"updates", "Package updates"}, {"job", "Jobs"}, {"catherium", "Catherium"}}

// Events lists all events the monitor raises.
var Events = []EventInfo{
	{"system.down", "system", "System unreachable"},
	{"system.hostkey", "system", "SSH host key changed"},
	{"system.snmp", "system", "SNMP not answering"},
	{"system.syslog", "system", "Critical syslog messages"},
	{"resource.cpu", "resource", "CPU busy"},
	{"resource.memory", "resource", "Memory full"},
	{"resource.disk", "resource", "File system or volume full"},
	{"resource.time", "resource", "Clock offset"},
	{"hardware.disk", "hardware", "Disk failure (SMART)"},
	{"hardware.raid", "hardware", "RAID group degraded"},
	{"hardware.pool", "hardware", "Storage pool problem"},
	{"hardware.volume", "hardware", "Volume problem"},
	{"hardware.fan", "hardware", "Fan failure"},
	{"hardware.psu", "hardware", "Power supply failure"},
	{"hardware.temp", "hardware", "Temperature too high"},
	{"updates.security", "updates", "Security updates available"},
	{"updates.available", "updates", "Package updates available"},
	{"updates.reboot", "updates", "Reboot required"},
	{"job.failed", "job", "Job failed"},
	{"catherium.sealed", "catherium", "Catherium is sealed"},
	{"catherium.cert", "catherium", "HTTPS certificate expires"},
	{"catherium.update", "catherium", "Catherium update available"},
	{"catherium.backup", "catherium", "Database backup failed"},
	{"catherium.acme", "catherium", "Certificate renewal (ACME) failed"},
}

// EventMatches reports whether pattern ("*", "hardware.*" or an exact name) matches event.
func EventMatches(pattern, event string) bool {
	switch {
	case pattern == "*":
		return true
	case strings.HasSuffix(pattern, ".*"):
		return strings.HasPrefix(event, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == event
}

func validEventPattern(p string) bool {
	if p == "*" {
		return true
	}
	for _, e := range Events {
		if EventMatches(p, e.Name) {
			return true
		}
	}
	return false
}

// ---- targets ---------------------------------------------------------------

// Target is a notification destination.
type Target struct {
	ID          string
	Name        string
	Kind        string
	Enabled     bool
	Config      notify.Config // without secrets unless loaded with TargetConfig
	HasSecret   bool
	LastOK      time.Time
	LastError   string
	LastErrorAt time.Time
	Created     time.Time
}

// TargetInput is the form data for a target. Empty secret fields keep the
// stored secret when updating.
type TargetInput struct {
	Name    string
	Kind    string
	Enabled bool
	Config  notify.Config
}

func targetAAD(id string) string { return "notify-target|" + id }

func (c *Core) sealTarget(id string, cfg notify.Config) ([]byte, error) {
	b, _ := json.Marshal(cfg)
	return c.SealApp("notify-target", b, targetAAD(id))
}

// TargetConfig returns a target's full configuration including secrets.
func (c *Core) TargetConfig(id string) (Target, notify.Config, error) {
	var blob []byte
	t, err := c.scanTarget(c.DB.QueryRow(`SELECT `+targetCols+`, config FROM notify_targets WHERE id = ?`, id), &blob)
	if err != nil {
		return t, notify.Config{}, err
	}
	var cfg notify.Config
	pt, err := c.OpenApp("notify-target", blob, targetAAD(id))
	if err != nil {
		return t, cfg, errors.New("the target configuration cannot be decrypted")
	}
	err = json.Unmarshal(pt, &cfg)
	return t, cfg, err
}

const targetCols = `id, name, kind, enabled, last_ok, last_error, last_error_at, created`

func (c *Core) scanTarget(row interface{ Scan(...any) error }, blob *[]byte) (Target, error) {
	var t Target
	var ok, errAt, created int64
	dest := []any{&t.ID, &t.Name, &t.Kind, &t.Enabled, &ok, &t.LastError, &errAt, &created}
	if blob != nil {
		dest = append(dest, blob)
	}
	if err := row.Scan(dest...); err != nil {
		return t, store.NotFound(err)
	}
	t.LastOK, t.LastErrorAt, t.Created = unixOrZero(ok), unixOrZero(errAt), unixOrZero(created)
	return t, nil
}

// Targets lists all targets (configuration without secrets).
func (c *Core) Targets() ([]Target, error) {
	rows, err := c.DB.Query(`SELECT ` + targetCols + `, config FROM notify_targets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Target
	for rows.Next() {
		var blob []byte
		t, err := c.scanTarget(rows, &blob)
		if err != nil {
			return nil, err
		}
		if pt, err := c.OpenApp("notify-target", blob, targetAAD(t.ID)); err == nil {
			var cfg notify.Config
			if json.Unmarshal(pt, &cfg) == nil {
				t.HasSecret = cfg.SMTPPass != "" || cfg.Secret != "" || cfg.Token != ""
				t.Config = cfg.Redacted()
			}
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (in *TargetInput) normalise() error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 64 || strings.ContainsAny(in.Name, "\r\n\t") {
		return errors.New("enter a name (up to 64 characters)")
	}
	return in.Config.Validate(in.Kind)
}

func describeTarget(in TargetInput) string {
	c := in.Config.Redacted()
	switch in.Kind {
	case notify.KindEmail:
		return fmt.Sprintf("kind email, server %s:%d (%s), to %s", c.SMTPHost, c.SMTPPort, c.SMTPSecurity, c.To)
	case notify.KindWebhook:
		return fmt.Sprintf("kind webhook, format %s, signed %v", c.Format, in.Config.Secret != "")
	}
	return "kind " + in.Kind
}

func uniqueErr(err error, what string) error {
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return fmt.Errorf("a %s with this name already exists", what)
	}
	return err
}

// CreateTarget adds a target.
func (c *Core) CreateTarget(actor Actor, in TargetInput) (string, error) {
	id := keystore.RandomID()
	err := func() error {
		if err := in.normalise(); err != nil {
			return err
		}
		blob, err := c.sealTarget(id, in.Config)
		if err != nil {
			return err
		}
		_, err = c.DB.Exec(`INSERT INTO notify_targets(id, name, kind, config, enabled, created) VALUES(?,?,?,?,?,?)`,
			id, in.Name, in.Kind, blob, in.Enabled, time.Now().Unix())
		return uniqueErr(err, "target")
	}()
	c.Audit(actor, "notify.target.create", in.Name, describeTarget(in), err)
	return id, err
}

// UpdateTarget changes a target. The kind cannot change.
func (c *Core) UpdateTarget(actor Actor, id string, in TargetInput) error {
	old, oldCfg, err := c.TargetConfig(id)
	if err != nil {
		return err
	}
	in.Kind = old.Kind
	err = func() error {
		if in.Config.SMTPPass == "" && in.Config.SMTPUser != "" && in.Config.SMTPUser == oldCfg.SMTPUser {
			in.Config.SMTPPass = oldCfg.SMTPPass
		}
		if in.Config.Secret == "" {
			in.Config.Secret = oldCfg.Secret
		}
		if in.Config.Token == "" {
			in.Config.Token = oldCfg.Token
		}
		if err := in.normalise(); err != nil {
			return err
		}
		blob, err := c.sealTarget(id, in.Config)
		if err != nil {
			return err
		}
		_, err = c.DB.Exec(`UPDATE notify_targets SET name = ?, config = ?, enabled = ? WHERE id = ?`, in.Name, blob, in.Enabled, id)
		return uniqueErr(err, "target")
	}()
	c.Audit(actor, "notify.target.update", old.Name, describeTarget(in), err)
	return err
}

// DeleteTarget removes a target and takes it out of all rules.
func (c *Core) DeleteTarget(actor Actor, id string) error {
	t, _, err := c.TargetConfig(id)
	if err != nil {
		return err
	}
	err = c.DB.Tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM notify_targets WHERE id = ?`, id); err != nil {
			return err
		}
		// Remove the target from rules.
		rows, err := tx.Query(`SELECT id, targets FROM notify_rules`)
		if err != nil {
			return err
		}
		type upd struct{ id, targets string }
		var ups []upd
		for rows.Next() {
			var rid, tg string
			if err := rows.Scan(&rid, &tg); err != nil {
				rows.Close()
				return err
			}
			list := splitList(tg)
			if i := slices.Index(list, id); i >= 0 {
				ups = append(ups, upd{rid, strings.Join(slices.Delete(list, i, i+1), ",")})
			}
		}
		rows.Close()
		for _, u := range ups {
			if _, err := tx.Exec(`UPDATE notify_rules SET targets = ? WHERE id = ?`, u.targets, u.id); err != nil {
				return err
			}
		}
		return nil
	})
	c.Audit(actor, "notify.target.delete", t.Name, "", err)
	return err
}

// RecordDelivery stores the result of a delivery attempt.
func (c *Core) RecordDelivery(targetID, ruleID string, alertID int64, subject string, sendErr error) {
	now := time.Now().Unix()
	msg := ""
	if sendErr != nil {
		msg = sendErr.Error()
		if len(msg) > 500 {
			msg = msg[:500]
		}
		c.DB.Exec(`UPDATE notify_targets SET last_error = ?, last_error_at = ? WHERE id = ?`, msg, now, targetID)
	} else {
		c.DB.Exec(`UPDATE notify_targets SET last_ok = ?, last_error = '' WHERE id = ?`, now, targetID)
	}
	if _, err := c.DB.Exec(`INSERT INTO notify_log(ts, target_id, rule_id, alert_id, subject, ok, error) VALUES(?,?,?,?,?,?,?)`,
		now, targetID, ruleID, alertID, subject, sendErr == nil, msg); err != nil {
		c.Log.Error("notify log write failed", "err", err)
	}
}

// Delivery is one notify_log entry.
type Delivery struct {
	Time    time.Time
	Target  string // name, or the id if the target was deleted
	Subject string
	OK      bool
	Error   string
}

// Deliveries returns the newest delivery attempts.
func (c *Core) Deliveries(limit int) ([]Delivery, error) {
	rows, err := c.DB.Query(`SELECT l.ts, COALESCE(t.name, l.target_id), l.subject, l.ok, l.error FROM notify_log l
		LEFT JOIN notify_targets t ON t.id = l.target_id ORDER BY l.id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Delivery
	for rows.Next() {
		var d Delivery
		var ts int64
		if err := rows.Scan(&ts, &d.Target, &d.Subject, &d.OK, &d.Error); err != nil {
			return nil, err
		}
		d.Time = time.Unix(ts, 0)
		out = append(out, d)
	}
	return out, rows.Err()
}

// ---- rules -----------------------------------------------------------------

// Rule decides which alerts go to which targets.
type Rule struct {
	ID          string
	Name        string
	Enabled     bool
	Events      []string // patterns: "*", "hardware.*", "system.down"
	Scope       string   // "" = all systems, "tag:<tag>", "system:<id>"
	MinSeverity string
	Targets     []string // target ids
	OnResolve   bool
	RepeatHours int
	Created     time.Time
}

// Matches reports whether the rule applies to an alert of system s (nil for Catherium's own events).
func (r Rule) Matches(event, severity string, s *System) bool {
	if !r.Enabled || SeverityRank(severity) < SeverityRank(r.MinSeverity) {
		return false
	}
	ok := false
	for _, p := range r.Events {
		ok = ok || EventMatches(p, event)
	}
	if !ok {
		return false
	}
	switch {
	case r.Scope == "":
		return true
	case s == nil:
		return false
	case strings.HasPrefix(r.Scope, "system:"):
		return s.ID == strings.TrimPrefix(r.Scope, "system:")
	case strings.HasPrefix(r.Scope, "tag:"):
		return slices.Contains(s.Tags, strings.TrimPrefix(r.Scope, "tag:"))
	}
	return false
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

const ruleCols = `id, name, enabled, events, scope, min_severity, targets, on_resolve, repeat_hours, created`

func scanRule(row interface{ Scan(...any) error }) (Rule, error) {
	var r Rule
	var events, targets string
	var created int64
	if err := row.Scan(&r.ID, &r.Name, &r.Enabled, &events, &r.Scope, &r.MinSeverity, &targets, &r.OnResolve, &r.RepeatHours, &created); err != nil {
		return r, store.NotFound(err)
	}
	r.Events, r.Targets, r.Created = splitList(events), splitList(targets), unixOrZero(created)
	return r, nil
}

// Rule returns one rule.
func (c *Core) Rule(id string) (Rule, error) {
	return scanRule(c.DB.QueryRow(`SELECT `+ruleCols+` FROM notify_rules WHERE id = ?`, id))
}

// Rules lists all rules.
func (c *Core) Rules() ([]Rule, error) {
	rows, err := c.DB.Query(`SELECT ` + ruleCols + ` FROM notify_rules ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Rule
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (c *Core) validateRule(r *Rule) error {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" || len(r.Name) > 64 || strings.ContainsAny(r.Name, "\r\n\t") {
		return errors.New("enter a name (up to 64 characters)")
	}
	if len(r.Events) == 0 {
		return errors.New("select at least one event")
	}
	for _, e := range r.Events {
		if !validEventPattern(e) {
			return fmt.Errorf("unknown event %q", e)
		}
	}
	if SeverityRank(r.MinSeverity) < 0 {
		return errors.New("unknown severity")
	}
	if len(r.Targets) == 0 {
		return errors.New("select at least one target")
	}
	for _, t := range r.Targets {
		if _, _, err := c.TargetConfig(t); err != nil {
			return errors.New("a selected target does not exist")
		}
	}
	switch {
	case r.Scope == "":
	case strings.HasPrefix(r.Scope, "tag:"):
		if _, err := parseTags(strings.TrimPrefix(r.Scope, "tag:")); err != nil || len(r.Scope) == 4 {
			return errors.New("invalid tag")
		}
	case strings.HasPrefix(r.Scope, "system:"):
		if _, err := c.System(strings.TrimPrefix(r.Scope, "system:")); err != nil {
			return errors.New("the selected system does not exist")
		}
	default:
		return errors.New("invalid scope")
	}
	if r.RepeatHours < 0 || r.RepeatHours > 24*7 {
		return errors.New("repeat interval: 0 (never) to 168 hours")
	}
	return nil
}

func describeRule(r Rule) string {
	scope := r.Scope
	if scope == "" {
		scope = "all"
	}
	return fmt.Sprintf("events %s, scope %s, min %s, targets %d, resolve %v, repeat %dh, enabled %v",
		strings.Join(r.Events, ","), scope, r.MinSeverity, len(r.Targets), r.OnResolve, r.RepeatHours, r.Enabled)
}

// SaveRule creates (empty ID) or updates a rule.
func (c *Core) SaveRule(actor Actor, r Rule) (string, error) {
	action := "notify.rule.update"
	if r.ID == "" {
		action = "notify.rule.create"
	}
	err := func() error {
		if err := c.validateRule(&r); err != nil {
			return err
		}
		ev, tg := strings.Join(r.Events, ","), strings.Join(r.Targets, ",")
		if r.ID == "" {
			r.ID = keystore.RandomID()
			_, err := c.DB.Exec(`INSERT INTO notify_rules(id, name, enabled, events, scope, min_severity, targets, on_resolve, repeat_hours, created)
				VALUES(?,?,?,?,?,?,?,?,?,?)`, r.ID, r.Name, r.Enabled, ev, r.Scope, r.MinSeverity, tg, r.OnResolve, r.RepeatHours, time.Now().Unix())
			return uniqueErr(err, "rule")
		}
		res, err := c.DB.Exec(`UPDATE notify_rules SET name=?, enabled=?, events=?, scope=?, min_severity=?, targets=?, on_resolve=?, repeat_hours=? WHERE id=?`,
			r.Name, r.Enabled, ev, r.Scope, r.MinSeverity, tg, r.OnResolve, r.RepeatHours, r.ID)
		if err != nil {
			return uniqueErr(err, "rule")
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return store.ErrNotFound
		}
		return nil
	}()
	c.Audit(actor, action, r.Name, describeRule(r), err)
	return r.ID, err
}

// DeleteRule removes a rule.
func (c *Core) DeleteRule(actor Actor, id string) error {
	r, err := c.Rule(id)
	if err != nil {
		return err
	}
	_, err = c.DB.Exec(`DELETE FROM notify_rules WHERE id = ?`, id)
	c.Audit(actor, "notify.rule.delete", r.Name, "", err)
	return err
}

// ---- alerts ----------------------------------------------------------------

// Alert is a condition the monitor detected.
type Alert struct {
	ID         int64
	SystemID   string // "" for Catherium's own events
	SystemName string
	Event      string
	Key        string // distinguishes several alerts of one event, e.g. a mount point
	Severity   string
	State      string
	Summary    string
	Detail     string
	Started    time.Time
	Updated    time.Time
	Resolved   time.Time
	Notified   time.Time
	AckedBy    string
}

// Condition is a currently true alert condition reported by the monitor.
type Condition struct {
	Event    string
	Key      string
	Severity string
	Summary  string
	Detail   string
}

// AlertChange is a state change the dispatcher may notify about.
type AlertChange struct {
	Alert Alert
	Kind  string // "new", "escalated", "resolved"
}

const alertCols = `a.id, a.system_id, COALESCE(s.name, ''), a.event, a.key, a.severity, a.state, a.summary, a.detail, a.started, a.updated, a.resolved, a.notified, a.acked_by`

func scanAlert(row interface{ Scan(...any) error }) (Alert, error) {
	var a Alert
	var st, up, res, not int64
	err := row.Scan(&a.ID, &a.SystemID, &a.SystemName, &a.Event, &a.Key, &a.Severity, &a.State, &a.Summary, &a.Detail, &st, &up, &res, &not, &a.AckedBy)
	if err != nil {
		return a, store.NotFound(err)
	}
	a.Started, a.Updated, a.Resolved, a.Notified = unixOrZero(st), unixOrZero(up), unixOrZero(res), unixOrZero(not)
	return a, nil
}

func (c *Core) queryAlerts(where string, args ...any) ([]Alert, error) {
	rows, err := c.DB.Query(`SELECT `+alertCols+` FROM alerts a LEFT JOIN systems s ON s.id = a.system_id `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Alert returns one alert.
func (c *Core) Alert(id int64) (Alert, error) {
	l, err := c.queryAlerts(`WHERE a.id = ?`, id)
	if err != nil {
		return Alert{}, err
	}
	if len(l) == 0 {
		return Alert{}, store.ErrNotFound
	}
	return l[0], nil
}

// OpenAlerts returns firing alerts, most severe and newest first. systemID "" returns all.
func (c *Core) OpenAlerts(systemID string) ([]Alert, error) {
	order := ` ORDER BY CASE a.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, a.started DESC`
	if systemID != "" {
		return c.queryAlerts(`WHERE a.state = 'firing' AND a.system_id = ?`+order, systemID)
	}
	return c.queryAlerts(`WHERE a.state = 'firing'` + order)
}

// RecentAlerts returns resolved alerts, newest first.
func (c *Core) RecentAlerts(limit int) ([]Alert, error) {
	return c.queryAlerts(`WHERE a.state = 'resolved' ORDER BY a.resolved DESC LIMIT ?`, limit)
}

// AlertCounts returns the number of firing alerts per system ("" = Catherium) and severity.
func (c *Core) AlertCounts() (map[string]map[string]int, error) {
	rows, err := c.DB.Query(`SELECT system_id, severity, COUNT(*) FROM alerts WHERE state = 'firing' GROUP BY system_id, severity`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]int{}
	for rows.Next() {
		var id, sev string
		var n int
		if err := rows.Scan(&id, &sev, &n); err != nil {
			return nil, err
		}
		if out[id] == nil {
			out[id] = map[string]int{}
		}
		out[id][sev] = n
	}
	return out, rows.Err()
}

// SyncAlerts reconciles the firing alerts of one system ("" = Catherium)
// with the current conditions. Only events listed in evaluated are touched:
// an open alert of an evaluated event without a matching condition is
// resolved; events that could not be evaluated (e.g. no data) stay as they are.
func (c *Core) SyncAlerts(systemID string, evaluated []string, conds []Condition, now time.Time) ([]AlertChange, error) {
	var changes []AlertChange
	err := c.DB.Tx(func(tx *sql.Tx) error {
		open := map[string]Alert{}
		rows, err := tx.Query(`SELECT id, event, key, severity FROM alerts WHERE state = 'firing' AND system_id = ?`, systemID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var a Alert
			if err := rows.Scan(&a.ID, &a.Event, &a.Key, &a.Severity); err != nil {
				rows.Close()
				return err
			}
			open[a.Event+"\x00"+a.Key] = a
		}
		rows.Close()
		seen := map[string]bool{}
		for _, cd := range conds {
			k := cd.Event + "\x00" + cd.Key
			if seen[k] {
				continue
			}
			seen[k] = true
			if cur, ok := open[k]; ok {
				if _, err := tx.Exec(`UPDATE alerts SET severity = ?, summary = ?, detail = ?, updated = ? WHERE id = ?`,
					cd.Severity, cd.Summary, cd.Detail, now.Unix(), cur.ID); err != nil {
					return err
				}
				if SeverityRank(cd.Severity) > SeverityRank(cur.Severity) {
					changes = append(changes, AlertChange{Alert: Alert{ID: cur.ID}, Kind: "escalated"})
				}
				continue
			}
			res, err := tx.Exec(`INSERT INTO alerts(system_id, event, key, severity, state, summary, detail, started, updated) VALUES(?,?,?,?,?,?,?,?,?)`,
				systemID, cd.Event, cd.Key, cd.Severity, AlertFiring, cd.Summary, cd.Detail, now.Unix(), now.Unix())
			if err != nil {
				return err
			}
			id, _ := res.LastInsertId()
			changes = append(changes, AlertChange{Alert: Alert{ID: id}, Kind: "new"})
		}
		for k, a := range open {
			if seen[k] || !slices.Contains(evaluated, a.Event) {
				continue
			}
			if _, err := tx.Exec(`UPDATE alerts SET state = ?, resolved = ?, updated = ? WHERE id = ?`, AlertResolved, now.Unix(), now.Unix(), a.ID); err != nil {
				return err
			}
			changes = append(changes, AlertChange{Alert: Alert{ID: a.ID}, Kind: "resolved"})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for i := range changes {
		a, err := c.Alert(changes[i].Alert.ID)
		if err != nil {
			return nil, err
		}
		changes[i].Alert = a
	}
	return changes, nil
}

// ResolveSystemAlerts resolves every open alert of a system (used when a
// system is disabled or deleted).
func (c *Core) ResolveSystemAlerts(systemID string) error {
	now := time.Now().Unix()
	_, err := c.DB.Exec(`UPDATE alerts SET state = ?, resolved = ?, updated = ? WHERE state = 'firing' AND system_id = ?`, AlertResolved, now, now, systemID)
	return err
}

// MarkNotified records when an alert was last notified.
func (c *Core) MarkNotified(id int64, at time.Time) error {
	_, err := c.DB.Exec(`UPDATE alerts SET notified = ? WHERE id = ?`, at.Unix(), id)
	return err
}

// AckAlert marks a firing alert as acknowledged: no repeat notifications.
func (c *Core) AckAlert(actor Actor, id int64) error {
	a, err := c.Alert(id)
	if err != nil {
		return err
	}
	_, err = c.DB.Exec(`UPDATE alerts SET acked_by = ? WHERE id = ? AND state = 'firing'`, actor.Name, id)
	c.Audit(actor, "alert.ack", a.SystemName, a.Event+" "+a.Key, err)
	return err
}

// PruneAlerts removes resolved alerts and delivery logs older than retain.
func (c *Core) PruneAlerts(retain time.Duration) error {
	cut := time.Now().Add(-retain).Unix()
	if _, err := c.DB.Exec(`DELETE FROM alerts WHERE state = 'resolved' AND resolved < ?`, cut); err != nil {
		return err
	}
	_, err := c.DB.Exec(`DELETE FROM notify_log WHERE ts < ?`, cut)
	return err
}
