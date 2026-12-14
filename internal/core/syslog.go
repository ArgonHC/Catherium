package core

import (
	"database/sql"
	"net/netip"
	"strings"
	"time"

	"github.com/ArgonHC/Catherium/internal/syslog"
)

// SaveSyslog stores received messages in one transaction.
func (c *Core) SaveSyslog(msgs []syslog.Message) error {
	return c.DB.Tx(func(tx *sql.Tx) error {
		st, err := tx.Prepare(`INSERT INTO syslog(received, ts, system_id, source, host, facility, severity, app, msg) VALUES(?,?,?,?,?,?,?,?,?)`)
		if err != nil {
			return err
		}
		defer st.Close()
		for _, m := range msgs {
			var ts int64
			if !m.Time.IsZero() {
				ts = m.Time.UnixMilli()
			}
			if _, err := st.Exec(m.Received.UnixMilli(), ts, m.SystemID, m.Source, clipStr(m.Host, 255), m.Facility, m.Severity, clipStr(m.App, 128), m.Msg); err != nil {
				return err
			}
		}
		return nil
	})
}

func clipStr(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// LogEntry is a stored syslog message.
type LogEntry struct {
	ID         int64
	Received   time.Time
	Time       time.Time
	SystemID   string
	SystemName string
	Source     string
	Host       string
	Facility   int
	Severity   int
	App        string
	Msg        string
}

// SeverityName returns "err", "warning", … for the entry.
func (e LogEntry) SeverityName() string { return syslog.SeverityNames[e.Severity&7] }

// FacilityName returns "daemon", "auth", … for the entry.
func (e LogEntry) FacilityName() string {
	if e.Facility >= 0 && e.Facility < len(syslog.FacilityNames) {
		return syslog.FacilityNames[e.Facility]
	}
	return "?"
}

// LogFilter selects syslog messages. Severity is the highest number to show
// (0 = emerg only, 7 = everything).
type LogFilter struct {
	SystemID string // "" all, "-" unknown senders
	Severity int
	Text     string
	Before   int64 // id for paging (0 = newest)
	After    int64 // id for live updates
	Since    time.Time
	Limit    int
}

// Logs returns matching messages, newest first.
func (c *Core) Logs(f LogFilter) ([]LogEntry, error) {
	q := `SELECT l.id, l.received, l.ts, l.system_id, COALESCE(s.name, ''), l.source, l.host, l.facility, l.severity, l.app, l.msg
		FROM syslog l LEFT JOIN systems s ON s.id = l.system_id WHERE l.severity <= ?`
	args := []any{f.Severity}
	switch f.SystemID {
	case "":
	case "-":
		q += ` AND l.system_id = ''`
	default:
		q += ` AND l.system_id = ?`
		args = append(args, f.SystemID)
	}
	if t := strings.TrimSpace(f.Text); t != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(t) + "%"
		q += ` AND (l.msg LIKE ? ESCAPE '\' OR l.app LIKE ? ESCAPE '\' OR l.host LIKE ? ESCAPE '\')`
		args = append(args, like, like, like)
	}
	if f.Before > 0 {
		q += ` AND l.id < ?`
		args = append(args, f.Before)
	}
	if f.After > 0 {
		q += ` AND l.id > ?`
		args = append(args, f.After)
	}
	if !f.Since.IsZero() {
		q += ` AND l.received >= ?`
		args = append(args, f.Since.UnixMilli())
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 200
	}
	q += ` ORDER BY l.id DESC LIMIT ?`
	args = append(args, f.Limit)
	rows, err := c.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LogEntry
	for rows.Next() {
		var e LogEntry
		var rec, ts int64
		if err := rows.Scan(&e.ID, &rec, &ts, &e.SystemID, &e.SystemName, &e.Source, &e.Host, &e.Facility, &e.Severity, &e.App, &e.Msg); err != nil {
			return nil, err
		}
		e.Received = time.UnixMilli(rec)
		if ts != 0 {
			e.Time = time.UnixMilli(ts)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneSyslog deletes messages older than retain, in chunks.
func (c *Core) PruneSyslog(retain time.Duration) error {
	cut := time.Now().Add(-retain).UnixMilli()
	for {
		res, err := c.DB.Exec(`DELETE FROM syslog WHERE id IN (SELECT id FROM syslog WHERE received < ? LIMIT 10000)`, cut)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n < 10000 {
			return nil
		}
	}
}

// SyslogSevere counts messages with severity crit or worse per system since t.
func (c *Core) SyslogSevere(since time.Time) (map[string]LogEntry, map[string]int, error) {
	rows, err := c.DB.Query(`SELECT system_id, COUNT(*), MAX(id) FROM syslog WHERE severity <= 2 AND received >= ? AND system_id != '' GROUP BY system_id`, since.UnixMilli())
	if err != nil {
		return nil, nil, err
	}
	counts := map[string]int{}
	lastIDs := map[string]int64{}
	for rows.Next() {
		var id string
		var n int
		var last int64
		if err := rows.Scan(&id, &n, &last); err != nil {
			rows.Close()
			return nil, nil, err
		}
		counts[id], lastIDs[id] = n, last
	}
	rows.Close()
	latest := map[string]LogEntry{}
	for id, last := range lastIDs {
		l, err := c.Logs(LogFilter{SystemID: id, Severity: 2, Before: last + 1, Limit: 1})
		if err == nil && len(l) == 1 {
			latest[id] = l[0]
		}
	}
	return latest, counts, nil
}

// SystemAddresses maps every known address of enabled systems (the
// configured address if it is an IP, and the addresses from the inventory)
// to the system ID. Host names are resolved by the caller.
func (c *Core) SystemAddresses() (map[netip.Addr]string, map[string]string, error) {
	systems, err := c.Systems()
	if err != nil {
		return nil, nil, err
	}
	ips := map[netip.Addr]string{}
	names := map[string]string{}
	for _, s := range systems {
		if a, err := netip.ParseAddr(s.Address); err == nil {
			ips[a.Unmap()] = s.ID
		} else {
			names[s.Address] = s.ID
		}
		for _, ifc := range s.Facts.Interfaces {
			for _, cidr := range ifc.Addresses {
				if p, err := netip.ParsePrefix(cidr); err == nil && !p.Addr().IsLoopback() && !p.Addr().IsLinkLocalUnicast() {
					if _, taken := ips[p.Addr().Unmap()]; !taken {
						ips[p.Addr().Unmap()] = s.ID
					}
				}
			}
		}
	}
	return ips, names, nil
}
