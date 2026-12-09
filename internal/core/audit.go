package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/ArgonHC/Catherium/internal/keystore"
)

// AuditEntry is one record of the tamper-evident audit log. Each entry's
// MAC covers its content and the previous entry's MAC, so deleting or
// changing an entry breaks the chain.
type AuditEntry struct {
	Seq    int64
	Time   time.Time
	Actor  string
	IP     string
	Action string
	Target string
	Detail string
	Result string
	Prev   string
	MAC    string
}

func (c *Core) auditMAC(e AuditEntry) string {
	m := hmac.New(sha256.New, keystore.SubKey(c.appKey, "audit-mac"))
	fmt.Fprintf(m, "%d\x00%d\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s", e.Seq, e.Time.UnixNano(), e.Actor, e.IP, e.Action, e.Target, e.Detail, e.Result, e.Prev)
	return hex.EncodeToString(m.Sum(nil))
}

// Audit appends an entry. err == nil records "ok", otherwise the error text.
// Failures to write the audit log are logged, never silently dropped.
func (c *Core) Audit(actor Actor, action, target, detail string, err error) {
	result := "ok"
	if err != nil {
		result = "error: " + err.Error()
	}
	clip := func(s string, n int) string {
		s = strings.ToValidUTF8(s, "?")
		if len(s) > n {
			return s[:n] + "…"
		}
		return s
	}
	c.auditMu.Lock()
	defer c.auditMu.Unlock()
	werr := c.DB.Tx(func(tx *sql.Tx) error {
		e := AuditEntry{Time: time.Now().UTC(), Actor: clip(actor.Name, 128), IP: clip(actor.IP, 64), Action: action,
			Target: clip(target, 256), Detail: clip(detail, 2048), Result: clip(result, 1024)}
		var prevSeq sql.NullInt64
		var prevMAC sql.NullString
		if err := tx.QueryRow(`SELECT seq, mac FROM audit ORDER BY seq DESC LIMIT 1`).Scan(&prevSeq, &prevMAC); err != nil && err != sql.ErrNoRows {
			return err
		}
		e.Seq = prevSeq.Int64 + 1
		e.Prev = prevMAC.String
		e.MAC = c.auditMAC(e)
		_, err := tx.Exec(`INSERT INTO audit(seq, ts, actor, ip, action, target, detail, result, prev, mac) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			e.Seq, e.Time.UnixNano(), e.Actor, e.IP, e.Action, e.Target, e.Detail, e.Result, e.Prev, e.MAC)
		return err
	})
	if werr != nil {
		c.Log.Error("audit write failed", "action", action, "err", werr)
	}
}

// AuditList returns entries newest first, optionally filtered by a text.
func (c *Core) AuditList(filter string, limit, offset int) ([]AuditEntry, error) {
	q := `SELECT seq, ts, actor, ip, action, target, detail, result, prev, mac FROM audit`
	var args []any
	if filter != "" {
		q += ` WHERE actor LIKE ? ESCAPE '\' OR action LIKE ? ESCAPE '\' OR target LIKE ? ESCAPE '\' OR detail LIKE ? ESCAPE '\'`
		f := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(filter) + "%"
		args = append(args, f, f, f, f)
	}
	q += ` ORDER BY seq DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := c.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ts int64
		if err := rows.Scan(&e.Seq, &ts, &e.Actor, &e.IP, &e.Action, &e.Target, &e.Detail, &e.Result, &e.Prev, &e.MAC); err != nil {
			return nil, err
		}
		e.Time = time.Unix(0, ts)
		out = append(out, e)
	}
	return out, rows.Err()
}

// AuditVerify checks the whole chain and returns the number of entries and
// the first broken sequence number (0 = intact).
func (c *Core) AuditVerify() (count int64, brokenAt int64, err error) {
	rows, err := c.DB.Query(`SELECT seq, ts, actor, ip, action, target, detail, result, prev, mac FROM audit ORDER BY seq`)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	prev := ""
	var expect int64 = 1
	for rows.Next() {
		var e AuditEntry
		var ts int64
		if err := rows.Scan(&e.Seq, &ts, &e.Actor, &e.IP, &e.Action, &e.Target, &e.Detail, &e.Result, &e.Prev, &e.MAC); err != nil {
			return count, 0, err
		}
		e.Time = time.Unix(0, ts).UTC()
		count++
		if e.Seq != expect || e.Prev != prev || !hmac.Equal([]byte(c.auditMAC(e)), []byte(e.MAC)) {
			return count, e.Seq, nil
		}
		prev, expect = e.MAC, e.Seq+1
	}
	return count, 0, rows.Err()
}
