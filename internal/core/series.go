package core

import (
	"database/sql"
	"fmt"
	"math"
	"strconv"
	"time"
)

// Series kinds.
const (
	SeriesNet   = "net"  // a = rx, b = tx (bytes/s)
	SeriesDisk  = "disk" // a = read, b = write (bytes/s), c = busy %
	SeriesTemp  = "temp" // a = °C
	SeriesFan   = "fan"  // a = rpm
	SeriesVol   = "vol"  // a = used %
	SeriesSys   = "sys"  // rollups of the metrics table, see sysExprs
	maxNameSize = 64
)

// SeriesPoint is one value of a per-object series. Nil fields are not stored.
type SeriesPoint struct {
	Kind, Name string
	A, B, C    *float64
}

// F returns a pointer to v (for building SeriesPoints).
func F(v float64) *float64 { return &v }

// SaveSeries stores the points of one poll.
func (c *Core) SaveSeries(systemID string, at time.Time, pts []SeriesPoint) error {
	if len(pts) == 0 {
		return nil
	}
	return c.DB.Tx(func(tx *sql.Tx) error {
		st, err := tx.Prepare(`INSERT OR REPLACE INTO series(system_id, kind, name, ts, a, b, c) VALUES(?,?,?,?,?,?,?)`)
		if err != nil {
			return err
		}
		defer st.Close()
		for _, p := range pts {
			name := p.Name
			if len(name) > maxNameSize {
				name = name[:maxNameSize]
			}
			if _, err := st.Exec(systemID, p.Kind, name, at.Unix(), p.A, p.B, p.C); err != nil {
				return err
			}
		}
		return nil
	})
}

// SeriesNames lists the object names of a kind seen since a time.
func (c *Core) SeriesNames(systemID, kind string, since time.Time) ([]string, error) {
	rows, err := c.DB.Query(`SELECT DISTINCT name FROM series WHERE system_id = ? AND kind = ? AND ts >= ?
		UNION SELECT DISTINCT name FROM rollups WHERE system_id = ? AND kind = ? AND bucket >= ? ORDER BY 1`,
		systemID, kind, since.Unix(), systemID, kind, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// sysExprs maps the "sys" metric names to SQL over the metrics table
// (up to three values a, b, c).
var sysExprs = map[string][3]string{
	"cpu":     {"cpu", "NULL", "NULL"},
	"mem":     {"CASE WHEN mem_total > 0 THEN mem_used * 100.0 / mem_total END", "CASE WHEN swap_total > 0 THEN swap_used * 100.0 / swap_total END", "NULL"},
	"load":    {"load1", "load5", "load15"},
	"disk":    {"CASE WHEN disk_total > 0 THEN disk_used * 100.0 / disk_total END", "NULL", "NULL"},
	"net":     {"net_rx", "net_tx", "NULL"},
	"io":      {"disk_read", "disk_write", "NULL"},
	"timeoff": {"time_off", "NULL", "NULL"},
}

// SysMetrics are the names usable with kind "sys".
var SysMetrics = []string{"cpu", "mem", "load", "disk", "net", "io", "timeoff"}

// GraphPoint is an aggregated value; NaN means no data in that interval.
type GraphPoint struct {
	T                time.Time
	A, B, C          float64 // averages
	AMax, BMax, CMax float64 // maxima
}

// Rollup resolutions and default retention.
const (
	Res5m = 300
	Res1h = 3600
)

// History controls how long each resolution is kept.
type History struct {
	Raw, FiveMin, Hour time.Duration
}

// Graph returns about maxPoints aggregated points of one series between
// from and to. It reads raw samples while they are retained, then 5-minute
// and finally hourly rollups.
func (c *Core) Graph(h History, systemID, kind, name string, from, to time.Time, maxPoints int) ([]GraphPoint, error) {
	if maxPoints < 10 {
		maxPoints = 10
	}
	now := time.Now()
	span := to.Sub(from)
	var native int64
	src := "raw"
	switch {
	case from.After(now.Add(-h.Raw)):
		native = 1
	case from.After(now.Add(-h.FiveMin)):
		src, native = "5m", Res5m
	default:
		src, native = "1h", Res1h
	}
	step := max(int64(span.Seconds())/int64(maxPoints), native, 1)
	if src != "raw" {
		step = (step + native - 1) / native * native
	}
	var q string
	var args []any
	switch {
	case src == "raw" && kind == SeriesSys:
		e, ok := sysExprs[name]
		if !ok {
			return nil, fmt.Errorf("unknown metric %q", name)
		}
		q = `SELECT (ts/?)*? AS b, AVG(` + e[0] + `), MAX(` + e[0] + `), AVG(` + e[1] + `), MAX(` + e[1] + `), AVG(` + e[2] + `), MAX(` + e[2] + `)
			FROM metrics WHERE system_id = ? AND ts >= ? AND ts < ? GROUP BY b ORDER BY b`
		args = []any{step, step, systemID, from.Unix(), to.Unix()}
	case src == "raw":
		q = `SELECT (ts/?)*? AS b, AVG(a), MAX(a), AVG(b), MAX(b), AVG(c), MAX(c)
			FROM series WHERE system_id = ? AND kind = ? AND name = ? AND ts >= ? AND ts < ? GROUP BY 1 ORDER BY 1`
		args = []any{step, step, systemID, kind, name, from.Unix(), to.Unix()}
	default:
		res := Res5m
		if src == "1h" {
			res = Res1h
		}
		q = `SELECT (bucket/?)*? AS bb,
			SUM(a_avg*n)/SUM(CASE WHEN a_avg IS NOT NULL THEN n END), MAX(a_max),
			SUM(b_avg*n)/SUM(CASE WHEN b_avg IS NOT NULL THEN n END), MAX(b_max),
			SUM(c_avg*n)/SUM(CASE WHEN c_avg IS NOT NULL THEN n END), MAX(c_max)
			FROM rollups WHERE system_id = ? AND res = ? AND kind = ? AND name = ? AND bucket >= ? AND bucket < ? GROUP BY bb ORDER BY bb`
		args = []any{step, step, systemID, res, kind, name, from.Unix(), to.Unix()}
	}
	rows, err := c.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GraphPoint
	for rows.Next() {
		var b int64
		var v [6]sql.NullFloat64
		if err := rows.Scan(&b, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]); err != nil {
			return nil, err
		}
		n := func(x sql.NullFloat64) float64 {
			if !x.Valid {
				return math.NaN()
			}
			return x.Float64
		}
		out = append(out, GraphPoint{T: time.Unix(b, 0), A: n(v[0]), AMax: n(v[1]), B: n(v[2]), BMax: n(v[3]), C: n(v[4]), CMax: n(v[5])})
	}
	return out, rows.Err()
}

// Rollup aggregates completed 5-minute and hourly buckets and prunes old
// rollups. It is idempotent and catches up after downtime.
func (c *Core) Rollup(h History, now time.Time) error {
	// 5 minutes from raw data. Wait one extra bucket for late samples.
	until := now.Unix()/Res5m*Res5m - Res5m
	from, err := c.rollupMark("rollup_5m", until, "SELECT MIN(ts) FROM metrics")
	if err != nil {
		return err
	}
	for from < until {
		to := min(from+12*Res5m, until) // one hour per transaction
		if err := c.DB.Tx(func(tx *sql.Tx) error {
			for name, e := range sysExprs {
				_, err := tx.Exec(`INSERT OR REPLACE INTO rollups(system_id, res, kind, name, bucket, n, a_avg, a_max, b_avg, b_max, c_avg, c_max)
					SELECT system_id, ?, 'sys', ?, (ts/?)*?, COUNT(*), AVG(`+e[0]+`), MAX(`+e[0]+`), AVG(`+e[1]+`), MAX(`+e[1]+`), AVG(`+e[2]+`), MAX(`+e[2]+`)
					FROM metrics WHERE ts >= ? AND ts < ? GROUP BY system_id, (ts/?)*?`, Res5m, name, Res5m, Res5m, from, to, Res5m, Res5m)
				if err != nil {
					return err
				}
			}
			if _, err := tx.Exec(`INSERT OR REPLACE INTO rollups(system_id, res, kind, name, bucket, n, a_avg, a_max, b_avg, b_max, c_avg, c_max)
				SELECT system_id, ?, kind, name, (ts/?)*?, COUNT(*), AVG(a), MAX(a), AVG(b), MAX(b), AVG(c), MAX(c)
				FROM series WHERE ts >= ? AND ts < ? GROUP BY system_id, kind, name, (ts/?)*?`, Res5m, Res5m, Res5m, from, to, Res5m, Res5m); err != nil {
				return err
			}
			return setMeta(tx, "rollup_5m", []byte(strconv.FormatInt(to, 10)))
		}); err != nil {
			return err
		}
		from = to
	}
	// Hours from the 5-minute rollups.
	untilH := now.Unix()/Res1h*Res1h - Res1h
	fromH, err := c.rollupMark("rollup_1h", untilH, "SELECT MIN(bucket) FROM rollups WHERE res = 300")
	if err != nil {
		return err
	}
	for fromH < untilH {
		to := min(fromH+24*Res1h, untilH)
		if err := c.DB.Tx(func(tx *sql.Tx) error {
			if _, err := tx.Exec(`INSERT OR REPLACE INTO rollups(system_id, res, kind, name, bucket, n, a_avg, a_max, b_avg, b_max, c_avg, c_max)
				SELECT system_id, ?, kind, name, (bucket/?)*?, SUM(n),
				SUM(a_avg*n)/SUM(CASE WHEN a_avg IS NOT NULL THEN n END), MAX(a_max),
				SUM(b_avg*n)/SUM(CASE WHEN b_avg IS NOT NULL THEN n END), MAX(b_max),
				SUM(c_avg*n)/SUM(CASE WHEN c_avg IS NOT NULL THEN n END), MAX(c_max)
				FROM rollups WHERE res = ? AND bucket >= ? AND bucket < ? GROUP BY system_id, kind, name, (bucket/?)*?`,
				Res1h, Res1h, Res1h, Res5m, fromH, to, Res1h, Res1h); err != nil {
				return err
			}
			return setMeta(tx, "rollup_1h", []byte(strconv.FormatInt(to, 10)))
		}); err != nil {
			return err
		}
		fromH = to
	}
	if _, err := c.DB.Exec(`DELETE FROM rollups WHERE res = ? AND bucket < ?`, Res5m, now.Add(-h.FiveMin).Unix()); err != nil {
		return err
	}
	_, err = c.DB.Exec(`DELETE FROM rollups WHERE res = ? AND bucket < ?`, Res1h, now.Add(-h.Hour).Unix())
	return err
}

// rollupMark returns where aggregation continues: the stored mark, or the
// start of the oldest data.
func (c *Core) rollupMark(key string, until int64, oldest string) (int64, error) {
	if v, err := c.getMeta(key); err == nil {
		return strconv.ParseInt(string(v), 10, 64)
	}
	var m sql.NullInt64
	if err := c.DB.QueryRow(oldest).Scan(&m); err != nil {
		return 0, err
	}
	if !m.Valid {
		return until, nil
	}
	return m.Int64, nil
}
