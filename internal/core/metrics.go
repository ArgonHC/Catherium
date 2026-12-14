package core

import (
	"database/sql"
	"time"
)

// Sample is one measurement of a system. Pointer fields are nil when the
// value could not be measured (e.g. CPU on the first poll).
type Sample struct {
	SystemID  string
	Time      time.Time
	CPU       *float64 // percent busy
	MemUsed   int64    // bytes
	MemTotal  int64
	SwapUsed  int64
	SwapTotal int64
	Load1     float64
	Load5     float64
	Load15    float64
	DiskUsed  int64 // root filesystem, bytes
	DiskTotal int64
	NetRx     *float64 // bytes/s, all non-loopback interfaces
	NetTx     *float64
	Uptime    int64    // seconds
	TimeOff   *float64 // seconds: system clock minus Catherium's clock
	DiskRead  *float64 // bytes/s, all physical disks
	DiskWrite *float64
}

// MemPct returns used memory in percent.
func (s Sample) MemPct() float64 { return pct(s.MemUsed, s.MemTotal) }

// DiskPct returns used root filesystem space in percent.
func (s Sample) DiskPct() float64 { return pct(s.DiskUsed, s.DiskTotal) }

// SwapPct returns used swap in percent.
func (s Sample) SwapPct() float64 { return pct(s.SwapUsed, s.SwapTotal) }

func pct(a, b int64) float64 {
	if b <= 0 {
		return 0
	}
	return float64(a) * 100 / float64(b)
}

// SaveSample stores a sample.
func (c *Core) SaveSample(s Sample) error {
	_, err := c.DB.Exec(`INSERT OR REPLACE INTO metrics(system_id, ts, cpu, mem_used, mem_total, swap_used, swap_total, load1, load5, load15,
		disk_used, disk_total, net_rx, net_tx, uptime, time_off, disk_read, disk_write) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		s.SystemID, s.Time.Unix(), s.CPU, s.MemUsed, s.MemTotal, s.SwapUsed, s.SwapTotal, s.Load1, s.Load5, s.Load15,
		s.DiskUsed, s.DiskTotal, s.NetRx, s.NetTx, s.Uptime, s.TimeOff, s.DiskRead, s.DiskWrite)
	return err
}

const sampleCols = `system_id, ts, cpu, mem_used, mem_total, swap_used, swap_total, load1, load5, load15, disk_used, disk_total, net_rx, net_tx, uptime, time_off, disk_read, disk_write`

func scanSample(row interface{ Scan(...any) error }) (Sample, error) {
	var s Sample
	var ts int64
	var cpu, rx, tx, off, dr, dw sql.NullFloat64
	err := row.Scan(&s.SystemID, &ts, &cpu, &s.MemUsed, &s.MemTotal, &s.SwapUsed, &s.SwapTotal, &s.Load1, &s.Load5, &s.Load15,
		&s.DiskUsed, &s.DiskTotal, &rx, &tx, &s.Uptime, &off, &dr, &dw)
	s.Time = time.Unix(ts, 0)
	f := func(n sql.NullFloat64) *float64 {
		if !n.Valid {
			return nil
		}
		v := n.Float64
		return &v
	}
	s.CPU, s.NetRx, s.NetTx, s.TimeOff = f(cpu), f(rx), f(tx), f(off)
	s.DiskRead, s.DiskWrite = f(dr), f(dw)
	return s, err
}

// LatestSamples returns the newest sample per system (key: system id).
func (c *Core) LatestSamples() (map[string]Sample, error) {
	rows, err := c.DB.Query(`SELECT ` + sampleCols + ` FROM metrics m WHERE ts = (SELECT MAX(ts) FROM metrics WHERE system_id = m.system_id)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Sample{}
	for rows.Next() {
		s, err := scanSample(rows)
		if err != nil {
			return nil, err
		}
		out[s.SystemID] = s
	}
	return out, rows.Err()
}

// Samples returns the samples of one system since a time, oldest first.
func (c *Core) Samples(systemID string, since time.Time) ([]Sample, error) {
	rows, err := c.DB.Query(`SELECT `+sampleCols+` FROM metrics WHERE system_id = ? AND ts >= ? ORDER BY ts`, systemID, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Sample
	for rows.Next() {
		s, err := scanSample(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// PruneSamples deletes raw samples and series older than the retention
// period. Rollups are pruned by Rollup.
func (c *Core) PruneSamples(retain time.Duration) error {
	cut := time.Now().Add(-retain).Unix()
	if _, err := c.DB.Exec(`DELETE FROM metrics WHERE ts < ?`, cut); err != nil {
		return err
	}
	_, err := c.DB.Exec(`DELETE FROM series WHERE ts < ?`, cut)
	return err
}
