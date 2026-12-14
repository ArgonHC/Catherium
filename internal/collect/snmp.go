package collect

import (
	"context"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/snmp"
)

type snmpCounters struct {
	At     time.Time
	Ifaces map[string][2]uint64
}

// PollSNMP reads a device over SNMP and stores its health data, sensor
// series and, for systems without SSH, a regular sample (CPU, memory,
// load, network, fullest volume) so that the dashboard works the same way.
func (c *Collector) PollSNMP(ctx context.Context, s core.System) (*snmp.Data, error) {
	cfg, err := c.Core.SNMPConfig(s)
	if err != nil {
		c.Core.SaveSNMP(s.ID, nil, err)
		return nil, err
	}
	d, err := snmp.Poll(ctx, snmp.Target{Address: s.Address, Port: s.SNMPPort, Config: cfg, Timeout: c.SNMPTimeout, Retries: 2})
	if err != nil {
		c.Core.SaveSNMP(s.ID, nil, err)
		if !s.SSHReady() {
			c.Core.RecordError(s.ID, err)
		}
		c.Log.Debug("snmp poll failed", "system", s.Name, "err", err)
		return nil, err
	}
	if err := c.Core.SaveSNMP(s.ID, d, nil); err != nil {
		return d, err
	}
	now := d.Time
	var pts []core.SeriesPoint
	for _, t := range d.Temps {
		pts = append(pts, core.SeriesPoint{Kind: core.SeriesTemp, Name: t.Name, A: core.F(t.Celsius)})
	}
	for _, dk := range d.Disks {
		if dk.Celsius > 0 {
			pts = append(pts, core.SeriesPoint{Kind: core.SeriesTemp, Name: "Disk " + dk.Slot, A: core.F(dk.Celsius)})
		}
	}
	for _, f := range d.Fans {
		pts = append(pts, core.SeriesPoint{Kind: core.SeriesFan, Name: f.Name, A: core.F(float64(f.RPM))})
	}
	for _, v := range d.Volumes {
		if v.Capacity > 0 {
			pts = append(pts, core.SeriesPoint{Kind: core.SeriesVol, Name: v.Name, A: core.F(v.UsedPct())})
		}
	}
	if !s.SSHReady() {
		sm := core.Sample{SystemID: s.ID, Time: now, CPU: d.CPU, MemUsed: d.MemUsed, MemTotal: d.MemTotal, Uptime: d.Uptime}
		if len(d.Load) == 3 {
			sm.Load1, sm.Load5, sm.Load15 = d.Load[0], d.Load[1], d.Load[2]
		}
		sm.DiskUsed, sm.DiskTotal = fullest(d)
		cur := snmpCounters{At: now, Ifaces: map[string][2]uint64{}}
		for _, it := range d.Interfaces {
			if it.Oper == "up" || it.In > 0 {
				cur.Ifaces[it.Name] = [2]uint64{it.In, it.Out}
			}
		}
		c.mu.Lock()
		prev, ok := c.prevIf[s.ID]
		c.prevIf[s.ID] = cur
		c.mu.Unlock()
		if ok {
			var rx, tx float64
			for name, r := range IfaceRates(prev.Ifaces, cur.Ifaces, now.Sub(prev.At)) {
				pts = append(pts, core.SeriesPoint{Kind: core.SeriesNet, Name: name, A: core.F(r[0]), B: core.F(r[1])})
				if !skipIface(name) {
					rx += r[0]
					tx += r[1]
				}
			}
			sm.NetRx, sm.NetTx = &rx, &tx
		}
		if err := c.Core.SaveSample(sm); err != nil {
			return d, err
		}
		c.Core.RecordSeen(s.ID)
	}
	return d, c.Core.SaveSeries(s.ID, now, pts)
}

// fullest returns used and total bytes of the fullest volume or disk.
func fullest(d *snmp.Data) (used, total int64) {
	best := -1.0
	consider := func(u, t int64) {
		if t <= 0 {
			return
		}
		if p := float64(u) / float64(t); p > best {
			best, used, total = p, u, t
		}
	}
	for _, v := range d.Volumes {
		consider(v.Capacity-v.Free, v.Capacity)
	}
	if best < 0 {
		for _, st := range d.Storage {
			if st.Kind == "disk" {
				consider(st.Used, st.Size)
			}
		}
	}
	return
}
