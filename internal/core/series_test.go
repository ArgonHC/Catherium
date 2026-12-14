package core_test

import (
	"math"
	"testing"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/testutil"
)

func TestRollupAndGraph(t *testing.T) {
	c, _ := testutil.NewCore(t)
	sys, err := c.CreateSystem(actor, core.SystemInput{Name: "s1", Address: "192.0.2.1", Username: "catherium", AuthMethod: core.AuthCatheriumKey, Enabled: true, SSHEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	h := core.History{Raw: 48 * time.Hour, FiveMin: 30 * 24 * time.Hour, Hour: 365 * 24 * time.Hour}
	now := time.Now().Truncate(time.Hour)
	start := now.Add(-3 * time.Hour)
	// One sample per minute for 3 hours: CPU = minute of the hour.
	for ts := start; ts.Before(now); ts = ts.Add(time.Minute) {
		cpu := float64(ts.Minute())
		if err := c.SaveSample(core.Sample{SystemID: sys.ID, Time: ts, CPU: &cpu, MemUsed: 50, MemTotal: 100}); err != nil {
			t.Fatal(err)
		}
		if err := c.SaveSeries(sys.ID, ts, []core.SeriesPoint{{Kind: core.SeriesNet, Name: "eth0", A: core.F(100), B: core.F(cpu)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Rollup(h, now.Add(65*time.Minute)); err != nil {
		t.Fatal(err)
	}
	// Running it again must not change anything.
	if err := c.Rollup(h, now.Add(65*time.Minute)); err != nil {
		t.Fatal(err)
	}
	pts, err := c.Graph(h, sys.ID, core.SeriesSys, "cpu", start, now, 36)
	if err != nil {
		t.Fatal(err)
	}
	if len(pts) != 36 {
		t.Fatalf("raw graph: %d points", len(pts))
	}
	if pts[0].A != 2 || pts[0].AMax != 4 { // minutes 0..4
		t.Fatalf("first raw bucket: %+v", pts[0])
	}
	mem, _ := c.Graph(h, sys.ID, core.SeriesSys, "mem", start, now, 10)
	if mem[0].A != 50 || !math.IsNaN(mem[0].B) {
		t.Fatalf("mem: %+v", mem[0])
	}
	// Force the rollup path by shrinking raw retention.
	h2 := h
	h2.Raw = time.Minute
	r5, err := c.Graph(h2, sys.ID, core.SeriesSys, "cpu", start, now, 36)
	if err != nil || len(r5) != 36 || r5[0].A != 2 || r5[0].AMax != 4 {
		t.Fatalf("5m rollup: %v %d %+v", err, len(r5), r5[0])
	}
	h3 := h2
	h3.FiveMin = time.Minute
	r1, err := c.Graph(h3, sys.ID, core.SeriesSys, "cpu", start, now, 10)
	if err != nil || len(r1) != 3 || r1[0].A != 29.5 || r1[0].AMax != 59 {
		t.Fatalf("1h rollup: %v %+v", err, r1)
	}
	net, err := c.Graph(h3, sys.ID, core.SeriesNet, "eth0", start, now, 10)
	if err != nil || len(net) != 3 || net[0].A != 100 || net[0].BMax != 59 {
		t.Fatalf("net rollup: %v %+v", err, net)
	}
	names, _ := c.SeriesNames(sys.ID, core.SeriesNet, start)
	if len(names) != 1 || names[0] != "eth0" {
		t.Fatalf("names: %v", names)
	}
}
