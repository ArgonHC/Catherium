package collect

import (
	"math"
	"testing"
	"time"
)

func TestDiskstats(t *testing.T) {
	a := ParseDiskstats([]string{
		"   8       0 sda 1000 0 2000 0 500 0 4000 0 0 100 0",
		"   8       1 sda1 900 0 1800 0 400 0 3000 0 0 90 0",
		" 259       0 nvme0n1 10 0 100 0 10 0 100 0 0 10 0",
		" 259       1 nvme0n1p1 10 0 100 0 10 0 100 0 0 10 0",
		"   7       0 loop0 10 0 100 0 0 0 0 0 0 0 0",
		"   9       0 md0 10 0 100 0 10 0 100 0 0 10 0",
		" 253       0 dm-0 10 0 100 0 10 0 100 0 0 10 0",
	})
	if len(a) != 3 || a["sda"].SectorsRead != 2000 || a["sda"].SectorsWritten != 4000 {
		t.Fatalf("parse: %+v", a)
	}
	b := map[string]DiskStat{"sda": {SectorsRead: 2000 + 2048, SectorsWritten: 4000 + 4096, MsIO: 100 + 500}, "nvme0n1": a["nvme0n1"], "md0": {SectorsRead: 100 + 2048, SectorsWritten: 100, MsIO: 10}}
	per, r, w, ok := DiskRates(a, b, time.Second)
	if !ok || r != 1024*512*2 || w != 4096*512 {
		t.Fatalf("totals: %v %v %v", r, w, ok)
	}
	if math.Abs(per["sda"].Busy-50) > 0.01 || per["md0"].Read != 2048*512 {
		t.Fatalf("per device: %+v", per)
	}
}

func TestIfaceRates(t *testing.T) {
	prev := map[string][2]uint64{"eth0": {1000, 2000}, "eth0.10": {0, 0}, "veth1": {0, 0}, "lo": {0, 0}, "vmbr0": {0, 0}}
	cur := map[string][2]uint64{"eth0": {3000, 2000}, "eth0.10": {100, 50}, "veth1": {99, 99}, "lo": {5, 5}, "vmbr0": {10, 10}}
	r := IfaceRates(prev, cur, 2*time.Second)
	if len(r) != 3 || r["eth0"] != [2]float64{1000, 0} || r["eth0.10"] != [2]float64{50, 25} {
		t.Fatalf("%v", r)
	}
}
