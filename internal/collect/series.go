package collect

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// GraphIface reports whether an interface gets its own traffic graph:
// physical NICs, bonds, VLANs and bridges such as vmbr0 do; loopback and the
// per-container/per-VM helper interfaces (veth, tap, fw*) do not, because a
// container host would otherwise produce hundreds of series.
func GraphIface(name string) bool {
	if name == "lo" || name == "" {
		return false
	}
	for _, p := range []string{"veth", "tap", "fwbr", "fwpr", "fwln", "cali", "flannel", "cni", "lxc", "vnet"} {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	return true
}

// MaxSeriesPerKind limits the number of interfaces or disks recorded per system.
const MaxSeriesPerKind = 32

// IfaceRates returns bytes/s per graphed interface between two readings.
func IfaceRates(prev, cur map[string][2]uint64, dt time.Duration) map[string][2]float64 {
	out := map[string][2]float64{}
	s := dt.Seconds()
	if s <= 0 {
		return out
	}
	names := make([]string, 0, len(cur))
	for n := range cur {
		if GraphIface(n) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	for _, n := range names {
		p, ok := prev[n]
		c := cur[n]
		if !ok || c[0] < p[0] || c[1] < p[1] {
			continue
		}
		out[n] = [2]float64{float64(c[0]-p[0]) / s, float64(c[1]-p[1]) / s}
		if len(out) >= MaxSeriesPerKind {
			break
		}
	}
	return out
}

// DiskStat holds the counters of one block device from /proc/diskstats.
type DiskStat struct {
	SectorsRead, SectorsWritten uint64
	MsIO                        uint64 // milliseconds spent doing I/O
}

var (
	partitionRe = regexp.MustCompile(`^((sd|hd|vd|xvd)[a-z]+[0-9]+|(nvme[0-9]+n[0-9]+|mmcblk[0-9]+|nbd[0-9]+)p[0-9]+)$`)
	diskRe      = regexp.MustCompile(`^((sd|hd|vd|xvd)[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+|md[0-9]+)$`)
)

// ParseDiskstats returns the counters of whole disks and md arrays.
// Partitions, loop, ram, zram, optical and device-mapper devices are left
// out so that I/O is not counted twice.
func ParseDiskstats(lines []string) map[string]DiskStat {
	out := map[string]DiskStat{}
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 13 {
			continue
		}
		name := f[2]
		if partitionRe.MatchString(name) || !diskRe.MatchString(name) {
			continue
		}
		r, e1 := strconv.ParseUint(f[5], 10, 64)
		w, e2 := strconv.ParseUint(f[9], 10, 64)
		io, e3 := strconv.ParseUint(f[12], 10, 64)
		if e1 != nil || e2 != nil || e3 != nil {
			continue
		}
		out[name] = DiskStat{SectorsRead: r, SectorsWritten: w, MsIO: io}
	}
	return out
}

// DiskRate is the read/write throughput and utilisation of one disk.
type DiskRate struct {
	Read, Write float64 // bytes/s
	Busy        float64 // percent of time with I/O in flight
}

// DiskRates computes per-device rates and the total over physical disks
// (md arrays are reported individually but not added to the total, since
// their I/O already shows on the member disks).
func DiskRates(prev, cur map[string]DiskStat, dt time.Duration) (per map[string]DiskRate, totalRead, totalWrite float64, ok bool) {
	per = map[string]DiskRate{}
	s := dt.Seconds()
	if s <= 0 || len(prev) == 0 {
		return per, 0, 0, false
	}
	names := make([]string, 0, len(cur))
	for n := range cur {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		p, found := prev[n]
		c := cur[n]
		if !found || c.SectorsRead < p.SectorsRead || c.SectorsWritten < p.SectorsWritten || c.MsIO < p.MsIO {
			continue
		}
		r := float64(c.SectorsRead-p.SectorsRead) * 512 / s
		w := float64(c.SectorsWritten-p.SectorsWritten) * 512 / s
		busy := min(float64(c.MsIO-p.MsIO)/(s*10), 100)
		if len(per) < MaxSeriesPerKind {
			per[n] = DiskRate{Read: r, Write: w, Busy: busy}
		}
		if !strings.HasPrefix(n, "md") {
			totalRead += r
			totalWrite += w
		}
		ok = true
	}
	return per, totalRead, totalWrite, ok
}
