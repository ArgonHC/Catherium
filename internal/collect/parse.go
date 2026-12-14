// Package collect gathers facts and metrics from Linux systems over SSH.
//
// Everything runs as one POSIX shell script per poll that only reads /proc,
// /sys and configuration files with BusyBox-compatible commands, so the
// dedicated service user needs no privileges and minimal systems (Alpine,
// NAS firmware) work. The output is split into sections ("@@name") that the
// parsers below turn into core.Facts and core.Sample values.
package collect

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
)

// MetricsScript is run every metrics interval.
const MetricsScript = `LC_ALL=C; export LC_ALL
echo '@@time'; date +%s.%N 2>/dev/null || date +%s
echo '@@stat'; head -n 1 /proc/stat
echo '@@meminfo'; cat /proc/meminfo
echo '@@loadavg'; cat /proc/loadavg
echo '@@uptime'; cat /proc/uptime
echo '@@netdev'; cat /proc/net/dev
echo '@@df'; df -P -k / 2>/dev/null
echo '@@diskstats'; cat /proc/diskstats 2>/dev/null
exit 0
`

// FactsScript is run every facts interval and when a system is added.
//
// Commands that can block are wrapped in t(), which limits them to a few
// seconds where timeout(1) exists (coreutils "timeout 3", old BusyBox
// "timeout -t 3"): in containers timedatectl and resolvectl may wait 25 s
// for a D-Bus service that cannot start, hostname -f for a dead resolver
// and df for a hung network mount.
const FactsScript = `LC_ALL=C; export LC_ALL
s() { echo "@@$1"; }
if timeout 1 true >/dev/null 2>&1; then t() { timeout 3 "$@"; }
elif timeout -t 1 true >/dev/null 2>&1; then t() { timeout -t 3 "$@"; }
else t() { "$@"; }; fi
s hostname; cat /proc/sys/kernel/hostname 2>/dev/null || hostname
s fqdn; t hostname -f 2>/dev/null
s osrelease; cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release 2>/dev/null
s qnap; if [ -f /etc/config/uLinux.conf ]; then echo "model=$(t getcfg System Model 2>/dev/null)"; echo "version=$(t getcfg System Version 2>/dev/null)"; fi
s uname; uname -r; uname -m
s virt; t systemd-detect-virt 2>/dev/null; cat /run/systemd/container 2>/dev/null; echo; grep -c '^flags.* hypervisor' /proc/cpuinfo 2>/dev/null
s dmi; cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name 2>/dev/null
s cpu; grep -m1 -E '^(model name|Hardware|cpu model|Processor)' /proc/cpuinfo 2>/dev/null; grep -c '^processor' /proc/cpuinfo 2>/dev/null
s meminfo; grep -E '^MemTotal:' /proc/meminfo
s uptime; cat /proc/uptime
s ipaddr; ip -o addr show 2>/dev/null
s iplink; ip -o -d link show 2>/dev/null
s sysnet; for d in /sys/class/net/*; do [ -e "$d" ] || continue; echo "${d##*/} $(cat "$d/operstate" 2>/dev/null) $(cat "$d/address" 2>/dev/null) $(cat "$d/mtu" 2>/dev/null)"; done
s ifconfig; if ! command -v ip >/dev/null 2>&1; then ifconfig -a 2>/dev/null; fi
s inet6; if ! command -v ip >/dev/null 2>&1; then cat /proc/net/if_inet6 2>/dev/null; fi
s route; ip route show default 2>/dev/null
s resolv; cat /etc/resolv.conf 2>/dev/null
s resolvectl; t resolvectl dns 2>/dev/null
s timedatectl; t timedatectl show 2>/dev/null
s timesync; t timedatectl show-timesync 2>/dev/null
s chrony; t chronyc -n sources 2>/dev/null
s ntpconf; grep -hE '^[[:space:]]*(server|pool)[[:space:]]' /etc/chrony.conf /etc/chrony/chrony.conf /etc/chrony/sources.d/*.sources /etc/ntp.conf /etc/ntpsec/ntp.conf /etc/openntpd/ntpd.conf 2>/dev/null; grep -hE '^(NTP|FallbackNTP)=' /etc/systemd/timesyncd.conf /etc/systemd/timesyncd.conf.d/*.conf 2>/dev/null
s tz; cat /etc/timezone 2>/dev/null; readlink /etc/localtime 2>/dev/null
s df; t df -P -k -T 2>/dev/null || t df -P -k 2>/dev/null
s pkg; for p in apt-get dnf yum zypper pacman apk opkg; do if command -v $p >/dev/null 2>&1; then echo $p; break; fi; done
exit 0
`

// Sections splits script output into named sections.
func Sections(out []byte) map[string][]string {
	m := map[string][]string{}
	cur := ""
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "@@") && !strings.Contains(line, " ") {
			cur = line[2:]
			if _, ok := m[cur]; !ok {
				m[cur] = nil
			}
			continue
		}
		if cur != "" {
			m[cur] = append(m[cur], line)
		}
	}
	return m
}

// CPUCounters are the aggregate jiffies of /proc/stat's first line.
type CPUCounters struct {
	Busy, Total uint64
}

// ParseStat parses "cpu  user nice system idle iowait irq softirq steal …".
func ParseStat(lines []string) (CPUCounters, bool) {
	if len(lines) == 0 {
		return CPUCounters{}, false
	}
	f := strings.Fields(lines[0])
	if len(f) < 5 || f[0] != "cpu" {
		return CPUCounters{}, false
	}
	var c CPUCounters
	for i, v := range f[1:] {
		if i >= 8 { // guest and guest_nice are already part of user/nice
			break
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return CPUCounters{}, false
		}
		c.Total += n
		if i != 3 && i != 4 { // idle, iowait
			c.Busy += n
		}
	}
	return c, true
}

// CPUPercent computes utilisation between two readings.
func CPUPercent(prev, cur CPUCounters) (float64, bool) {
	if cur.Total <= prev.Total || cur.Busy < prev.Busy {
		return 0, false
	}
	p := float64(cur.Busy-prev.Busy) * 100 / float64(cur.Total-prev.Total)
	return min(max(p, 0), 100), true
}

// ParseMeminfo returns /proc/meminfo values in bytes.
func ParseMeminfo(lines []string) map[string]int64 {
	m := map[string]int64{}
	for _, l := range lines {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		n, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil {
			continue
		}
		if len(f) > 1 && f[1] == "kB" {
			n *= 1024
		}
		m[strings.TrimSpace(k)] = n
	}
	return m
}

// MemUsed returns used memory like free(1): total - available.
func MemUsed(m map[string]int64) (used, total int64) {
	total = m["MemTotal"]
	avail, ok := m["MemAvailable"]
	if !ok {
		avail = m["MemFree"] + m["Buffers"] + m["Cached"] + m["SReclaimable"] - m["Shmem"]
	}
	used = max(total-avail, 0)
	return used, total
}

// ParseLoadavg parses "0.15 0.10 0.05 1/123 4567".
func ParseLoadavg(lines []string) (l1, l5, l15 float64) {
	if len(lines) == 0 {
		return
	}
	f := strings.Fields(lines[0])
	if len(f) < 3 {
		return
	}
	l1, _ = strconv.ParseFloat(f[0], 64)
	l5, _ = strconv.ParseFloat(f[1], 64)
	l15, _ = strconv.ParseFloat(f[2], 64)
	return
}

// ParseUptime returns seconds since boot from /proc/uptime.
func ParseUptime(lines []string) int64 {
	if len(lines) == 0 {
		return 0
	}
	f := strings.Fields(lines[0])
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	return int64(v)
}

// NetCounters are the byte counters of all interfaces except loopback.
type NetCounters struct {
	Rx, Tx uint64
	At     time.Time
	Ifaces map[string][2]uint64
	Disks  map[string]DiskStat
}

// ParseNetDev returns the rx/tx byte counters of every interface.
func ParseNetDev(lines []string) (map[string][2]uint64, bool) {
	out := map[string][2]uint64{}
	for _, l := range lines {
		name, rest, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		f := strings.Fields(rest)
		if len(f) < 9 || name == "" {
			continue
		}
		rx, err1 := strconv.ParseUint(f[0], 10, 64)
		tx, err2 := strconv.ParseUint(f[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		out[name] = [2]uint64{rx, tx}
	}
	return out, len(out) > 0
}

// SumNet totals the counters of physical-looking interfaces: loopback,
// bridges, veth, tap/tun and docker interfaces are skipped so traffic is
// not counted twice.
func SumNet(m map[string][2]uint64) (rx, tx uint64) {
	for name, v := range m {
		if skipIface(name) {
			continue
		}
		rx += v[0]
		tx += v[1]
	}
	return
}

func skipIface(name string) bool {
	if name == "lo" {
		return true
	}
	for _, p := range []string{"veth", "vmbr", "br-", "docker", "virbr", "tap", "tun", "fwbr", "fwpr", "fwln", "cali", "flannel", "cni", "lxc"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// Rate returns bytes per second between two counter readings (nil if the
// counters went backwards, e.g. after a reboot).
func Rate(prev, cur NetCounters) (rx, tx *float64) {
	dt := cur.At.Sub(prev.At).Seconds()
	if dt <= 0 || cur.Rx < prev.Rx || cur.Tx < prev.Tx {
		return nil, nil
	}
	r := float64(cur.Rx-prev.Rx) / dt
	t := float64(cur.Tx-prev.Tx) / dt
	return &r, &t
}

// ParseDF parses POSIX df output (-P -k, optionally -T).
func ParseDF(lines []string) []core.FS {
	var out []core.FS
	if len(lines) < 2 {
		return nil
	}
	withType := strings.Contains(lines[0], "Type")
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		need := 6
		if withType {
			need = 7
		}
		if len(f) < need {
			continue
		}
		fs := core.FS{Device: f[0]}
		i := 1
		if withType {
			fs.Type = f[1]
			i = 2
		}
		size, err1 := strconv.ParseInt(f[i], 10, 64)
		used, err2 := strconv.ParseInt(f[i+1], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		fs.Size, fs.Used = size*1024, used*1024
		fs.Mount = strings.Join(f[i+4:], " ")
		out = append(out, fs)
	}
	return out
}

// ParseRemoteTime parses "1700000000.123456789" (or seconds only).
func ParseRemoteTime(lines []string) (time.Time, bool) {
	if len(lines) == 0 {
		return time.Time{}, false
	}
	s := strings.TrimSpace(lines[0])
	sec, frac, _ := strings.Cut(s, ".")
	n, err := strconv.ParseInt(sec, 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	var ns int64
	if len(frac) > 0 {
		if len(frac) > 9 {
			frac = frac[:9]
		}
		if v, err := strconv.ParseInt(frac+strings.Repeat("0", 9-len(frac)), 10, 64); err == nil {
			ns = v
		}
	}
	return time.Unix(n, ns), true
}

// ParseKeyValues parses KEY=VALUE lines (os-release, timedatectl show),
// removing surrounding quotes.
func ParseKeyValues(lines []string) map[string]string {
	m := map[string]string{}
	for _, l := range lines {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok || k == "" || strings.HasPrefix(k, "#") {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		m[k] = v
	}
	return m
}

// ParseIPAddr parses `ip -o addr show` into interfaces with addresses.
func ParseIPAddr(lines []string, ifaces map[string]*core.Interface) {
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 4 || (f[2] != "inet" && f[2] != "inet6") {
			continue
		}
		name := strings.TrimSuffix(f[1], ":")
		name, _, _ = strings.Cut(name, "@")
		i := ifaces[name]
		if i == nil {
			i = &core.Interface{Name: name}
			ifaces[name] = i
		}
		i.Addresses = append(i.Addresses, f[3])
	}
}

// ParseIPLink parses `ip -o -d link show` (state, MTU, MAC, VLAN).
func ParseIPLink(lines []string, ifaces map[string]*core.Interface) {
	for _, l := range lines {
		_, rest, ok := strings.Cut(l, ": ")
		if !ok {
			continue
		}
		nameField, rest, ok := strings.Cut(rest, ": ")
		if !ok {
			continue
		}
		name, parent, _ := strings.Cut(nameField, "@")
		i := ifaces[name]
		if i == nil {
			i = &core.Interface{Name: name}
			ifaces[name] = i
		}
		if parent != "" && parent != "NONE" {
			i.Parent = parent
		}
		f := strings.Fields(strings.ReplaceAll(rest, `\`, " "))
		for j := 0; j < len(f)-1; j++ {
			switch f[j] {
			case "mtu":
				i.MTU, _ = strconv.Atoi(f[j+1])
			case "state":
				i.State = f[j+1]
			case "link/ether":
				i.MAC = f[j+1]
			case "vlan":
				for k := j + 1; k < len(f)-1 && k < j+6; k++ {
					if f[k] == "id" {
						i.VLAN, _ = strconv.Atoi(f[k+1])
						break
					}
				}
			}
		}
	}
}

// ParseSysNet parses "name operstate mac mtu" lines from /sys/class/net and
// fills in what `ip link` did not provide.
func ParseSysNet(lines []string, ifaces map[string]*core.Interface) {
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		i := ifaces[f[0]]
		if i == nil {
			i = &core.Interface{Name: f[0]}
			ifaces[f[0]] = i
		}
		if len(f) > 1 && i.State == "" {
			i.State = strings.ToUpper(f[1])
		}
		if len(f) > 2 && i.MAC == "" && strings.Count(f[2], ":") == 5 && f[2] != "00:00:00:00:00:00" {
			i.MAC = f[2]
		}
		if len(f) > 3 && i.MTU == 0 {
			i.MTU, _ = strconv.Atoi(f[3])
		}
	}
}

// ParseIfconfig extracts IPv4 addresses from net-tools or BusyBox ifconfig
// output (used when the ip command is missing, e.g. on NAS firmware).
func ParseIfconfig(lines []string, ifaces map[string]*core.Interface) {
	cur := ""
	for _, l := range lines {
		if l == "" {
			continue
		}
		if l[0] != ' ' && l[0] != '\t' {
			f := strings.Fields(l)
			cur = strings.TrimSuffix(f[0], ":")
			continue
		}
		f := strings.Fields(l)
		if cur == "" || len(f) < 2 || f[0] != "inet" {
			continue
		}
		var addr, mask string
		if strings.HasPrefix(f[1], "addr:") { // BusyBox / old net-tools
			addr = strings.TrimPrefix(f[1], "addr:")
			for _, x := range f[2:] {
				if strings.HasPrefix(x, "Mask:") {
					mask = strings.TrimPrefix(x, "Mask:")
				}
			}
		} else {
			addr = f[1]
			for j := 2; j+1 < len(f); j++ {
				if f[j] == "netmask" {
					mask = f[j+1]
				}
			}
		}
		ip := net.ParseIP(addr)
		if ip == nil {
			continue
		}
		bits := 32
		if m := net.ParseIP(mask); m != nil {
			bits, _ = net.IPMask(m.To4()).Size()
		}
		i := ifaces[cur]
		if i == nil {
			i = &core.Interface{Name: cur}
			ifaces[cur] = i
		}
		i.Addresses = append(i.Addresses, fmt.Sprintf("%s/%d", ip, bits))
	}
}

// ParseIfInet6 parses /proc/net/if_inet6.
func ParseIfInet6(lines []string, ifaces map[string]*core.Interface) {
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 6 || len(f[0]) != 32 {
			continue
		}
		b, err := hex.DecodeString(f[0])
		if err != nil {
			continue
		}
		plen, err := strconv.ParseInt(f[2], 16, 32)
		if err != nil {
			continue
		}
		i := ifaces[f[5]]
		if i == nil {
			i = &core.Interface{Name: f[5]}
			ifaces[f[5]] = i
		}
		i.Addresses = append(i.Addresses, fmt.Sprintf("%s/%d", net.IP(b), plen))
	}
}

// ParseResolv returns name servers and search domains from resolv.conf.
func ParseResolv(lines []string) (servers, search []string) {
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "nameserver":
			servers = append(servers, f[1])
		case "search", "domain":
			search = append(search, f[1:]...)
		}
	}
	return
}

// ParseResolvectl parses `resolvectl dns`: "Link 2 (eth0): 192.168.1.1 …".
func ParseResolvectl(lines []string) []string {
	var out []string
	for _, l := range lines {
		_, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		out = append(out, strings.Fields(v)...)
	}
	return out
}

// ParseNTP collects configured NTP servers from chrony/ntpd/timesyncd
// configuration, `timedatectl show-timesync` and `chronyc -n sources`.
func ParseNTP(conf, timesync, chrony []string) []string {
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		for _, x := range out {
			if x == s {
				return
			}
		}
		out = append(out, s)
	}
	for _, l := range conf {
		f := strings.Fields(l)
		if len(f) >= 2 && (f[0] == "server" || f[0] == "pool") {
			add(f[1])
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok && k == "NTP" {
			for _, s := range strings.Fields(v) {
				add(s)
			}
		}
	}
	kv := ParseKeyValues(timesync)
	if v := kv["ServerName"]; v != "" {
		add(v)
	}
	for _, k := range []string{"LinkNTPServers", "SystemNTPServers"} {
		for _, s := range strings.Fields(kv[k]) {
			add(s)
		}
	}
	for _, l := range chrony {
		if len(l) > 3 && l[0] == '^' {
			if f := strings.Fields(l[2:]); len(f) > 0 {
				add(f[0])
			}
		}
	}
	return out
}
