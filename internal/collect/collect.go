package collect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/keystore"
	"github.com/ArgonHC/Catherium/internal/sshx"
)

// Collector polls all enabled systems with a trusted host key.
type Collector struct {
	Core            *core.Core
	Pool            *sshx.Pool
	Log             *slog.Logger
	MetricsInterval time.Duration
	FactsInterval   time.Duration
	Workers         int
	Retain          time.Duration
	History         core.History
	SNMPTimeout     time.Duration
	// OnRound is called after every round (the monitor evaluates alerts).
	OnRound func()

	mu      sync.Mutex
	prevCPU map[string]CPUCounters
	prevNet map[string]NetCounters
	prevIf  map[string]snmpCounters
	running map[string]bool
	// factsFailed remembers when collecting facts last failed.
	factsFailed map[string]time.Time
	subs        map[chan struct{}]struct{}
}

// New creates a collector.
func New(c *core.Core, p *sshx.Pool, log *slog.Logger, metrics, facts time.Duration, workers int, retain time.Duration) *Collector {
	return &Collector{Core: c, Pool: p, Log: log, MetricsInterval: metrics, FactsInterval: facts, Workers: workers, Retain: retain,
		History: core.History{Raw: retain, FiveMin: 30 * 24 * time.Hour, Hour: 400 * 24 * time.Hour}, SNMPTimeout: 5 * time.Second,
		prevCPU: map[string]CPUCounters{}, prevNet: map[string]NetCounters{}, prevIf: map[string]snmpCounters{}, running: map[string]bool{}, factsFailed: map[string]time.Time{}, subs: map[chan struct{}]struct{}{}}
}

// Subscribe returns a channel that receives a signal after each poll round.
func (c *Collector) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	c.mu.Lock()
	c.subs[ch] = struct{}{}
	c.mu.Unlock()
	return ch, func() {
		c.mu.Lock()
		delete(c.subs, ch)
		c.mu.Unlock()
	}
}

func (c *Collector) publish() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for ch := range c.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// Run polls until ctx is cancelled.
func (c *Collector) Run(ctx context.Context) {
	t := time.NewTicker(c.MetricsInterval)
	defer t.Stop()
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	rollup := time.NewTicker(5 * time.Minute)
	defer rollup.Stop()
	c.Round(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.Round(ctx)
		case <-prune.C:
			if err := c.Core.PruneSamples(c.Retain); err != nil {
				c.Log.Error("pruning metrics", "err", err)
			}
		case <-rollup.C:
			if err := c.Core.Rollup(c.History, time.Now()); err != nil {
				c.Log.Error("aggregating metrics", "err", err)
			}
		}
	}
}

// Round polls every eligible system once: SSH metrics (plus facts when
// due) while unsealed, and SNMP always, since its credentials do not need
// the master key.
func (c *Collector) Round(ctx context.Context) {
	unsealed := c.Core.Keys.Unsealed()
	systems, err := c.Core.Systems()
	if err != nil {
		c.Log.Error("listing systems", "err", err)
		return
	}
	sem := make(chan struct{}, c.Workers)
	var wg sync.WaitGroup
	for _, s := range systems {
		doSSH := s.Enabled && unsealed && s.SSHReady()
		doSNMP := s.Enabled && s.SNMPVersion != ""
		if !doSSH && !doSNMP {
			continue
		}
		c.mu.Lock()
		busy := c.running[s.ID]
		c.running[s.ID] = true
		c.mu.Unlock()
		if busy {
			continue // previous poll still running (slow system)
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(s core.System) {
			defer func() {
				<-sem
				c.mu.Lock()
				delete(c.running, s.ID)
				c.mu.Unlock()
				wg.Done()
			}()
			if doSNMP {
				c.PollSNMP(ctx, s)
			}
			if !doSSH {
				return
			}
			// Metrics first: a failing inventory must not stop monitoring.
			if _, err := c.PollMetrics(ctx, s); err != nil {
				c.fail(s, err)
				return
			}
			if c.factsDue(s) {
				if _, err := c.PollFacts(ctx, s); err != nil {
					c.Log.Warn("collecting facts failed", "system", s.Name, "err", err)
					c.mu.Lock()
					c.factsFailed[s.ID] = time.Now()
					c.mu.Unlock()
				} else {
					c.mu.Lock()
					delete(c.factsFailed, s.ID)
					c.mu.Unlock()
				}
			}
		}(s)
	}
	wg.Wait()
	if c.OnRound != nil {
		c.OnRound()
	}
	c.publish()
}

// factsDue reports whether the inventory should be collected now. After a
// failure it is retried every 10 minutes (or the facts interval if shorter)
// instead of in every round.
func (c *Collector) factsDue(s core.System) bool {
	if time.Since(s.FactsAt) <= c.FactsInterval {
		return false
	}
	c.mu.Lock()
	failed, ok := c.factsFailed[s.ID]
	c.mu.Unlock()
	return !ok || time.Since(failed) >= min(10*time.Minute, c.FactsInterval)
}

func (c *Collector) fail(s core.System, err error) {
	if errors.Is(err, keystore.ErrSealed) || errors.Is(err, context.Canceled) {
		return
	}
	c.Core.RecordError(s.ID, err)
	c.Log.Debug("poll failed", "system", s.Name, "err", err)
}

// PollMetrics measures load, memory, disk, network and clock offset.
func (c *Collector) PollMetrics(ctx context.Context, s core.System) (core.Sample, error) {
	t0 := time.Now()
	res, err := c.Pool.Run(ctx, s, MetricsScript, nil, 256<<10)
	t1 := time.Now()
	if err != nil {
		return core.Sample{}, fmt.Errorf("metrics: %w", withStderr(err, res.Stderr))
	}
	sec := Sections(res.Stdout)
	sm := core.Sample{SystemID: s.ID, Time: t1}
	if remote, ok := ParseRemoteTime(sec["time"]); ok {
		mid := t0.Add(t1.Sub(t0) / 2)
		off := remote.Sub(mid).Seconds()
		sm.TimeOff = &off
	}
	mem := ParseMeminfo(sec["meminfo"])
	sm.MemUsed, sm.MemTotal = MemUsed(mem)
	sm.SwapTotal = mem["SwapTotal"]
	sm.SwapUsed = max(mem["SwapTotal"]-mem["SwapFree"], 0)
	sm.Load1, sm.Load5, sm.Load15 = ParseLoadavg(sec["loadavg"])
	sm.Uptime = ParseUptime(sec["uptime"])
	if fs := ParseDF(sec["df"]); len(fs) > 0 {
		sm.DiskUsed, sm.DiskTotal = fs[0].Used, fs[0].Size
	}
	cpu, cpuOK := ParseStat(sec["stat"])
	netm, netOK := ParseNetDev(sec["netdev"])
	disks := ParseDiskstats(sec["diskstats"])
	var series []core.SeriesPoint
	c.mu.Lock()
	if cpuOK {
		if prev, ok := c.prevCPU[s.ID]; ok {
			if p, ok := CPUPercent(prev, cpu); ok {
				sm.CPU = &p
			}
		}
		c.prevCPU[s.ID] = cpu
	}
	if netOK {
		rx, tx := SumNet(netm)
		cur := NetCounters{Rx: rx, Tx: tx, At: t1, Ifaces: netm, Disks: disks}
		if prev, ok := c.prevNet[s.ID]; ok {
			sm.NetRx, sm.NetTx = Rate(prev, cur)
			for name, r := range IfaceRates(prev.Ifaces, netm, t1.Sub(prev.At)) {
				series = append(series, core.SeriesPoint{Kind: core.SeriesNet, Name: name, A: core.F(r[0]), B: core.F(r[1])})
			}
			per, rd, wr, ok := DiskRates(prev.Disks, disks, t1.Sub(prev.At))
			if ok {
				sm.DiskRead, sm.DiskWrite = &rd, &wr
			}
			for name, r := range per {
				series = append(series, core.SeriesPoint{Kind: core.SeriesDisk, Name: name, A: core.F(r.Read), B: core.F(r.Write), C: core.F(r.Busy)})
			}
		}
		c.prevNet[s.ID] = cur
	}
	c.mu.Unlock()
	if err := c.Core.SaveSample(sm); err != nil {
		return sm, err
	}
	if err := c.Core.SaveSeries(s.ID, t1, series); err != nil {
		return sm, err
	}
	c.Core.RecordSeen(s.ID)
	return sm, nil
}

// PollFacts collects the inventory and stores it.
func (c *Collector) PollFacts(ctx context.Context, s core.System) (core.Facts, error) {
	// The facts script runs more commands than the metrics script; each
	// blocking one is limited to 3 s, so allow it twice the command timeout.
	res, err := c.Pool.RunTimeout(ctx, s, FactsScript, nil, 1<<20, 2*c.Pool.CommandTimeout)
	if err != nil {
		return core.Facts{}, fmt.Errorf("facts: %w", withStderr(err, res.Stderr))
	}
	f := ParseFacts(Sections(res.Stdout))
	f.ReverseDNS = reverseLookups(ctx, f.PrimaryIPs())
	if err := c.Core.SaveFacts(s.ID, f); err != nil {
		return f, err
	}
	return f, nil
}

func withStderr(err error, stderr []byte) error {
	msg := strings.TrimSpace(string(stderr))
	if msg == "" {
		return err
	}
	if len(msg) > 300 {
		msg = msg[:300] + "…"
	}
	return fmt.Errorf("%w: %s", err, msg)
}

// ParseFacts turns the facts script output into core.Facts.
func ParseFacts(sec map[string][]string) core.Facts {
	var f core.Facts
	first := func(name string) string {
		for _, l := range sec[name] {
			if l = strings.TrimSpace(l); l != "" {
				return l
			}
		}
		return ""
	}
	f.Hostname = first("hostname")
	f.FQDN = first("fqdn")
	osr := ParseKeyValues(sec["osrelease"])
	f.OSID, f.OSLike, f.OSName, f.OSVersion = osr["ID"], osr["ID_LIKE"], osr["PRETTY_NAME"], osr["VERSION_ID"]
	if q := ParseKeyValues(sec["qnap"]); q["model"] != "" || q["version"] != "" {
		f.OSID, f.OSName, f.OSVersion = "qnap", strings.TrimSpace("QNAP "+q["model"]+" QTS "+q["version"]), q["version"]
	}
	if u := sec["uname"]; len(u) >= 2 {
		f.Kernel, f.Arch = strings.TrimSpace(u[0]), strings.TrimSpace(u[1])
	}
	f.Virt = parseVirt(sec["virt"], sec["dmi"])
	if cpu := sec["cpu"]; len(cpu) > 0 {
		for _, l := range cpu {
			if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) != "" {
				f.CPUModel = strings.Join(strings.Fields(v), " ")
				continue
			}
			if n, err := strconv.Atoi(strings.TrimSpace(l)); err == nil {
				f.CPUs = n
			}
		}
	}
	f.MemTotal = ParseMeminfo(sec["meminfo"])["MemTotal"]
	if up := ParseUptime(sec["uptime"]); up > 0 {
		f.BootTime = time.Now().Add(-time.Duration(up) * time.Second).Unix()
	}
	ifaces := map[string]*core.Interface{}
	ParseIPLink(sec["iplink"], ifaces)
	ParseIPAddr(sec["ipaddr"], ifaces)
	ParseIfconfig(sec["ifconfig"], ifaces)
	ParseIfInet6(sec["inet6"], ifaces)
	ParseSysNet(sec["sysnet"], ifaces)
	names := make([]string, 0, len(ifaces))
	for n := range ifaces {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		f.Interfaces = append(f.Interfaces, *ifaces[n])
	}
	if r := first("route"); r != "" {
		fl := strings.Fields(r)
		for i := 0; i+1 < len(fl); i++ {
			if fl[i] == "via" {
				f.DefaultRoute = fl[i+1]
			}
			if fl[i] == "dev" && f.DefaultRoute != "" {
				f.DefaultRoute += " (" + fl[i+1] + ")"
			}
		}
	}
	servers, search := ParseResolv(sec["resolv"])
	if rc := ParseResolvectl(sec["resolvectl"]); len(rc) > 0 && (len(servers) == 0 || servers[0] == "127.0.0.53") {
		servers = rc
	}
	f.DNSServers, f.SearchDomain = servers, search
	f.NTPServers = ParseNTP(sec["ntpconf"], sec["timesync"], sec["chrony"])
	td := ParseKeyValues(sec["timedatectl"])
	f.NTPSynced = td["NTPSynchronized"]
	f.Timezone = td["Timezone"]
	if f.Timezone == "" {
		for _, l := range sec["tz"] {
			l = strings.TrimSpace(l)
			if _, after, ok := strings.Cut(l, "zoneinfo/"); ok {
				l = after
			}
			if l != "" {
				f.Timezone = l
				break
			}
		}
	}
	for _, fs := range ParseDF(sec["df"]) {
		if keepFS(fs) {
			f.Filesystems = append(f.Filesystems, fs)
		}
	}
	f.PkgManager = first("pkg")
	return f
}

func parseVirt(virt, dmi []string) string {
	var vals []string
	for _, l := range virt {
		if l = strings.TrimSpace(l); l != "" {
			vals = append(vals, l)
		}
	}
	for _, v := range vals {
		if v != "none" && v != "0" {
			if _, err := strconv.Atoi(v); err == nil {
				return "vm"
			}
			return v
		}
	}
	vendor := strings.ToLower(strings.Join(dmi, " "))
	for _, k := range []string{"qemu", "kvm", "vmware", "virtualbox", "xen", "microsoft", "bochs"} {
		if strings.Contains(vendor, k) {
			return k
		}
	}
	if len(vals) > 0 && vals[0] == "none" {
		return "physical"
	}
	if len(vals) > 0 && vals[len(vals)-1] == "0" {
		return "physical"
	}
	return ""
}

func keepFS(fs core.FS) bool {
	if fs.Size == 0 {
		return false
	}
	switch fs.Type {
	case "tmpfs", "devtmpfs", "overlay", "squashfs", "efivarfs", "ramfs", "proc", "sysfs", "cgroup", "cgroup2", "fuse.lxcfs", "nsfs":
		return false
	}
	for _, p := range []string{"/proc", "/sys", "/dev", "/run", "/snap/"} {
		if fs.Mount == p || strings.HasPrefix(fs.Mount, p+"/") || strings.HasPrefix(fs.Mount, p) && p == "/snap/" {
			return false
		}
	}
	return fs.Type != "" || !strings.HasPrefix(fs.Device, "tmpfs")
}

func reverseLookups(ctx context.Context, ips []string) []string {
	var out []string
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for i, ip := range ips {
		if i >= 8 {
			break
		}
		names, err := net.DefaultResolver.LookupAddr(ctx, ip)
		if err != nil || len(names) == 0 {
			out = append(out, ip+" → (no PTR record)")
			continue
		}
		out = append(out, ip+" → "+strings.Join(names, ", "))
	}
	return out
}
