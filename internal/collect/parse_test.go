package collect

import (
	"strings"
	"testing"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
)

const factsFixture = `@@hostname
pve-01
@@fqdn
pve-01.lab.example
@@osrelease
PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
NAME="Debian GNU/Linux"
VERSION_ID="13"
ID=debian
@@qnap
@@uname
6.12.38+deb13-amd64
x86_64
@@virt
none

0
@@dmi
ASUSTeK COMPUTER INC.
PN64
@@cpu
model name	: Intel(R) Core(TM) i7-12700H
20
@@meminfo
MemTotal:       65536000 kB
@@uptime
3600.50 7000.00
@@ipaddr
1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
2: vmbr0    inet 192.168.1.10/24 scope global vmbr0\       valid_lft forever preferred_lft forever
2: vmbr0    inet6 fe80::1/64 scope link \       valid_lft forever preferred_lft forever
5: vmbr0.20    inet 10.20.0.10/24 scope global vmbr0.20\       valid_lft forever preferred_lft forever
@@iplink
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00 promiscuity 0
2: vmbr0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000\    link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff promiscuity 0 bridge forward_delay 0
5: vmbr0.20@vmbr0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000\    link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff promiscuity 0 \    vlan protocol 802.1Q id 20 <REORDER_HDR>
@@sysnet
lo unknown 00:00:00:00:00:00 65536
vmbr0 up aa:bb:cc:dd:ee:ff 1500
@@ifconfig
@@inet6
@@route
default via 192.168.1.1 dev vmbr0 proto kernel onlink
@@resolv
nameserver 127.0.0.53
search lab.example
@@resolvectl
Global:
Link 2 (vmbr0): 192.168.1.1 192.168.1.2
@@timedatectl
Timezone=Europe/Berlin
NTPSynchronized=yes
@@timesync
SystemNTPServers=
ServerName=ptbtime1.ptb.de
@@chrony
@@ntpconf
NTP=ptbtime1.ptb.de ptbtime2.ptb.de
@@tz
Europe/Berlin
@@df
Filesystem     Type     1024-blocks      Used Available Capacity Mounted on
/dev/mapper/pve-root ext4  98497780  12345678  81099824      14% /
tmpfs          tmpfs        6553600         0   6553600       0% /run
/dev/sdb1      xfs       976284672 488142336 488142336      50% /mnt/data store
@@pkg
apt-get
`

func TestParseFacts(t *testing.T) {
	f := ParseFacts(Sections([]byte(factsFixture)))
	if f.Hostname != "pve-01" || f.FQDN != "pve-01.lab.example" || f.OSID != "debian" || f.OSName != "Debian GNU/Linux 13 (trixie)" {
		t.Fatalf("identity: %+v", f)
	}
	if f.Kernel != "6.12.38+deb13-amd64" || f.Arch != "x86_64" || f.Virt != "physical" {
		t.Fatalf("kernel/virt: %q %q %q", f.Kernel, f.Arch, f.Virt)
	}
	if f.CPUs != 20 || !strings.Contains(f.CPUModel, "i7-12700H") || f.MemTotal != 65536000*1024 {
		t.Fatalf("cpu/mem: %+v", f)
	}
	var vlan core.Interface
	for _, i := range f.Interfaces {
		if i.Name == "vmbr0.20" {
			vlan = i
		}
	}
	if vlan.VLAN != 20 || vlan.Parent != "vmbr0" || vlan.State != "UP" || len(vlan.Addresses) != 1 {
		t.Fatalf("vlan interface: %+v", vlan)
	}
	if got := f.PrimaryIPs(); strings.Join(got, ",") != "192.168.1.10,10.20.0.10" {
		t.Fatalf("primary IPs: %v", got)
	}
	if f.DefaultRoute != "192.168.1.1 (vmbr0)" {
		t.Fatalf("route: %q", f.DefaultRoute)
	}
	if strings.Join(f.DNSServers, ",") != "192.168.1.1,192.168.1.2" || strings.Join(f.SearchDomain, ",") != "lab.example" {
		t.Fatalf("dns: %v %v", f.DNSServers, f.SearchDomain)
	}
	if strings.Join(f.NTPServers, ",") != "ptbtime1.ptb.de,ptbtime2.ptb.de" || f.NTPSynced != "yes" || f.Timezone != "Europe/Berlin" {
		t.Fatalf("ntp/time: %v %q %q", f.NTPServers, f.NTPSynced, f.Timezone)
	}
	if len(f.Filesystems) != 2 || f.Filesystems[1].Mount != "/mnt/data store" || f.Filesystems[0].Used != 12345678*1024 {
		t.Fatalf("filesystems: %+v", f.Filesystems)
	}
	if f.PkgManager != "apt-get" {
		t.Fatalf("pkg: %q", f.PkgManager)
	}
}

func TestParseFactsBusyBox(t *testing.T) {
	out := `@@hostname
nas
@@qnap
model=TS-932PX
version=5.2.1
@@ifconfig
eth0      Link encap:Ethernet  HWaddr 24:5E:BE:00:00:01
          inet addr:192.168.1.20  Bcast:192.168.1.255  Mask:255.255.255.0
          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1

lo        Link encap:Local Loopback
          inet addr:127.0.0.1  Mask:255.0.0.0
@@inet6
fe800000000000002650befffe000001 02 40 20 80     eth0
@@df
Filesystem           1K-blocks      Used Available Use% Mounted on
/dev/md9                493855    154389    339466  31% /mnt/HDA_ROOT
`
	f := ParseFacts(Sections([]byte(out)))
	if f.OSID != "qnap" || !strings.Contains(f.OSName, "TS-932PX") {
		t.Fatalf("qnap: %+v", f)
	}
	if len(f.Interfaces) != 2 || f.Interfaces[0].Name != "eth0" || strings.Join(f.Interfaces[0].Addresses, ",") != "192.168.1.20/24,fe80::2650:beff:fe00:1/64" {
		t.Fatalf("interfaces: %+v", f.Interfaces)
	}
	if len(f.Filesystems) != 1 || f.Filesystems[0].Mount != "/mnt/HDA_ROOT" {
		t.Fatalf("df: %+v", f.Filesystems)
	}
}

func TestMetricsParsers(t *testing.T) {
	a, ok1 := ParseStat([]string{"cpu  100 0 100 800 0 0 0 0 0 0"})
	b, ok2 := ParseStat([]string{"cpu  150 0 150 900 0 0 0 0 0 0"})
	if !ok1 || !ok2 {
		t.Fatal("stat not parsed")
	}
	if p, ok := CPUPercent(a, b); !ok || p != 50 {
		t.Fatalf("cpu = %v %v", p, ok)
	}
	if _, ok := CPUPercent(b, a); ok {
		t.Fatal("counter reset must not produce a value")
	}
	m := ParseMeminfo([]string{"MemTotal: 1000 kB", "MemFree: 100 kB", "MemAvailable: 400 kB"})
	if used, total := MemUsed(m); used != 600*1024 || total != 1000*1024 {
		t.Fatalf("mem = %d/%d", used, total)
	}
	nd, ok := ParseNetDev([]string{
		"Inter-|   Receive", " face |bytes    packets",
		"    lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0",
		"  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0",
		"veth1a: 500 1 0 0 0 0 0 0 500 1 0 0 0 0 0 0",
	})
	if rx, tx := SumNet(nd); !ok || rx != 1000 || tx != 2000 {
		t.Fatalf("net = %d/%d", rx, tx)
	}
	now := time.Unix(1000, 0)
	rx, tx := Rate(NetCounters{Rx: 0, Tx: 0, At: now}, NetCounters{Rx: 1000, Tx: 500, At: now.Add(10 * time.Second)})
	if rx == nil || *rx != 100 || *tx != 50 {
		t.Fatal("rate")
	}
	if ts, ok := ParseRemoteTime([]string{"1700000000.250000000"}); !ok || ts.UnixMilli() != 1700000000250 {
		t.Fatalf("time %v", ts)
	}
	if ts, ok := ParseRemoteTime([]string{"1700000000.N"}); !ok || ts.Unix() != 1700000000 {
		t.Fatalf("busybox time %v", ts)
	}
	l1, l5, l15 := ParseLoadavg([]string{"0.50 0.25 0.10 1/100 1234"})
	if l1 != 0.5 || l5 != 0.25 || l15 != 0.1 {
		t.Fatal("loadavg")
	}
}
