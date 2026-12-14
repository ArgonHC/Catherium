package snmp_test

import (
	"context"
	"testing"
	"time"

	"github.com/ArgonHC/Catherium/internal/snmp"
	"github.com/ArgonHC/Catherium/internal/testutil"
)

// qnapAgent emulates a QNAP TS-932PX as seen over SNMP v2c.
func qnapAgent(t *testing.T) *testutil.SNMPAgent {
	a := testutil.NewSNMPAgent(t, "public-test")
	a.Set("1.3.6.1.2.1.1.1.0", "Linux TS-932PX 5.10.60-qnap")
	a.Set("1.3.6.1.2.1.1.2.0", "1.3.6.1.4.1.24681")
	a.Set("1.3.6.1.2.1.1.3.0", uint32(360000))
	a.Set("1.3.6.1.2.1.1.5.0", "nas01")
	// IF-MIB
	for i, n := range []string{"lo", "eth0", "eth1"} {
		idx := string(rune('1' + i))
		a.Set("1.3.6.1.2.1.2.2.1.1."+idx, i+1)
		a.Set("1.3.6.1.2.1.2.2.1.2."+idx, n)
		a.Set("1.3.6.1.2.1.2.2.1.8."+idx, 1)
		a.Set("1.3.6.1.2.1.31.1.1.1.1."+idx, n)
		a.Set("1.3.6.1.2.1.31.1.1.1.6."+idx, uint64(1000*(i+1)))
		a.Set("1.3.6.1.2.1.31.1.1.1.10."+idx, uint64(2000*(i+1)))
		a.Set("1.3.6.1.2.1.31.1.1.1.15."+idx, 10000)
	}
	// HOST-RESOURCES-MIB: RAM and one disk, 4 KiB units
	a.Set("1.3.6.1.2.1.25.2.3.1.1.1", 1)
	a.Set("1.3.6.1.2.1.25.2.3.1.2.1", "1.3.6.1.2.1.25.2.1.2")
	a.Set("1.3.6.1.2.1.25.2.3.1.3.1", "Physical memory")
	a.Set("1.3.6.1.2.1.25.2.3.1.4.1", 4096)
	a.Set("1.3.6.1.2.1.25.2.3.1.5.1", 1000)
	a.Set("1.3.6.1.2.1.25.2.3.1.6.1", 250)
	a.Set("1.3.6.1.2.1.25.3.3.1.2.196608", 10)
	a.Set("1.3.6.1.2.1.25.3.3.1.2.196609", 30)
	a.Set("1.3.6.1.4.1.2021.10.1.3.1", "0.50")
	a.Set("1.3.6.1.4.1.2021.10.1.3.2", "0.40")
	a.Set("1.3.6.1.4.1.2021.10.1.3.3", "0.30")
	// NAS-MIB systemInfoEx
	a.Set("1.3.6.1.4.1.24681.1.3.1.0", 12)
	a.Set("1.3.6.1.4.1.24681.1.3.2.0", uint64(8<<30))
	a.Set("1.3.6.1.4.1.24681.1.3.3.0", uint64(6<<30))
	a.Set("1.3.6.1.4.1.24681.1.3.5.0", 48)
	a.Set("1.3.6.1.4.1.24681.1.3.6.0", 37)
	a.Set("1.3.6.1.4.1.24681.1.3.12.0", "TS-932PX")
	st := "1.3.6.1.4.1.24681.1.4.1.1.1"
	// two disks, one with a SMART warning
	for i, smart := range []int{0, 1} {
		idx := string(rune('1' + i))
		a.Set(st+".1.5.2.1.1."+idx, i+1)
		a.Set(st+".1.5.2.1.2."+idx, i+1)
		a.Set(st+".1.5.2.1.4."+idx, map[int]string{0: "Good", 1: "Warning"}[smart])
		a.Set(st+".1.5.2.1.5."+idx, smart)
		a.Set(st+".1.5.2.1.6."+idx, 35+i)
		a.Set(st+".1.5.2.1.8."+idx, "WDC WD40EFZX")
		a.Set(st+".1.5.2.1.9."+idx, uint64(4000787030016))
	}
	a.Set(st+".1.1.2.1.1.1", 1)
	a.Set(st+".1.1.2.1.6.1", "TS-932PX")
	a.Set(st+".1.1.2.1.7.1", 41)
	a.Set(st+".1.2.2.1.1.1", 1)
	a.Set(st+".1.2.2.1.2.1", 1)
	a.Set(st+".1.2.2.1.4.1", 0)
	a.Set(st+".1.2.2.1.5.1", 1150)
	a.Set(st+".2.1.2.1.1.1", 1)
	a.Set(st+".2.1.2.1.2.1", 1)
	a.Set(st+".2.1.2.1.5.1", "Degraded")
	a.Set(st+".2.1.2.1.7.1", "RAID 1")
	a.Set(st+".2.3.2.1.1.1", 1)
	a.Set(st+".2.3.2.1.2.1", 1)
	a.Set(st+".2.3.2.1.3.1", uint64(1000))
	a.Set(st+".2.3.2.1.4.1", uint64(100))
	a.Set(st+".2.3.2.1.5.1", "Ready")
	a.Set(st+".2.3.2.1.8.1", "DataVol1")
	return a
}

func TestPollQNAP(t *testing.T) {
	a := qnapAgent(t)
	d, err := snmp.Poll(context.Background(), snmp.Target{Address: a.Addr, Port: a.Port, Config: snmp.Config{Version: "2c", Community: "public-test"}, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if d.Vendor != "qnap" || d.Model != "TS-932PX" || d.SysName != "nas01" || d.Uptime != 3600 {
		t.Fatalf("identity: %+v", d)
	}
	if d.CPU == nil || *d.CPU != 12 || d.MemTotal != 8<<30 || d.MemUsed != 2<<30 || len(d.Load) != 3 || d.Load[0] != 0.5 {
		t.Fatalf("cpu/mem/load: %v %d %d %v", d.CPU, d.MemTotal, d.MemUsed, d.Load)
	}
	if len(d.Interfaces) != 3 || d.Interfaces[1].Name != "eth0" || d.Interfaces[1].In != 2000 || !d.Interfaces[1].HC || d.Interfaces[1].SpeedMbps != 10000 {
		t.Fatalf("interfaces: %+v", d.Interfaces)
	}
	if len(d.Disks) != 2 || d.Disks[0].Status != snmp.OK || d.Disks[1].Status != snmp.Warning || d.Disks[1].Celsius != 36 {
		t.Fatalf("disks: %+v", d.Disks)
	}
	if len(d.RAIDs) != 1 || d.RAIDs[0].Status != snmp.Critical || d.RAIDs[0].Level != "RAID 1" {
		t.Fatalf("raid: %+v", d.RAIDs)
	}
	if len(d.Volumes) != 1 || d.Volumes[0].Name != "DataVol1" || d.Volumes[0].UsedPct() != 90 || d.Volumes[0].Status != snmp.OK {
		t.Fatalf("volumes: %+v", d.Volumes)
	}
	if len(d.Fans) != 1 || d.Fans[0].RPM != 1150 || d.Fans[0].Status != snmp.OK {
		t.Fatalf("fans: %+v", d.Fans)
	}
	temps := map[string]float64{}
	for _, s := range d.Temps {
		temps[s.Name] = s.Celsius
	}
	if temps["CPU"] != 48 || temps["System"] != 37 || temps["TS-932PX"] != 41 {
		t.Fatalf("temps: %v", d.Temps)
	}
}

func TestWrongCommunity(t *testing.T) {
	a := qnapAgent(t)
	_, err := snmp.Poll(context.Background(), snmp.Target{Address: a.Addr, Port: a.Port, Config: snmp.Config{Version: "2c", Community: "wrong"}, Timeout: 300 * time.Millisecond})
	if err == nil {
		t.Fatal("poll with a wrong community succeeded")
	}
}

func TestValidate(t *testing.T) {
	for _, c := range []snmp.Config{{Version: "1", Community: "x"}, {Version: "2c"}, {Version: "3", User: "u", AuthProto: "MD5", AuthPass: "12345678", PrivProto: "none"},
		{Version: "3", User: "u", AuthProto: "SHA", AuthPass: "short", PrivProto: "none"}, {Version: "3", User: "u", AuthProto: "SHA", AuthPass: "12345678", PrivProto: "DES"}} {
		if c.Validate() == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	if (snmp.Config{Version: "3", User: "u", AuthProto: "SHA-256", AuthPass: "12345678", PrivProto: "AES", PrivPass: "12345678"}).Validate() != nil {
		t.Error("valid v3 config rejected")
	}
}
