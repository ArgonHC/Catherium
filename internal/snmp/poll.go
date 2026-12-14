package snmp

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
)

// OIDs (without leading dot).
const (
	oidSystem      = "1.3.6.1.2.1.1"
	oidIfTable     = "1.3.6.1.2.1.2.2.1"
	oidIfXTable    = "1.3.6.1.2.1.31.1.1.1"
	oidHrStorage   = "1.3.6.1.2.1.25.2.3.1"
	oidHrProcessor = "1.3.6.1.2.1.25.3.3.1.2"
	oidLaLoad      = "1.3.6.1.4.1.2021.10.1.3"
	oidLmTemp      = "1.3.6.1.4.1.2021.13.16.2.1"

	qnapInfoEx   = "1.3.6.1.4.1.24681.1.3"
	qnapStorage  = "1.3.6.1.4.1.24681.1.4.1.1.1"
	qnapEncl     = qnapStorage + ".1.1.2.1"
	qnapFan      = qnapStorage + ".1.2.2.1"
	qnapPower    = qnapStorage + ".1.3.2.1"
	qnapCPUTemp  = qnapStorage + ".1.4.2"
	qnapDisk     = qnapStorage + ".1.5.2.1"
	qnapRAID     = qnapStorage + ".2.1.2.1"
	qnapPool     = qnapStorage + ".2.2.2.1"
	qnapVolume   = qnapStorage + ".2.3.2.1"
	qnapHdEx     = qnapInfoEx + ".11.1"
	qnapFanEx    = qnapInfoEx + ".15.1"
	qnapVolumeEx = qnapInfoEx + ".17.1"
)

// Poll reads everything Catherium knows about from one device. Missing
// MIBs are not errors; only an unreachable device or failed authentication is.
func Poll(ctx context.Context, t Target) (*Data, error) {
	s, err := Dial(ctx, t)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	d := &Data{Time: time.Now()}
	sys, err := s.table(oidSystem)
	if err != nil {
		return nil, fmt.Errorf("snmp %s: %w", t.Address, err)
	}
	if len(sys) == 0 {
		return nil, fmt.Errorf("snmp %s: no answer to the system group (wrong credentials or view?)", t.Address)
	}
	d.SysDescr, d.SysObjectID = str(sys["1.0"]), str(sys["2.0"])
	d.SysContact, d.SysName, d.SysLocation = str(sys["4.0"]), str(sys["5.0"]), str(sys["6.0"])
	if v, ok := num(sys["3.0"]); ok {
		d.Uptime = int64(v) / 100
	}
	s.interfaces(d)
	s.hostResources(d)
	s.ucd(d)
	if s.qnap(d) {
		d.Vendor = "qnap"
	}
	return d, nil
}

var operNames = map[int]string{1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "notPresent", 7: "lowerLayerDown"}

func (s *Session) interfaces(d *Data) {
	base, err := s.table(oidIfTable)
	if err != nil || len(base) == 0 {
		return
	}
	bc := columns(base)
	x, _ := s.table(oidIfXTable)
	xc := columns(x)
	for _, idx := range sortedIdx(bc[1]) {
		i, _ := strconv.Atoi(idx)
		it := Interface{Index: i, Name: str(bc[2][idx])}
		if n := str(xc[1][idx]); n != "" {
			it.Name = n
		}
		it.Alias = str(xc[18][idx])
		if v, ok := num(bc[8][idx]); ok {
			it.Oper = operNames[int(v)]
		}
		if v, ok := num(xc[15][idx]); ok && v > 0 {
			it.SpeedMbps = int64(v)
		} else if v, ok := num(bc[5][idx]); ok {
			it.SpeedMbps = int64(v / 1e6)
		}
		if p, ok := xc[6][idx]; ok {
			it.In, it.Out, it.HC = u64(p), u64(xc[10][idx]), true
		} else {
			it.In, it.Out = u64(bc[10][idx]), u64(bc[16][idx])
		}
		d.Interfaces = append(d.Interfaces, it)
		if len(d.Interfaces) >= 256 {
			break
		}
	}
}

func (s *Session) hostResources(d *Data) {
	st, err := s.table(oidHrStorage)
	if err == nil {
		c := columns(st)
		for _, idx := range sortedIdx(c[1]) {
			kind := "other"
			switch strings.TrimPrefix(str(c[2][idx]), ".") {
			case "1.3.6.1.2.1.25.2.1.2":
				kind = "ram"
			case "1.3.6.1.2.1.25.2.1.3":
				kind = "virtual"
			case "1.3.6.1.2.1.25.2.1.4", "1.3.6.1.2.1.25.2.1.9", "1.3.6.1.2.1.25.2.1.10":
				kind = "disk"
			}
			unit, _ := num(c[4][idx])
			size, _ := num(c[5][idx])
			used, _ := num(c[6][idx])
			if unit <= 0 || size <= 0 {
				continue
			}
			e := Storage{Descr: str(c[3][idx]), Kind: kind, Size: int64(size * unit), Used: int64(used * unit)}
			if kind == "ram" && d.MemTotal == 0 {
				d.MemTotal, d.MemUsed = e.Size, e.Used
			}
			if kind == "disk" || kind == "ram" {
				d.Storage = append(d.Storage, e)
			}
		}
	}
	if p, err := s.table(oidHrProcessor); err == nil && len(p) > 0 {
		var sum float64
		for _, v := range p {
			f, _ := num(v)
			sum += f
		}
		avg := sum / float64(len(p))
		d.CPU = &avg
	}
}

func (s *Session) ucd(d *Data) {
	if l, err := s.table(oidLaLoad); err == nil {
		for _, idx := range []string{"1", "2", "3"} {
			if v, ok := num(l[idx]); ok {
				d.Load = append(d.Load, v)
			}
		}
	}
	if t, err := s.table(oidLmTemp); err == nil {
		c := columns(t)
		for _, idx := range sortedIdx(c[2]) {
			if v, ok := num(c[3][idx]); ok && v > 0 {
				d.Temps = append(d.Temps, Sensor{Name: str(c[2][idx]), Celsius: v / 1000})
			}
		}
	}
}

// qnap reads the NAS-MIB. It returns false if the device does not have it.
func (s *Session) qnap(d *Data) bool {
	info, _ := s.table(qnapInfoEx)
	found := len(info) > 0
	if found {
		d.Model = str(info["12.0"])
		if v, ok := num(info["1.0"]); ok {
			d.CPU = &v
		}
		if t, ok := num(info["2.0"]); ok && t > 0 {
			f, _ := num(info["3.0"])
			d.MemTotal, d.MemUsed = int64(t), int64(t-f)
		}
		if v, ok := num(info["5.0"]); ok && v > 0 {
			d.Temps = append(d.Temps, Sensor{Name: "CPU", Celsius: v})
		}
		if v, ok := num(info["6.0"]); ok && v > 0 {
			d.Temps = append(d.Temps, Sensor{Name: "System", Celsius: v})
		}
	}
	// QTS 4.4+ storage manager tables.
	disks, _ := s.table(qnapDisk)
	if len(disks) == 0 && !found {
		return false
	}
	if len(disks) > 0 {
		dc := columns(disks)
		for _, idx := range sortedIdx(dc[1]) {
			dk := Disk{Slot: str(dc[2][idx]), Model: str(dc[8][idx]), Smart: str(dc[4][idx])}
			if dk.Slot == "" {
				dk.Slot = idx
			}
			if v, ok := num(dc[9][idx]); ok {
				dk.Capacity = int64(v)
			}
			if v, ok := num(dc[6][idx]); ok && v > 0 {
				dk.Celsius = v
			}
			if v, ok := num(dc[7][idx]); ok && v == 1 {
				dk.Spare = true
			}
			dk.Status = Unknown
			if v, ok := num(dc[5][idx]); ok {
				switch int(v) {
				case 0:
					dk.Status = OK
				case 1:
					dk.Status = Warning
				case 2, -1:
					dk.Status = Critical
				}
			}
			if dk.Smart == "" {
				dk.Smart = strings.ToUpper(dk.Status[:1]) + dk.Status[1:]
			}
			d.Disks = append(d.Disks, dk)
		}
		if e, err := s.table(qnapEncl); err == nil {
			ec := columns(e)
			for _, idx := range sortedIdx(ec[1]) {
				if v, ok := num(ec[7][idx]); ok && v > 0 {
					name := str(ec[6][idx])
					if name == "" {
						name = "Enclosure " + idx
					}
					d.Temps = append(d.Temps, Sensor{Name: name, Celsius: v})
				}
			}
		}
		if t, err := s.table(qnapCPUTemp); err == nil && !hasSensor(d, "CPU") {
			for _, v := range t {
				if f, ok := num(v); ok && f > 0 {
					d.Temps = append(d.Temps, Sensor{Name: "CPU", Celsius: f})
					break
				}
			}
		}
		if f, err := s.table(qnapFan); err == nil {
			fc := columns(f)
			for _, idx := range sortedIdx(fc[1]) {
				fan := Fan{Name: "Fan " + str(fc[2][idx]), Status: okFail(fc[4][idx])}
				if v, ok := num(fc[5][idx]); ok {
					fan.RPM = int64(v)
				}
				d.Fans = append(d.Fans, fan)
			}
		}
		if p, err := s.table(qnapPower); err == nil {
			pc := columns(p)
			for _, idx := range sortedIdx(pc[1]) {
				psu := PSU{Name: "PSU " + str(pc[2][idx]), Status: okFail(pc[4][idx])}
				if v, ok := num(pc[5][idx]); ok && v > 0 {
					psu.FanRPM = int64(v)
				}
				if v, ok := num(pc[6][idx]); ok && v > 0 {
					psu.Celsius = v
				}
				d.PSUs = append(d.PSUs, psu)
			}
		}
		if r, err := s.table(qnapRAID); err == nil {
			rc := columns(r)
			for _, idx := range sortedIdx(rc[1]) {
				rd := RAID{Name: "RAID " + str(rc[2][idx]), Level: str(rc[7][idx]), State: str(rc[5][idx])}
				rd.Status = textStatus(rd.State)
				if v, ok := num(rc[3][idx]); ok {
					rd.Capacity = int64(v)
				}
				if v, ok := num(rc[4][idx]); ok {
					rd.Free = int64(v)
				}
				d.RAIDs = append(d.RAIDs, rd)
			}
		}
		if p, err := s.table(qnapPool); err == nil {
			pc := columns(p)
			for _, idx := range sortedIdx(pc[1]) {
				pl := Pool{Name: "Pool " + str(pc[2][idx]), Status: Unknown}
				if v, ok := num(pc[3][idx]); ok {
					pl.Capacity = int64(v)
				}
				if v, ok := num(pc[4][idx]); ok {
					pl.Free = int64(v)
				}
				if v, ok := num(pc[5][idx]); ok {
					switch int(v) {
					case 0:
						pl.Status = OK
					case -1:
						pl.Status = Warning
					case -2, -3:
						pl.Status = Critical
					}
				}
				d.Pools = append(d.Pools, pl)
			}
		}
		if v, err := s.table(qnapVolume); err == nil {
			vc := columns(v)
			for _, idx := range sortedIdx(vc[1]) {
				vol := Volume{Name: str(vc[8][idx]), State: str(vc[5][idx])}
				if vol.Name == "" {
					vol.Name = "Volume " + str(vc[2][idx])
				}
				vol.Status = textStatus(vol.State)
				if f, ok := num(vc[3][idx]); ok {
					vol.Capacity = int64(f)
				}
				if f, ok := num(vc[4][idx]); ok {
					vol.Free = int64(f)
				}
				d.Volumes = append(d.Volumes, vol)
			}
		}
		return true
	}
	// Older firmware: the "Ex" tables of systemInfoEx.
	hc := columns(subtable(info, "11.1"))
	for _, idx := range sortedIdx(hc[1]) {
		dk := Disk{Slot: str(hc[2][idx]), Model: str(hc[5][idx]), Smart: str(hc[7][idx])}
		if v, ok := num(hc[3][idx]); ok && v > 0 {
			dk.Celsius = v
		}
		if v, ok := num(hc[6][idx]); ok {
			dk.Capacity = int64(v)
		}
		dk.Status = Unknown
		if v, ok := num(hc[4][idx]); ok {
			switch int(v) {
			case 0:
				dk.Status = textStatus(dk.Smart)
			case -5:
				continue // empty slot
			default:
				dk.Status = Critical
			}
		}
		d.Disks = append(d.Disks, dk)
	}
	fc := columns(subtable(info, "15.1"))
	for _, idx := range sortedIdx(fc[1]) {
		fan := Fan{Name: str(fc[2][idx]), Status: OK}
		if v, ok := num(fc[3][idx]); ok {
			fan.RPM = int64(v)
		}
		d.Fans = append(d.Fans, fan)
	}
	vc := columns(subtable(info, "17.1"))
	for _, idx := range sortedIdx(vc[1]) {
		vol := Volume{Name: str(vc[2][idx]), State: str(vc[6][idx])}
		vol.Status = textStatus(vol.State)
		if f, ok := num(vc[4][idx]); ok {
			vol.Capacity = int64(f)
		}
		if f, ok := num(vc[5][idx]); ok {
			vol.Free = int64(f)
		}
		d.Volumes = append(d.Volumes, vol)
	}
	return true
}

func hasSensor(d *Data, name string) bool {
	for _, s := range d.Temps {
		if s.Name == name {
			return true
		}
	}
	return false
}

func subtable(t map[string]gosnmp.SnmpPDU, prefix string) map[string]gosnmp.SnmpPDU {
	out := map[string]gosnmp.SnmpPDU{}
	for k, v := range t {
		if strings.HasPrefix(k, prefix+".") {
			out[k[len(prefix)+1:]] = v
		}
	}
	return out
}

func okFail(p gosnmp.SnmpPDU) string {
	v, ok := num(p)
	switch {
	case !ok:
		return Unknown
	case v == 0:
		return OK
	default:
		return Critical
	}
}

// textStatus maps QNAP status strings to a health state. A degraded RAID
// has lost redundancy and counts as critical; rebuilding and synchronising
// are warnings.
func textStatus(s string) string {
	l := strings.ToLower(s)
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(l, w) {
				return true
			}
		}
		return false
	}
	switch {
	case l == "":
		return Unknown
	case has("fail", "error", "abnormal", "offline", "not ready", "notready", "unmount", "degrad", "crash", "inactive"):
		return Critical
	case has("sync", "rebuild", "migrat", "warn", "check", "full", "expand", "reshap"):
		return Warning
	case has("ready", "good", "normal", "ok", "online", "active"):
		return OK
	}
	return Unknown
}
