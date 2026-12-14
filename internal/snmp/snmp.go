// Package snmp polls devices with SNMP v2c or v3 (read-only): the standard
// SNMPv2-MIB, IF-MIB, HOST-RESOURCES-MIB and UCD-SNMP-MIB objects, plus the
// QNAP NAS-MIB (enterprise 24681) for enclosure, disk, RAID, pool, volume,
// fan and power supply health.
package snmp

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
)

// Config holds the credentials of one device.
type Config struct {
	Version   string `json:"version"`             // "2c" or "3"
	Community string `json:"community,omitempty"` // v2c
	User      string `json:"user,omitempty"`      // v3
	AuthProto string `json:"auth_proto,omitempty"`
	AuthPass  string `json:"auth_pass,omitempty"`
	PrivProto string `json:"priv_proto,omitempty"`
	PrivPass  string `json:"priv_pass,omitempty"`
}

// AuthProtocols and PrivProtocols are the accepted v3 algorithms. MD5 is
// not offered. DES is weak and only offered for older devices (some NAS
// firmware encrypts SNMPv3 with DES only); prefer AES.
var (
	AuthProtocols = []string{"SHA", "SHA-256", "SHA-512"}
	PrivProtocols = []string{"AES", "AES-256", "DES (legacy)", "none"}
)

// Validate checks the configuration.
func (c Config) Validate() error {
	switch c.Version {
	case "2c":
		if c.Community == "" || len(c.Community) > 64 {
			return errors.New("enter the SNMP community (1–64 characters)")
		}
	case "3":
		if c.User == "" || len(c.User) > 64 {
			return errors.New("enter the SNMPv3 user name")
		}
		if !contains(AuthProtocols, c.AuthProto) {
			return errors.New("choose an SNMPv3 authentication protocol")
		}
		if len(c.AuthPass) < 8 {
			return errors.New("the SNMPv3 authentication password needs at least 8 characters")
		}
		if !contains(PrivProtocols, c.PrivProto) {
			return errors.New("choose an SNMPv3 privacy protocol")
		}
		if c.PrivProto != "none" && len(c.PrivPass) < 8 {
			return errors.New("the SNMPv3 privacy password needs at least 8 characters")
		}
	default:
		return errors.New("SNMP version must be 2c or 3")
	}
	return nil
}

func contains(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}

// Data is the result of one poll.
type Data struct {
	Time        time.Time `json:"time"`
	SysDescr    string    `json:"sys_descr,omitempty"`
	SysName     string    `json:"sys_name,omitempty"`
	SysObjectID string    `json:"sys_object_id,omitempty"`
	SysLocation string    `json:"sys_location,omitempty"`
	SysContact  string    `json:"sys_contact,omitempty"`
	Uptime      int64     `json:"uptime,omitempty"` // seconds
	Vendor      string    `json:"vendor,omitempty"` // "qnap" or ""
	Model       string    `json:"model,omitempty"`

	CPU      *float64  `json:"cpu,omitempty"` // percent
	MemTotal int64     `json:"mem_total,omitempty"`
	MemUsed  int64     `json:"mem_used,omitempty"`
	Load     []float64 `json:"load,omitempty"`

	Interfaces []Interface `json:"interfaces,omitempty"`
	Storage    []Storage   `json:"storage,omitempty"`
	Temps      []Sensor    `json:"temps,omitempty"`
	Fans       []Fan       `json:"fans,omitempty"`
	PSUs       []PSU       `json:"psus,omitempty"`
	Disks      []Disk      `json:"disks,omitempty"`
	RAIDs      []RAID      `json:"raids,omitempty"`
	Pools      []Pool      `json:"pools,omitempty"`
	Volumes    []Volume    `json:"volumes,omitempty"`
}

// Health states shared by all components.
const (
	OK       = "ok"
	Warning  = "warning"
	Critical = "critical"
	Unknown  = "unknown"
)

// Interface is one IF-MIB entry.
type Interface struct {
	Index     int    `json:"index"`
	Name      string `json:"name"`
	Alias     string `json:"alias,omitempty"`
	Oper      string `json:"oper,omitempty"` // up, down, …
	SpeedMbps int64  `json:"speed_mbps,omitempty"`
	In, Out   uint64 `json:"-"` // octet counters (64-bit if available)
	HC        bool   `json:"-"`
}

// Storage is a HOST-RESOURCES-MIB fixed disk or RAM entry.
type Storage struct {
	Descr string `json:"descr"`
	Kind  string `json:"kind"` // disk, ram, virtual, other
	Size  int64  `json:"size"`
	Used  int64  `json:"used"`
}

// Sensor is a temperature in °C.
type Sensor struct {
	Name    string  `json:"name"`
	Celsius float64 `json:"celsius"`
}

// Fan is a fan with speed and health.
type Fan struct {
	Name   string `json:"name"`
	RPM    int64  `json:"rpm"`
	Status string `json:"status"`
}

// PSU is a power supply.
type PSU struct {
	Name    string  `json:"name"`
	Status  string  `json:"status"`
	FanRPM  int64   `json:"fan_rpm,omitempty"`
	Celsius float64 `json:"celsius,omitempty"`
}

// Disk is a physical disk of a NAS.
type Disk struct {
	Slot     string  `json:"slot"`
	Model    string  `json:"model,omitempty"`
	Capacity int64   `json:"capacity,omitempty"`
	Celsius  float64 `json:"celsius,omitempty"`
	Smart    string  `json:"smart,omitempty"` // text as reported
	Status   string  `json:"status"`          // ok, warning, critical, unknown
	Spare    bool    `json:"spare,omitempty"`
}

// RAID is a RAID group.
type RAID struct {
	Name     string `json:"name"`
	Level    string `json:"level,omitempty"`
	State    string `json:"state"` // text as reported, e.g. "Ready", "Degraded"
	Status   string `json:"status"`
	Capacity int64  `json:"capacity,omitempty"`
	Free     int64  `json:"free,omitempty"`
}

// Pool is a storage pool.
type Pool struct {
	Name     string `json:"name"`
	Status   string `json:"status"`
	Capacity int64  `json:"capacity,omitempty"`
	Free     int64  `json:"free,omitempty"`
}

// Volume is a NAS volume.
type Volume struct {
	Name     string `json:"name"`
	State    string `json:"state,omitempty"`
	Status   string `json:"status"`
	Capacity int64  `json:"capacity,omitempty"`
	Free     int64  `json:"free,omitempty"`
}

// UsedPct returns the used share of a volume in percent.
func (v Volume) UsedPct() float64 {
	if v.Capacity <= 0 {
		return 0
	}
	return float64(v.Capacity-v.Free) * 100 / float64(v.Capacity)
}

// Target describes where and how to poll.
type Target struct {
	Address string
	Port    int
	Config  Config
	Timeout time.Duration
	Retries int
}

// Session wraps a connected gosnmp client.
type Session struct {
	g *gosnmp.GoSNMP
}

// Dial prepares a session (UDP is connectionless; errors appear on the first request).
func Dial(ctx context.Context, t Target) (*Session, error) {
	if err := t.Config.Validate(); err != nil {
		return nil, err
	}
	if t.Port == 0 {
		t.Port = 161
	}
	if t.Timeout == 0 {
		t.Timeout = 5 * time.Second
	}
	g := &gosnmp.GoSNMP{
		Target:             t.Address,
		Port:               uint16(t.Port),
		Transport:          "udp",
		Timeout:            t.Timeout,
		Retries:            t.Retries,
		MaxOids:            gosnmp.MaxOids,
		MaxRepetitions:     25,
		ExponentialTimeout: false,
		Context:            ctx,
	}
	switch t.Config.Version {
	case "2c":
		g.Version = gosnmp.Version2c
		g.Community = t.Config.Community
	case "3":
		g.Version = gosnmp.Version3
		g.SecurityModel = gosnmp.UserSecurityModel
		usm := &gosnmp.UsmSecurityParameters{UserName: t.Config.User, AuthenticationPassphrase: t.Config.AuthPass}
		switch t.Config.AuthProto {
		case "SHA":
			usm.AuthenticationProtocol = gosnmp.SHA
		case "SHA-256":
			usm.AuthenticationProtocol = gosnmp.SHA256
		case "SHA-512":
			usm.AuthenticationProtocol = gosnmp.SHA512
		}
		g.MsgFlags = gosnmp.AuthNoPriv
		switch t.Config.PrivProto {
		case "AES":
			g.MsgFlags, usm.PrivacyProtocol, usm.PrivacyPassphrase = gosnmp.AuthPriv, gosnmp.AES, t.Config.PrivPass
		case "AES-256":
			g.MsgFlags, usm.PrivacyProtocol, usm.PrivacyPassphrase = gosnmp.AuthPriv, gosnmp.AES256C, t.Config.PrivPass
		case "DES (legacy)":
			g.MsgFlags, usm.PrivacyProtocol, usm.PrivacyPassphrase = gosnmp.AuthPriv, gosnmp.DES, t.Config.PrivPass
		}
		g.SecurityParameters = usm
	}
	if err := g.Connect(); err != nil {
		return nil, fmt.Errorf("snmp: %w", err)
	}
	return &Session{g: g}, nil
}

// Close releases the socket.
func (s *Session) Close() {
	if s.g.Conn != nil {
		s.g.Conn.Close()
	}
}

// table walks a subtree and returns values keyed by the OID suffix after root.
func (s *Session) table(root string) (map[string]gosnmp.SnmpPDU, error) {
	out := map[string]gosnmp.SnmpPDU{}
	pdus, err := s.g.BulkWalkAll(root)
	if err != nil {
		return nil, err
	}
	for _, p := range pdus {
		if p.Type == gosnmp.NoSuchObject || p.Type == gosnmp.NoSuchInstance || p.Type == gosnmp.EndOfMibView {
			continue
		}
		name := strings.TrimPrefix(p.Name, ".")
		if !strings.HasPrefix(name, root+".") {
			continue
		}
		out[name[len(root)+1:]] = p
		if len(out) > 20000 {
			return nil, errors.New("snmp: table too large")
		}
	}
	return out, nil
}

// columns splits a table walk into column -> index -> value.
func columns(t map[string]gosnmp.SnmpPDU) map[int]map[string]gosnmp.SnmpPDU {
	out := map[int]map[string]gosnmp.SnmpPDU{}
	for k, v := range t {
		col, idx, ok := strings.Cut(k, ".")
		if !ok {
			continue
		}
		c, err := strconv.Atoi(col)
		if err != nil {
			continue
		}
		if out[c] == nil {
			out[c] = map[string]gosnmp.SnmpPDU{}
		}
		out[c][idx] = v
	}
	return out
}

func sortedIdx(m map[string]gosnmp.SnmpPDU) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, _ := strconv.Atoi(strings.Split(keys[i], ".")[0])
		b, _ := strconv.Atoi(strings.Split(keys[j], ".")[0])
		if a != b {
			return a < b
		}
		return keys[i] < keys[j]
	})
	return keys
}

func str(p gosnmp.SnmpPDU) string {
	switch v := p.Value.(type) {
	case []byte:
		return clean(string(v))
	case string:
		return clean(v)
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

// clean strips control characters and limits the length of device strings.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func num(p gosnmp.SnmpPDU) (float64, bool) {
	switch v := p.Value.(type) {
	case nil:
		return 0, false
	case []byte, string:
		f, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimRight(strings.Fields(str(p) + " x")[0], "%CcRPM")), 64)
		return f, err == nil
	default:
		b := gosnmp.ToBigInt(v)
		if b == nil {
			return 0, false
		}
		f, _ := new(big.Float).SetInt(b).Float64()
		return f, true
	}
}

func u64(p gosnmp.SnmpPDU) uint64 {
	b := gosnmp.ToBigInt(p.Value)
	if b == nil || b.Sign() < 0 {
		return 0
	}
	return b.Uint64()
}
