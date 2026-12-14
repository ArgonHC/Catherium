package testutil

import (
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gosnmp/gosnmp"
)

// SNMPAgent is a minimal SNMP v2c agent (Get, GetNext, GetBulk) for tests.
type SNMPAgent struct {
	Addr      string
	Port      int
	Community string

	mu   sync.Mutex
	vars map[string]gosnmp.SnmpPDU
	oids []string
}

// NewSNMPAgent starts an agent on 127.0.0.1 with the given community.
func NewSNMPAgent(t *testing.T, community string) *SNMPAgent {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	a := &SNMPAgent{Addr: "127.0.0.1", Port: pc.LocalAddr().(*net.UDPAddr).Port, Community: community, vars: map[string]gosnmp.SnmpPDU{}}
	go a.serve(pc)
	return a
}

// Set stores a value. Strings become OctetString, int Integer, uint64
// Counter64, uint32 Counter32, and gosnmp.SnmpPDU values are used as is.
func (a *SNMPAgent) Set(oid string, v any) {
	oid = strings.TrimPrefix(oid, ".")
	p := gosnmp.SnmpPDU{Name: "." + oid}
	switch x := v.(type) {
	case string:
		p.Type, p.Value = gosnmp.OctetString, []byte(x)
	case int:
		p.Type, p.Value = gosnmp.Integer, x
	case uint64:
		p.Type, p.Value = gosnmp.Counter64, x
	case uint32:
		p.Type, p.Value = gosnmp.Counter32, uint(x)
	case gosnmp.SnmpPDU:
		p = x
		p.Name = "." + oid
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.vars[oid]; !ok {
		a.oids = append(a.oids, oid)
		sort.Slice(a.oids, func(i, j int) bool { return oidLess(a.oids[i], a.oids[j]) })
	}
	a.vars[oid] = p
}

func oidLess(x, y string) bool {
	a, b := strings.Split(x, "."), strings.Split(y, ".")
	for i := 0; i < len(a) && i < len(b); i++ {
		p, _ := strconv.Atoi(a[i])
		q, _ := strconv.Atoi(b[i])
		if p != q {
			return p < q
		}
	}
	return len(a) < len(b)
}

func (a *SNMPAgent) next(oid string) (gosnmp.SnmpPDU, bool) {
	oid = strings.TrimPrefix(oid, ".")
	i := sort.Search(len(a.oids), func(i int) bool { return oidLess(oid, a.oids[i]) })
	if i >= len(a.oids) {
		return gosnmp.SnmpPDU{Name: "." + oid, Type: gosnmp.EndOfMibView}, false
	}
	return a.vars[a.oids[i]], true
}

func (a *SNMPAgent) serve(pc net.PacketConn) {
	buf := make([]byte, 65535)
	dec := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		req, err := dec.SnmpDecodePacket(append([]byte(nil), buf[:n]...))
		if err != nil || req.Community != a.Community {
			continue // wrong community: SNMP agents stay silent
		}
		a.mu.Lock()
		var out []gosnmp.SnmpPDU
		switch req.PDUType {
		case gosnmp.GetRequest:
			for _, v := range req.Variables {
				if p, ok := a.vars[strings.TrimPrefix(v.Name, ".")]; ok {
					out = append(out, p)
				} else {
					out = append(out, gosnmp.SnmpPDU{Name: v.Name, Type: gosnmp.NoSuchObject})
				}
			}
		case gosnmp.GetNextRequest:
			for _, v := range req.Variables {
				p, _ := a.next(v.Name)
				out = append(out, p)
			}
		case gosnmp.GetBulkRequest:
			for _, v := range req.Variables {
				cur := v.Name
				for r := 0; r < int(req.MaxRepetitions); r++ {
					p, ok := a.next(cur)
					out = append(out, p)
					if !ok {
						break
					}
					cur = p.Name
				}
			}
		}
		a.mu.Unlock()
		resp := &gosnmp.SnmpPacket{Version: gosnmp.Version2c, Community: a.Community, PDUType: gosnmp.GetResponse,
			RequestID: req.RequestID, Variables: out}
		b, err := resp.MarshalMsg()
		if err == nil {
			pc.WriteTo(b, from)
		}
	}
}
