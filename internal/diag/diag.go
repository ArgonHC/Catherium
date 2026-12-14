// Package diag implements the network debugging tools: DNS, TCP port and
// TLS checks run on the Catherium host; ping, traceroute, DNS and port
// checks run on a managed system over SSH with fixed, validated commands.
package diag

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Tools in display order.
var Tools = []struct{ Name, Title string }{
	{"ping", "Ping"}, {"traceroute", "Traceroute"}, {"dns", "DNS lookup"}, {"port", "TCP port"}, {"tls", "TLS certificate"},
}

// FromCatherium lists the tools that run on the Catherium host itself.
// ICMP needs privileges the service does not have, so ping and traceroute
// run on a managed system.
var FromCatherium = map[string]bool{"dns": true, "port": true, "tls": true}

// FromSystem lists the tools that run on a managed system.
var FromSystem = map[string]bool{"ping": true, "traceroute": true, "dns": true, "port": true}

var targetRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,252}$`)

// Request is one tool run.
type Request struct {
	Tool   string
	Target string
	Port   int
}

// Validate checks the request. Targets are host names or IP addresses
// only, so they can never be read as options or shell syntax.
func (r *Request) Validate(onSystem bool) error {
	r.Target = strings.TrimSpace(r.Target)
	r.Target = strings.TrimSuffix(strings.TrimPrefix(r.Target, "["), "]")
	if !targetRe.MatchString(r.Target) {
		return errors.New("enter a host name or an IP address")
	}
	if onSystem && !FromSystem[r.Tool] || !onSystem && !FromCatherium[r.Tool] {
		if r.Tool == "ping" || r.Tool == "traceroute" {
			return errors.New("ping and traceroute run on a managed system: choose one under \"Run on\"")
		}
		if r.Tool == "tls" {
			return errors.New("the TLS check runs on Catherium: choose Catherium under \"Run on\"")
		}
		return errors.New("unknown tool")
	}
	if r.Tool == "port" || r.Tool == "tls" {
		if r.Port < 1 || r.Port > 65535 {
			return errors.New("enter a port between 1 and 65535")
		}
	}
	return nil
}

// Script returns the shell command for a run on a managed system. The
// target is validated; it is single-quoted anyway.
func (r Request) Script() string {
	t := "'" + r.Target + "'"
	p := strconv.Itoa(r.Port)
	six := strings.Contains(r.Target, ":")
	switch r.Tool {
	case "ping":
		cmd := "ping"
		if six {
			cmd = "ping -6"
		}
		return `command -v ping >/dev/null 2>&1 || { echo "ping is not installed on this system"; exit 1; }
LC_ALL=C ` + cmd + " -c 4 -W 2 " + t + " 2>&1"
	case "traceroute":
		return `LC_ALL=C; export LC_ALL
if command -v traceroute >/dev/null 2>&1; then traceroute -n -w 2 -q 1 -m 20 ` + t + ` 2>&1
elif command -v tracepath >/dev/null 2>&1; then tracepath -n -m 20 ` + t + ` 2>&1
else echo "neither traceroute nor tracepath is installed on this system"; exit 1; fi`
	case "dns":
		return `LC_ALL=C; export LC_ALL
echo "# getent (system resolver: /etc/hosts, DNS, …)"; getent ahosts ` + t + ` 2>&1 || echo "not found"
if command -v dig >/dev/null 2>&1; then echo; echo "# dig"; dig +noall +answer +time=2 +tries=1 ` + t + ` A ` + t + ` AAAA 2>&1
elif command -v nslookup >/dev/null 2>&1; then echo; echo "# nslookup"; nslookup ` + t + ` 2>&1; fi
echo; echo "# resolv.conf"; grep -E '^(nameserver|search|domain)' /etc/resolv.conf 2>/dev/null`
	case "port":
		return `LC_ALL=C; export LC_ALL
if command -v nc >/dev/null 2>&1; then
  if nc -z -w 3 ` + t + ` ` + p + ` 2>&1; then echo "port ` + p + ` is open"; else echo "port ` + p + ` is closed or filtered"; exit 1; fi
elif command -v bash >/dev/null 2>&1; then
  if timeout 4 bash -c 'exec 3<>"/dev/tcp/$0/$1"' ` + t + ` ` + p + ` 2>&1; then echo "port ` + p + ` is open"; else echo "port ` + p + ` is closed or filtered"; exit 1; fi
else echo "neither nc nor bash is installed on this system"; exit 1; fi`
	}
	return "false"
}

// Run executes a tool on the Catherium host and returns readable output.
func Run(ctx context.Context, r Request) (string, error) {
	switch r.Tool {
	case "dns":
		return lookup(ctx, r.Target)
	case "port":
		return port(ctx, r.Target, r.Port)
	case "tls":
		return tlsCheck(ctx, r.Target, r.Port)
	}
	return "", errors.New("unknown tool")
}

func lookup(ctx context.Context, name string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res := net.DefaultResolver
	var b strings.Builder
	if ip := net.ParseIP(name); ip != nil {
		names, err := res.LookupAddr(ctx, name)
		if err != nil {
			fmt.Fprintf(&b, "PTR     %s: %v\n", name, err)
			return b.String(), nil
		}
		for _, n := range names {
			fmt.Fprintf(&b, "PTR     %s\n", n)
		}
		return b.String(), nil
	}
	start := time.Now()
	if cname, err := res.LookupCNAME(ctx, name); err == nil && strings.TrimSuffix(cname, ".") != strings.TrimSuffix(name, ".") {
		fmt.Fprintf(&b, "CNAME   %s\n", cname)
	}
	ips, err := res.LookupIPAddr(ctx, name)
	if err != nil {
		fmt.Fprintf(&b, "A/AAAA  %v\n", err)
	}
	for _, ip := range ips {
		kind := "A"
		if ip.IP.To4() == nil {
			kind = "AAAA"
		}
		fmt.Fprintf(&b, "%-7s %s", kind, ip.IP)
		if ptr, err := res.LookupAddr(ctx, ip.IP.String()); err == nil && len(ptr) > 0 {
			fmt.Fprintf(&b, "   (PTR %s)", strings.Join(ptr, ", "))
		}
		b.WriteString("\n")
	}
	if mx, err := res.LookupMX(ctx, name); err == nil {
		for _, m := range mx {
			fmt.Fprintf(&b, "MX      %d %s\n", m.Pref, m.Host)
		}
	}
	if txt, err := res.LookupTXT(ctx, name); err == nil {
		for _, t := range txt {
			fmt.Fprintf(&b, "TXT     %q\n", t)
		}
	}
	fmt.Fprintf(&b, "\nresolved by Catherium's resolver in %s\n", time.Since(start).Round(time.Millisecond))
	return b.String(), nil
}

func port(ctx context.Context, host string, p int) (string, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(p))
	d := net.Dialer{Timeout: 5 * time.Second}
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Sprintf("%s: closed or filtered (%v)\n", addr, err), nil
	}
	defer c.Close()
	return fmt.Sprintf("%s: open (%s via %s, %s)\n", addr, c.RemoteAddr(), c.LocalAddr(), time.Since(start).Round(time.Millisecond)), nil
}

func tlsCheck(ctx context.Context, host string, p int) (string, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(p))
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 8 * time.Second},
		Config: &tls.Config{ServerName: host, InsecureSkipVerify: true}} // verified below, to report instead of fail
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Sprintf("%s: TLS handshake failed: %v\n", addr, err), nil
	}
	defer c.Close()
	st := c.(*tls.Conn).ConnectionState()
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s, %s\n\n", addr, tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite))
	if len(st.PeerCertificates) == 0 {
		return b.String() + "no certificate presented\n", nil
	}
	leaf := st.PeerCertificates[0]
	inter := x509.NewCertPool()
	for _, ct := range st.PeerCertificates[1:] {
		inter.AddCert(ct)
	}
	_, verr := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
	if net.ParseIP(host) != nil {
		_, verr = leaf.Verify(x509.VerifyOptions{Intermediates: inter})
		if verr == nil {
			verr = leaf.VerifyHostname(host)
		}
	}
	if verr != nil {
		fmt.Fprintf(&b, "Verification: FAILED: %v\n", verr)
		b.WriteString("              (a certificate from your own CA, e.g. Iridium, is only trusted if its root is installed on the Catherium host)\n\n")
	} else {
		b.WriteString("Verification: OK (trusted by the Catherium host, name matches)\n\n")
	}
	for i, ct := range st.PeerCertificates {
		sum := sha256.Sum256(ct.Raw)
		left := time.Until(ct.NotAfter)
		fmt.Fprintf(&b, "[%d] Subject:  %s\n    Issuer:   %s\n    Valid:    %s – %s (%d days left)\n",
			i, ct.Subject, ct.Issuer, ct.NotBefore.UTC().Format("2006-01-02"), ct.NotAfter.UTC().Format("2006-01-02"), int(left.Hours()/24))
		if i == 0 {
			names := append([]string{}, ct.DNSNames...)
			for _, ip := range ct.IPAddresses {
				names = append(names, ip.String())
			}
			fmt.Fprintf(&b, "    Names:    %s\n", strings.Join(names, ", "))
		}
		fmt.Fprintf(&b, "    SHA-256:  %s\n", strings.ToUpper(hex.EncodeToString(sum[:])))
	}
	return b.String(), nil
}
