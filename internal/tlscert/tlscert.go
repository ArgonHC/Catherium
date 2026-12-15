// Package tlscert manages Catherium's HTTPS certificate: a self-signed
// bootstrap certificate until an admin uploads one issued by a local CA
// (for example Iridium) or any other CA.
package tlscert

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
)

// Manager serves the current certificate and swaps it without a restart.
type Manager struct {
	// ALPNChallenge returns the tls-alpn-01 certificate for a server name
	// while an ACME validation is pending (nil otherwise).
	ALPNChallenge func(serverName string) *tls.Certificate

	core  *core.Core
	hosts []string
	mu    sync.RWMutex
	cert  *tls.Certificate
	info  Info
}

// Info describes the active certificate for the UI.
type Info struct {
	Subject     string
	Issuer      string
	DNSNames    []string
	IPs         []string
	NotBefore   time.Time
	NotAfter    time.Time
	SelfSigned  bool
	Fingerprint string
	ChainLength int
}

// DaysLeft returns the remaining validity in days.
func (i Info) DaysLeft() int { return int(time.Until(i.NotAfter).Hours() / 24) }

// New loads the stored certificate or creates a self-signed one for hosts.
func New(c *core.Core, hosts []string) (*Manager, error) {
	m := &Manager{core: c, hosts: hosts}
	if !c.HasServiceTLS() {
		chain, key, err := SelfSigned(hosts, time.Now())
		if err != nil {
			return nil, err
		}
		if err := c.SaveServiceTLS(core.SystemActor, chain, key, true, "self-signed bootstrap certificate"); err != nil {
			return nil, err
		}
	}
	return m, m.Reload()
}

// Reload reads the stored certificate.
func (m *Manager) Reload() error {
	t, key, err := m.core.ServiceTLS()
	if err != nil {
		return err
	}
	defer clear(key)
	cert, err := tls.X509KeyPair([]byte(t.ChainPEM), key)
	if err != nil {
		return err
	}
	info := describe(cert, t.SelfSigned)
	m.mu.Lock()
	m.cert, m.info = &cert, info
	m.mu.Unlock()
	return nil
}

// GetCertificate implements tls.Config.GetCertificate.
func (m *Manager) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cert, nil
}

// Info returns details of the active certificate.
func (m *Manager) Info() Info {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.info
}

// Hosts returns the names the certificate should cover.
func (m *Manager) Hosts() []string { return m.hosts }

// TLSConfig returns a hardened server configuration (TLS 1.2+, AEAD only).
func (m *Manager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: m.GetCertificate,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if m.ALPNChallenge == nil || !slices.Contains(h.SupportedProtos, "acme-tls/1") {
				return nil, nil
			}
			if c := m.ALPNChallenge(h.ServerName); c != nil {
				return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*c}, NextProtos: []string{"acme-tls/1"}}, nil
			}
			return nil, nil
		},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}
}

// Import validates and stores an uploaded certificate. certPEM may contain
// the whole chain (leaf first); chainPEM is optional extra intermediates.
// The key must match the leaf, the leaf must be valid now, be usable for
// TLS servers and cover every host name in m.hosts.
func (m *Manager) Import(actor core.Actor, certPEM, keyPEM, chainPEM []byte) (Info, error) {
	chain, leaf, err := parseChain(append(append(bytes.TrimSpace(certPEM), '\n'), chainPEM...))
	if err != nil {
		return Info{}, err
	}
	key, keyOut, err := parseKey(keyPEM)
	if err != nil {
		return Info{}, err
	}
	if !publicKeysEqual(leaf.PublicKey, key.Public()) {
		return Info{}, errors.New("the private key does not belong to the certificate")
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return Info{}, fmt.Errorf("the certificate is not valid now (%s to %s)", leaf.NotBefore.Format("2006-01-02"), leaf.NotAfter.Format("2006-01-02"))
	}
	if len(leaf.ExtKeyUsage) > 0 && !hasServerAuth(leaf) {
		return Info{}, errors.New("the certificate is not valid for TLS servers (extended key usage serverAuth missing)")
	}
	for _, h := range m.hosts {
		if err := leaf.VerifyHostname(h); err != nil {
			return Info{}, fmt.Errorf("the certificate does not cover %q (subject alternative names: %s)", h, strings.Join(names(leaf), ", "))
		}
	}
	if _, err := tls.X509KeyPair([]byte(chain), keyOut); err != nil {
		return Info{}, err
	}
	detail := fmt.Sprintf("subject %q, issuer %q, valid until %s", leaf.Subject.String(), leaf.Issuer.String(), leaf.NotAfter.Format("2006-01-02"))
	if err := m.core.SaveServiceTLS(actor, chain, keyOut, false, detail); err != nil {
		return Info{}, err
	}
	if err := m.Reload(); err != nil {
		return Info{}, err
	}
	return m.Info(), nil
}

// RegenerateSelfSigned replaces the certificate with a new self-signed one.
func (m *Manager) RegenerateSelfSigned(actor core.Actor) error {
	chain, key, err := SelfSigned(m.hosts, time.Now())
	if err != nil {
		return err
	}
	if err := m.core.SaveServiceTLS(actor, chain, key, true, "new self-signed certificate"); err != nil {
		return err
	}
	return m.Reload()
}

func parseChain(data []byte) (string, *x509.Certificate, error) {
	var out bytes.Buffer
	var leaf *x509.Certificate
	n := 0
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return "", nil, fmt.Errorf("certificate %d cannot be parsed: %w", n+1, err)
		}
		if leaf == nil {
			leaf = c
		}
		pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
		n++
		if n > 10 {
			return "", nil, errors.New("too many certificates in the chain")
		}
	}
	if leaf == nil {
		return "", nil, errors.New("no PEM certificate found")
	}
	return out.String(), leaf, nil
}

func parseKey(data []byte) (crypto.Signer, []byte, error) {
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return nil, nil, errors.New("no PEM private key found (encrypted keys are not supported: decrypt it first)")
		}
		var k any
		var err error
		switch b.Type {
		case "PRIVATE KEY":
			k, err = x509.ParsePKCS8PrivateKey(b.Bytes)
		case "EC PRIVATE KEY":
			k, err = x509.ParseECPrivateKey(b.Bytes)
		case "RSA PRIVATE KEY":
			k, err = x509.ParsePKCS1PrivateKey(b.Bytes)
		case "ENCRYPTED PRIVATE KEY":
			return nil, nil, errors.New("encrypted private keys are not supported: decrypt it first (openssl pkey -in key.pem -out plain.pem)")
		default:
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("the private key cannot be parsed: %w", err)
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, nil, errors.New("unsupported private key type")
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, nil, err
		}
		return s, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
	}
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	switch k := a.(type) {
	case *ecdsa.PublicKey:
		return k.Equal(b)
	case *rsa.PublicKey:
		return k.Equal(b)
	case ed25519.PublicKey:
		return k.Equal(b)
	}
	return false
}

func hasServerAuth(c *x509.Certificate) bool {
	for _, u := range c.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}

func names(c *x509.Certificate) []string {
	out := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	if len(out) == 0 {
		out = []string{"none"}
	}
	return out
}

func describe(cert tls.Certificate, selfSigned bool) Info {
	leaf := cert.Leaf
	if leaf == nil && len(cert.Certificate) > 0 {
		leaf, _ = x509.ParseCertificate(cert.Certificate[0])
	}
	if leaf == nil {
		return Info{}
	}
	sum := sha256.Sum256(leaf.Raw)
	i := Info{Subject: leaf.Subject.String(), Issuer: leaf.Issuer.String(), DNSNames: leaf.DNSNames, NotBefore: leaf.NotBefore,
		NotAfter: leaf.NotAfter, SelfSigned: selfSigned, Fingerprint: strings.ToUpper(hex.EncodeToString(sum[:])), ChainLength: len(cert.Certificate)}
	for _, ip := range leaf.IPAddresses {
		i.IPs = append(i.IPs, ip.String())
	}
	return i
}

// SelfSigned creates an ECDSA P-256 certificate for hosts, valid for one year.
func SelfSigned(hosts []string, now time.Time) (string, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", nil, err
	}
	cn := "Catherium"
	if len(hosts) > 0 {
		cn = hosts[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn, Organization: []string{"Catherium self-signed"}},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", nil, err
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", nil, err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), nil
}
