// Package certacme obtains and renews Catherium's HTTPS certificate with
// ACME (RFC 8555), using the http-01 or tls-alpn-01 challenge. The result is
// installed like an uploaded certificate, so a failed renewal never takes
// the running certificate away.
package certacme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/store"
	"github.com/ArgonHC/Catherium/internal/tlscert"
)

// Manager runs the ACME client.
type Manager struct {
	Core *core.Core
	TLS  *tlscert.Manager
	Log  *slog.Logger
	// OnChange is called after a renewal attempt.
	OnChange func()

	mu       sync.Mutex
	running  bool
	lastTry  time.Time
	lastOK   time.Time
	lastErr  error
	progress string
	alpn     map[string]*tls.Certificate
}

// Status describes the last attempt.
type Status struct {
	Running  bool
	LastTry  time.Time
	LastOK   time.Time
	Err      string
	Progress string
}

// New creates the manager and hooks the tls-alpn-01 responder into tlsMgr.
func New(c *core.Core, tlsMgr *tlscert.Manager, log *slog.Logger) *Manager {
	m := &Manager{Core: c, TLS: tlsMgr, Log: log, alpn: map[string]*tls.Certificate{}}
	tlsMgr.ALPNChallenge = m.alpnCert
	return m
}

func (m *Manager) alpnCert(name string) *tls.Certificate {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.alpn[strings.ToLower(name)]
}

// Status returns the state of the last attempt.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{Running: m.running, LastTry: m.lastTry, LastOK: m.lastOK, Progress: m.progress}
	if m.lastErr != nil {
		st.Err = m.lastErr.Error()
	}
	return st
}

// LastError returns the error of the last attempt while ACME is enabled.
func (m *Manager) LastError() string {
	if !m.Core.Settings().ACME.Enabled {
		return ""
	}
	return m.Status().Err
}

func (m *Manager) step(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	m.mu.Lock()
	m.progress = msg
	m.mu.Unlock()
	m.Log.Info("acme: " + msg)
}

// Due reports whether a certificate should be requested: when the current
// one was not obtained by ACME with these settings, or a third of its
// lifetime is left.
func (m *Manager) Due() bool {
	set := m.Core.Settings().ACME
	if !set.Enabled {
		return false
	}
	info := m.TLS.Info()
	acct, err := m.Core.LoadACMEAccount()
	if err != nil || acct.Directory != set.DirectoryURL || acct.Fingerprint != info.Fingerprint {
		return true
	}
	life := info.NotAfter.Sub(info.NotBefore)
	return time.Until(info.NotAfter) < life/3
}

// Run checks hourly; after a failure it waits six hours (the button in the
// UI retries at once).
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		m.mu.Lock()
		wait := m.lastErr != nil && time.Since(m.lastTry) < 6*time.Hour
		m.mu.Unlock()
		if !wait && m.Due() {
			m.Obtain(ctx, core.SystemActor)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Start runs Obtain in the background unless an attempt is running.
func (m *Manager) Start(ctx context.Context, actor core.Actor) bool {
	m.mu.Lock()
	busy := m.running
	m.mu.Unlock()
	if busy {
		return false
	}
	go m.Obtain(ctx, actor)
	return true
}

// Obtain requests a certificate now and installs it.
func (m *Manager) Obtain(ctx context.Context, actor core.Actor) error {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return errors.New("a certificate request is already running")
	}
	m.running, m.lastTry, m.progress = true, time.Now(), "starting"
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	info, err := m.obtain(ctx)
	detail := ""
	if err == nil {
		detail = fmt.Sprintf("issuer %q, valid until %s", info.Issuer, info.NotAfter.Format("2006-01-02"))
	}
	m.Core.Audit(actor, "acme.obtain", strings.Join(m.TLS.Hosts(), ", "), detail, err)
	m.mu.Lock()
	m.running, m.lastErr = false, err
	if err == nil {
		m.lastOK, m.progress = time.Now(), "certificate installed"
	} else {
		m.progress = "failed"
	}
	m.mu.Unlock()
	if err != nil {
		m.Log.Error("acme: certificate request failed", "err", err)
	}
	if m.OnChange != nil {
		m.OnChange()
	}
	return err
}

func (m *Manager) client(set core.ACMESettings) (*acme.Client, core.ACMEAccount, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if strings.TrimSpace(set.RootCAs) != "" {
		pool.AppendCertsFromPEM([]byte(set.RootCAs))
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	hc := &http.Client{Transport: tr, Timeout: 60 * time.Second}

	acct, err := m.Core.LoadACMEAccount()
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, acct, err
	}
	var key crypto.Signer
	if len(acct.Key) > 0 && acct.Directory == set.DirectoryURL {
		k, err := x509.ParsePKCS8PrivateKey(acct.Key)
		if err != nil {
			return nil, acct, err
		}
		key = k.(crypto.Signer)
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, acct, err
		}
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		acct = core.ACMEAccount{Directory: set.DirectoryURL, Key: der}
		key = k
	}
	return &acme.Client{Key: key, DirectoryURL: set.DirectoryURL, HTTPClient: hc, UserAgent: "catherium"}, acct, nil
}

func (m *Manager) obtain(ctx context.Context) (tlscert.Info, error) {
	set := m.Core.Settings().ACME
	if !set.Enabled {
		return tlscert.Info{}, errors.New("ACME is not enabled")
	}
	cl, acct, err := m.client(set)
	if err != nil {
		return tlscert.Info{}, err
	}
	m.step("contacting %s", set.DirectoryURL)
	if _, err := cl.Discover(ctx); err != nil {
		return tlscert.Info{}, fmt.Errorf("ACME directory: %w", err)
	}
	if acct.URL == "" {
		a := &acme.Account{}
		if set.Email != "" {
			a.Contact = []string{"mailto:" + set.Email}
		}
		if set.EABKeyID != "" {
			k, err := m.Core.ACMEEABKey()
			if err != nil {
				return tlscert.Info{}, err
			}
			a.ExternalAccountBinding = &acme.ExternalAccountBinding{KID: set.EABKeyID, Key: k}
		}
		m.step("registering the ACME account")
		reg, err := cl.Register(ctx, a, acme.AcceptTOS)
		if errors.Is(err, acme.ErrAccountAlreadyExists) {
			reg, err = cl.GetReg(ctx, "")
		}
		if err != nil {
			return tlscert.Info{}, fmt.Errorf("account registration: %w", err)
		}
		acct.URL = reg.URI
		if err := m.Core.SaveACMEAccount(acct); err != nil {
			return tlscert.Info{}, err
		}
	}

	hosts := m.TLS.Hosts()
	var ids []acme.AuthzID
	for _, h := range hosts {
		if net.ParseIP(h) != nil {
			ids = append(ids, acme.IPIDs(h)...)
		} else {
			ids = append(ids, acme.DomainIDs(h)...)
		}
	}
	m.step("ordering a certificate for %s", strings.Join(hosts, ", "))
	order, err := cl.AuthorizeOrder(ctx, ids)
	if err != nil {
		return tlscert.Info{}, fmt.Errorf("order: %w", err)
	}
	for _, zurl := range order.AuthzURLs {
		if err := m.authorize(ctx, cl, set, zurl); err != nil {
			return tlscert.Info{}, err
		}
	}
	m.step("waiting for the order")
	order, err = cl.WaitOrder(ctx, order.URI)
	if err != nil {
		return tlscert.Info{}, fmt.Errorf("order: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tlscert.Info{}, err
	}
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: hosts[0]}}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return tlscert.Info{}, err
	}
	m.step("finalizing")
	ders, _, err := cl.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return tlscert.Info{}, fmt.Errorf("finalize: %w", err)
	}
	var chain []byte
	for _, d := range ders {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
	info, err := m.TLS.Import(core.SystemActor, chain, keyPEM, nil)
	if err != nil {
		return info, fmt.Errorf("installing the certificate: %w", err)
	}
	acct.Fingerprint = info.Fingerprint
	if err := m.Core.SaveACMEAccount(acct); err != nil {
		return info, err
	}
	return info, nil
}

func (m *Manager) authorize(ctx context.Context, cl *acme.Client, set core.ACMESettings, zurl string) error {
	z, err := cl.GetAuthorization(ctx, zurl)
	if err != nil {
		return fmt.Errorf("authorization: %w", err)
	}
	if z.Status == acme.StatusValid {
		return nil
	}
	want := set.ChallengeType()
	var chal *acme.Challenge
	for _, c := range z.Challenges {
		if c.Type == want {
			chal = c
		}
	}
	if chal == nil {
		var offered []string
		for _, c := range z.Challenges {
			offered = append(offered, c.Type)
		}
		return fmt.Errorf("the CA does not offer %s for %s (offered: %s)", want, z.Identifier.Value, strings.Join(offered, ", "))
	}
	switch want {
	case core.ChallengeHTTP01:
		resp, err := cl.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return err
		}
		path := cl.HTTP01ChallengePath(chal.Token)
		ln, err := net.Listen("tcp", set.Listen())
		if err != nil {
			return fmt.Errorf("http-01 needs %s: %w", set.Listen(), err)
		}
		srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != path {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			w.Write([]byte(resp))
		})}
		go srv.Serve(ln)
		defer srv.Close()
	case core.ChallengeTLSALPN01:
		cert, err := cl.TLSALPN01ChallengeCert(chal.Token, z.Identifier.Value)
		if err != nil {
			return err
		}
		name := strings.ToLower(z.Identifier.Value)
		if ip := net.ParseIP(name); ip != nil {
			if rev, err := reverseName(ip); err == nil {
				name = rev
			}
		}
		m.mu.Lock()
		m.alpn[name] = &cert
		m.mu.Unlock()
		defer func() {
			m.mu.Lock()
			delete(m.alpn, name)
			m.mu.Unlock()
		}()
	}
	m.step("validating %s with %s", z.Identifier.Value, want)
	if _, err := cl.Accept(ctx, chal); err != nil {
		return fmt.Errorf("challenge: %w", err)
	}
	if _, err := cl.WaitAuthorization(ctx, z.URI); err != nil {
		return fmt.Errorf("validation of %s failed: %w", z.Identifier.Value, err)
	}
	return nil
}

// reverseName returns the in-addr.arpa / ip6.arpa name (RFC 8738).
func reverseName(ip net.IP) (string, error) {
	name, err := dnsReverse(ip)
	return strings.TrimSuffix(name, "."), err
}
