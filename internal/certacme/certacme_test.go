package certacme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/testutil"
	"github.com/ArgonHC/Catherium/internal/tlscert"
)

// fakeCA is a minimal RFC 8555 server: it ignores JWS signatures, validates
// http-01 by fetching from httpAddr, and issues from a test CA.
type fakeCA struct {
	t        *testing.T
	srv      *httptest.Server
	httpAddr string
	caKey    *ecdsa.PrivateKey
	caCert   *x509.Certificate
	mu       sync.Mutex
	token    string
	valid    bool
	csr      *x509.CertificateRequest
	accounts int
}

func payload(r *http.Request) []byte {
	var jws struct{ Payload string }
	json.NewDecoder(r.Body).Decode(&jws)
	b, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
	return b
}

func newFakeCA(t *testing.T, httpAddr string) *fakeCA {
	f := &fakeCA{t: t, httpAddr: httpAddr, token: "tok-123"}
	f.caKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test ACME CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &f.caKey.PublicKey, f.caKey)
	f.caCert, _ = x509.ParseCertificate(der)
	mux := http.NewServeMux()
	f.srv = httptest.NewTLSServer(mux)
	u := f.srv.URL
	nonce := func(w http.ResponseWriter) { w.Header().Set("Replay-Nonce", fmt.Sprint(time.Now().UnixNano())) }
	js := func(w http.ResponseWriter, code int, v any) {
		nonce(w)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		js(w, 200, map[string]string{"newNonce": u + "/nonce", "newAccount": u + "/acct", "newOrder": u + "/order"})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) { nonce(w); w.WriteHeader(200) })
	mux.HandleFunc("/acct", func(w http.ResponseWriter, r *http.Request) {
		var a struct {
			Contact                []string
			ExternalAccountBinding json.RawMessage
		}
		json.Unmarshal(payload(r), &a)
		if len(a.Contact) != 1 || a.Contact[0] != "mailto:admin@example.test" || len(a.ExternalAccountBinding) == 0 {
			js(w, 400, map[string]string{"type": "urn:ietf:params:acme:error:malformed", "detail": "contact or EAB missing"})
			return
		}
		f.mu.Lock()
		f.accounts++
		f.mu.Unlock()
		w.Header().Set("Location", u+"/acct/1")
		js(w, 201, map[string]any{"status": "valid"})
	})
	order := func(status string) map[string]any {
		o := map[string]any{"status": status, "identifiers": []any{map[string]string{"type": "dns", "value": "catherium.test"}},
			"authorizations": []string{u + "/authz/1"}, "finalize": u + "/finalize"}
		if status == "valid" {
			o["certificate"] = u + "/cert"
		}
		return o
	}
	mux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", u+"/order/1")
		js(w, 201, order("pending"))
	})
	mux.HandleFunc("/order/1", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case f.csr != nil:
			js(w, 200, order("valid"))
		case f.valid:
			js(w, 200, order("ready"))
		default:
			js(w, 200, order("pending"))
		}
	})
	mux.HandleFunc("/authz/1", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		st := map[bool]string{true: "valid", false: "pending"}[f.valid]
		f.mu.Unlock()
		js(w, 200, map[string]any{"status": st, "identifier": map[string]string{"type": "dns", "value": "catherium.test"},
			"challenges": []any{map[string]string{"type": "http-01", "url": u + "/chal/1", "token": f.token, "status": st}}})
	})
	mux.HandleFunc("/chal/1", func(w http.ResponseWriter, r *http.Request) {
		resp, err := http.Get("http://" + f.httpAddr + "/.well-known/acme-challenge/" + f.token)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if strings.HasPrefix(string(b), f.token+".") {
				f.mu.Lock()
				f.valid = true
				f.mu.Unlock()
			}
		}
		js(w, 200, map[string]string{"type": "http-01", "url": u + "/chal/1", "token": f.token, "status": "processing"})
	})
	mux.HandleFunc("/finalize", func(w http.ResponseWriter, r *http.Request) {
		var p struct{ CSR string }
		json.Unmarshal(payload(r), &p)
		der, _ := base64.RawURLEncoding.DecodeString(p.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			js(w, 400, map[string]string{"type": "urn:ietf:params:acme:error:badCSR"})
			return
		}
		f.mu.Lock()
		f.csr = csr
		f.mu.Unlock()
		w.Header().Set("Location", u+"/order/1")
		js(w, 200, order("valid"))
	})
	mux.HandleFunc("/cert", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		csr := f.csr
		f.mu.Unlock()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: csr.Subject, DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Minute),
			NotAfter: time.Now().Add(90 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, f.caCert, csr.PublicKey, f.caKey)
		nonce(w)
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: der})
		pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: f.caCert.Raw})
	})
	t.Cleanup(f.srv.Close)
	return f
}

func freeAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func TestObtain(t *testing.T) {
	c, _ := testutil.NewCore(t)
	tlsMgr, err := tlscert.New(c, []string{"catherium.test"})
	if err != nil {
		t.Fatal(err)
	}
	addr := freeAddr(t)
	ca := newFakeCA(t, addr)
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.srv.Certificate().Raw})
	set := c.Settings()
	set.ACME = core.ACMESettings{Enabled: true, DirectoryURL: ca.srv.URL + "/dir", Email: "admin@example.test", HTTPAddr: addr,
		RootCAs: string(root), EABKeyID: "kid-1"}
	if err := c.SaveSettings(core.SystemActor, set); err != nil {
		t.Fatal(err)
	}
	if err := c.SetACMEEABKey(core.SystemActor, []byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	m := New(c, tlsMgr, c.Log)
	if !m.Due() {
		t.Fatal("self-signed certificate not due")
	}
	if err := m.Obtain(context.Background(), core.SystemActor); err != nil {
		t.Fatal(err)
	}
	info := tlsMgr.Info()
	if info.SelfSigned || info.Issuer != "CN=Test ACME CA" {
		t.Fatalf("info: %+v", info)
	}
	if m.Due() {
		t.Fatal("fresh certificate due again")
	}
	if st := m.Status(); st.Err != "" || st.LastOK.IsZero() {
		t.Fatalf("status: %+v", st)
	}
	// the account is reused
	ca.mu.Lock()
	ca.csr, ca.valid = nil, false
	ca.mu.Unlock()
	if err := m.Obtain(context.Background(), core.SystemActor); err != nil || ca.accounts != 1 {
		t.Fatalf("renewal: %v, accounts %d", err, ca.accounts)
	}
}

func TestObtainErrors(t *testing.T) {
	c, _ := testutil.NewCore(t)
	tlsMgr, _ := tlscert.New(c, []string{"catherium.test"})
	m := New(c, tlsMgr, c.Log)
	if err := m.Obtain(context.Background(), core.SystemActor); err == nil {
		t.Fatal("disabled ACME obtained a certificate")
	}
	set := c.Settings()
	set.ACME = core.ACMESettings{Enabled: true, DirectoryURL: "http://insecure.test/dir"}
	if err := c.SaveSettings(core.SystemActor, set); err == nil {
		t.Fatal("http directory accepted")
	}
	if n, _ := dnsReverse(net.ParseIP("192.0.2.5")); n != "5.2.0.192.in-addr.arpa." {
		t.Fatal(n)
	}
}
