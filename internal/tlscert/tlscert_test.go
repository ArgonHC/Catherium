package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/testutil"
)

// issue creates a CA and a leaf for names, like a local CA (Iridium) would.
func issue(t *testing.T, names []string, eku []x509.ExtKeyUsage) (leafPEM, keyPEM, caPEM []byte) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour * 24 * 365),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lt := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		ExtKeyUsage: eku, KeyUsage: x509.KeyUsageDigitalSignature}
	der, _ := x509.CreateCertificate(rand.Reader, lt, ca, &k.PublicKey, caKey)
	kd, _ := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}

func TestBootstrapAndImport(t *testing.T) {
	c, _ := testutil.NewCore(t)
	m, err := New(c, []string{"catherium.lab"})
	if err != nil {
		t.Fatal(err)
	}
	if !m.Info().SelfSigned || m.Info().DNSNames[0] != "catherium.lab" {
		t.Fatalf("bootstrap %+v", m.Info())
	}
	a := core.SystemActor
	leaf, key, ca := issue(t, []string{"catherium.lab"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	info, err := m.Import(a, leaf, key, ca)
	if err != nil {
		t.Fatal(err)
	}
	if info.SelfSigned || info.Issuer != "CN=Test CA" || info.ChainLength != 2 {
		t.Fatalf("imported %+v", info)
	}
	// Reload from the database (restart).
	m2, err := New(c, []string{"catherium.lab"})
	if err != nil || m2.Info().Fingerprint != info.Fingerprint {
		t.Fatal("certificate not persisted")
	}

	wrongName, wkey, _ := issue(t, []string{"other.lab"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	if _, err := m.Import(a, wrongName, wkey, nil); err == nil || !strings.Contains(err.Error(), "does not cover") {
		t.Fatalf("wrong name accepted: %v", err)
	}
	client, ckey, _ := issue(t, []string{"catherium.lab"}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if _, err := m.Import(a, client, ckey, nil); err == nil {
		t.Fatal("client certificate accepted")
	}
	if _, err := m.Import(a, leaf, wkey, nil); err == nil {
		t.Fatal("mismatched key accepted")
	}
}
