package webauthn

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"sort"
	"strings"
	"testing"
)

// cborEnc is a tiny encoder for test fixtures.
func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	case n < 65536:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
	b := []byte{major<<5 | 26, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:], uint32(n))
	return b
}

func cborEnc(v any) []byte {
	switch x := v.(type) {
	case int:
		if x >= 0 {
			return cborHead(0, uint64(x))
		}
		return cborHead(1, uint64(-1-x))
	case []byte:
		return append(cborHead(2, uint64(len(x))), x...)
	case string:
		return append(cborHead(3, uint64(len(x))), x...)
	case map[any]any:
		keys := make([]any, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return string(cborEnc(keys[i])) < string(cborEnc(keys[j])) })
		out := cborHead(5, uint64(len(x)))
		for _, k := range keys {
			out = append(out, cborEnc(k)...)
			out = append(out, cborEnc(x[k])...)
		}
		return out
	}
	panic("unsupported")
}

type fakeAuth struct {
	alg   int
	sign  func(msg []byte) []byte
	cose  []byte
	id    []byte
	count uint32
}

func newFake(t *testing.T, alg int) *fakeAuth {
	t.Helper()
	f := &fakeAuth{alg: alg, id: make([]byte, 32)}
	rand.Read(f.id)
	switch alg {
	case AlgEdDSA:
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		f.cose = cborEnc(map[any]any{1: 1, 3: AlgEdDSA, -1: 6, -2: []byte(pub)})
		f.sign = func(m []byte) []byte { return ed25519.Sign(priv, m) }
	case AlgES256:
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		raw, _ := k.PublicKey.Bytes()
		f.cose = cborEnc(map[any]any{1: 2, 3: AlgES256, -1: 1, -2: raw[1:33], -3: raw[33:]})
		f.sign = func(m []byte) []byte {
			h := sha256.Sum256(m)
			s, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
			return s
		}
	case AlgRS256:
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		f.cose = cborEnc(map[any]any{1: 3, 3: AlgRS256, -1: k.N.Bytes(), -2: big.NewInt(int64(k.E)).Bytes()})
		f.sign = func(m []byte) []byte {
			h := sha256.Sum256(m)
			s, _ := rsa.SignPKCS1v15(rand.Reader, k, 5 /* crypto.SHA256 */, h[:])
			return s
		}
	}
	return f
}

func (f *fakeAuth) authData(rpID string, flags byte, attested bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	b := append([]byte(nil), h[:]...)
	b = append(b, flags)
	b = binary.BigEndian.AppendUint32(b, f.count)
	if attested {
		b = append(b, make([]byte, 16)...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(f.id)))
		b = append(b, f.id...)
		b = append(b, f.cose...)
	}
	return b
}

func clientJSON(typ string, ch []byte, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": B64.EncodeToString(ch), "origin": origin})
	return b
}

var rp = RP{ID: "cat.example", Origin: "https://cat.example:8443", Name: "Catherium"}

func TestRoundTrip(t *testing.T) {
	for _, alg := range []int{AlgEdDSA, AlgES256, AlgRS256} {
		f := newFake(t, alg)
		ch := NewChallenge()
		att := cborEnc(map[any]any{"fmt": "none", "attStmt": map[any]any{}, "authData": f.authData(rp.ID, flagUP|flagUV|flagAT|flagBE, true)})
		cred, err := VerifyRegistration(rp, ch, clientJSON("webauthn.create", ch, rp.Origin), att)
		if err != nil {
			t.Fatalf("alg %d: register: %v", alg, err)
		}
		if cred.Alg != alg || string(cred.ID) != string(f.id) || !cred.Backup {
			t.Fatalf("alg %d: credential %+v", alg, cred)
		}

		ch = NewChallenge()
		f.count = 5
		ad := f.authData(rp.ID, flagUP|flagUV, false)
		cd := clientJSON("webauthn.get", ch, rp.Origin)
		h := sha256.Sum256(cd)
		sig := f.sign(append(append([]byte(nil), ad...), h[:]...))
		n, err := VerifyAssertion(rp, ch, cred, cd, ad, sig)
		if err != nil || n != 5 {
			t.Fatalf("alg %d: assert: %v %d", alg, err, n)
		}
		cred.SignCount = n
		// replayed counter
		if _, err := VerifyAssertion(rp, ch, cred, cd, ad, sig); !errors.Is(err, ErrCloned) {
			t.Fatalf("alg %d: replay accepted: %v", alg, err)
		}
		cred.SignCount = 0
		// tampered signature
		sig[len(sig)-1] ^= 1
		if _, err := VerifyAssertion(rp, ch, cred, cd, ad, sig); err == nil {
			t.Fatalf("alg %d: bad signature accepted", alg)
		}
	}
}

func TestRejects(t *testing.T) {
	f := newFake(t, AlgEdDSA)
	ch := NewChallenge()
	good := f.authData(rp.ID, flagUP|flagUV|flagAT, true)
	att := func(ad []byte) []byte {
		return cborEnc(map[any]any{"fmt": "none", "attStmt": map[any]any{}, "authData": ad})
	}
	cases := map[string]struct {
		cd, att []byte
		want    string
	}{
		"challenge": {clientJSON("webauthn.create", NewChallenge(), rp.Origin), att(good), "challenge"},
		"origin":    {clientJSON("webauthn.create", ch, "https://evil.example"), att(good), "origin"},
		"type":      {clientJSON("webauthn.get", ch, rp.Origin), att(good), "type"},
		"rpid":      {clientJSON("webauthn.create", ch, rp.Origin), att(f.authData("evil.example", flagUP|flagUV|flagAT, true)), "another site"},
		"uv":        {clientJSON("webauthn.create", ch, rp.Origin), att(f.authData(rp.ID, flagUP|flagAT, true)), "verify the user"},
		"trailing":  {clientJSON("webauthn.create", ch, rp.Origin), att(append(good, 0)), "trailing"},
		"garbage":   {clientJSON("webauthn.create", ch, rp.Origin), []byte{0xbf, 0xff}, "attestation"},
	}
	for name, c := range cases {
		_, err := VerifyRegistration(rp, ch, c.cd, c.att)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
}

func FuzzCBOR(f *testing.F) {
	f.Add(cborEnc(map[any]any{1: 2, "a": []byte{1}}))
	f.Fuzz(func(t *testing.T, b []byte) { decodeCBOR(b) })
}

func FuzzAuthData(f *testing.F) {
	f.Add(make([]byte, 37))
	f.Fuzz(func(t *testing.T, b []byte) { parseAuthData(b, false); parseCOSE(b) })
}
