// Package webauthntest provides a software passkey (Ed25519) for tests.
package webauthntest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
)

var b64 = base64.RawURLEncoding

// Authenticator is a software passkey with user verification.
type Authenticator struct {
	ID     []byte
	UserID []byte
	Count  uint32
	priv   ed25519.PrivateKey
}

// New creates an authenticator with a random credential.
func New() *Authenticator {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	id := make([]byte, 16)
	rand.Read(id)
	return &Authenticator{ID: id, priv: priv}
}

func head(major byte, n int) []byte {
	if n < 24 {
		return []byte{major<<5 | byte(n)}
	}
	if n < 256 {
		return []byte{major<<5 | 24, byte(n)}
	}
	return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
}

func bstr(b []byte) []byte { return append(head(2, len(b)), b...) }
func tstr(s string) []byte { return append(head(3, len(s)), s...) }

func (a *Authenticator) cose() []byte {
	pub := a.priv.Public().(ed25519.PublicKey)
	// {1: 1, 3: -8, -1: 6, -2: pub}
	out := []byte{0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21}
	return append(out, bstr(pub)...)
}

func (a *Authenticator) authData(rpID string, attested bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	b := append([]byte(nil), h[:]...)
	flags := byte(0x01 | 0x04)
	if attested {
		flags |= 0x40
	}
	b = append(b, flags)
	b = binary.BigEndian.AppendUint32(b, a.Count)
	if attested {
		b = append(b, make([]byte, 16)...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(a.ID)))
		b = append(b, a.ID...)
		b = append(b, a.cose()...)
	}
	return b
}

func clientData(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]string{"type": typ, "challenge": challenge, "origin": origin})
	return b
}

// Create answers navigator.credentials.create: it returns the base64url
// clientDataJSON and attestationObject. challenge is base64url.
func (a *Authenticator) Create(rpID, origin, challenge string, userID []byte) (clientDataJSON, attestationObject string) {
	a.UserID = userID
	cd := clientData("webauthn.create", challenge, origin)
	att := append([]byte{0xa3}, tstr("fmt")...)
	att = append(att, tstr("none")...)
	att = append(att, tstr("attStmt")...)
	att = append(att, 0xa0)
	att = append(att, tstr("authData")...)
	att = append(att, bstr(a.authData(rpID, true))...)
	return b64.EncodeToString(cd), b64.EncodeToString(att)
}

// Get answers navigator.credentials.get with base64url fields.
func (a *Authenticator) Get(rpID, origin, challenge string) map[string]string {
	a.Count++
	cd := clientData("webauthn.get", challenge, origin)
	ad := a.authData(rpID, false)
	h := sha256.Sum256(cd)
	sig := ed25519.Sign(a.priv, append(append([]byte(nil), ad...), h[:]...))
	return map[string]string{
		"id": b64.EncodeToString(a.ID), "clientDataJSON": b64.EncodeToString(cd),
		"authenticatorData": b64.EncodeToString(ad), "signature": b64.EncodeToString(sig),
		"userHandle": b64.EncodeToString(a.UserID),
	}
}
