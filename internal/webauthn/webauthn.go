// Package webauthn implements the server side of WebAuthn (passkeys) for
// Catherium: registration without attestation verification ("none") and
// authentication with user verification, for Ed25519, ECDSA P-256 and
// RSA keys. It has no dependencies beyond the standard library.
package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// RP is the relying party: Catherium at its base URL.
type RP struct {
	ID     string // host name, e.g. catherium.example.internal
	Origin string // https://catherium.example.internal:8443
	Name   string
}

// COSE algorithms.
const (
	AlgEdDSA = -8
	AlgES256 = -7
	AlgRS256 = -257
)

// B64 is the unpadded base64url encoding used by WebAuthn.
var B64 = base64.RawURLEncoding

// NewChallenge returns 32 random bytes.
func NewChallenge() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

type param struct {
	Type string `json:"type"`
	Alg  int    `json:"alg"`
}

type descriptor struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// CreationOptions returns the options for navigator.credentials.create
// (binary values base64url-encoded; the browser script decodes them).
func CreationOptions(rp RP, userID, userName string, challenge []byte, exclude []string) map[string]any {
	ex := []descriptor{}
	for _, id := range exclude {
		ex = append(ex, descriptor{"public-key", id})
	}
	return map[string]any{
		"challenge":          B64.EncodeToString(challenge),
		"rp":                 map[string]string{"id": rp.ID, "name": rp.Name},
		"user":               map[string]string{"id": B64.EncodeToString([]byte(userID)), "name": userName, "displayName": userName},
		"pubKeyCredParams":   []param{{"public-key", AlgEdDSA}, {"public-key", AlgES256}, {"public-key", AlgRS256}},
		"timeout":            120000,
		"attestation":        "none",
		"excludeCredentials": ex,
		"authenticatorSelection": map[string]any{
			"residentKey": "required", "requireResidentKey": true, "userVerification": "required",
		},
	}
}

// RequestOptions returns the options for navigator.credentials.get. An
// empty allow list lets the user pick any passkey for this site.
func RequestOptions(rp RP, challenge []byte, allow []string) map[string]any {
	al := []descriptor{}
	for _, id := range allow {
		al = append(al, descriptor{"public-key", id})
	}
	return map[string]any{
		"challenge": B64.EncodeToString(challenge), "rpId": rp.ID, "timeout": 120000,
		"userVerification": "required", "allowCredentials": al,
	}
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func checkClientData(raw []byte, typ string, rp RP, challenge []byte) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return errors.New("invalid client data")
	}
	if cd.Type != typ {
		return fmt.Errorf("unexpected client data type %q", cd.Type)
	}
	got, err := B64.DecodeString(cd.Challenge)
	if err != nil || len(challenge) == 0 || subtle.ConstantTimeCompare(got, challenge) != 1 {
		return errors.New("the challenge does not match (expired or reused): try again")
	}
	if cd.Origin != rp.Origin {
		return fmt.Errorf("wrong origin %q: open Catherium at %s", cd.Origin, rp.Origin)
	}
	if cd.CrossOrigin {
		return errors.New("cross-origin requests are not allowed")
	}
	return nil
}

// Authenticator data flags.
const (
	flagUP = 0x01
	flagUV = 0x04
	flagBE = 0x08
	flagAT = 0x40
	flagED = 0x80
)

type authData struct {
	rpIDHash  []byte
	flags     byte
	signCount uint32
	aaguid    []byte
	credID    []byte
	pubKey    []byte // COSE, raw CBOR
}

func parseAuthData(b []byte, wantCred bool) (authData, error) {
	var a authData
	if len(b) < 37 {
		return a, errors.New("authenticator data too short")
	}
	a.rpIDHash, a.flags, a.signCount = b[:32], b[32], binary.BigEndian.Uint32(b[33:37])
	rest := b[37:]
	if a.flags&flagAT != 0 {
		if len(rest) < 18 {
			return a, errors.New("attested credential data too short")
		}
		a.aaguid = rest[:16]
		n := int(binary.BigEndian.Uint16(rest[16:18]))
		if n < 16 || n > 1023 || len(rest) < 18+n {
			return a, errors.New("invalid credential ID")
		}
		a.credID = rest[18 : 18+n]
		_, used, err := decodeCBOR(rest[18+n:])
		if err != nil {
			return a, fmt.Errorf("public key: %w", err)
		}
		a.pubKey = rest[18+n : 18+n+used]
		rest = rest[18+n+used:]
	} else if wantCred {
		return a, errors.New("no credential in the authenticator data")
	}
	if a.flags&flagED != 0 {
		if _, used, err := decodeCBOR(rest); err != nil {
			return a, err
		} else {
			rest = rest[used:]
		}
	}
	if len(rest) != 0 {
		return a, errors.New("trailing bytes in the authenticator data")
	}
	return a, nil
}

func (a authData) check(rp RP) error {
	h := sha256.Sum256([]byte(rp.ID))
	if !bytes.Equal(a.rpIDHash, h[:]) {
		return errors.New("the passkey belongs to another site")
	}
	if a.flags&flagUP == 0 {
		return errors.New("user presence was not confirmed")
	}
	if a.flags&flagUV == 0 {
		return errors.New("the authenticator did not verify the user (PIN or biometrics required)")
	}
	return nil
}

// Credential is a registered passkey.
type Credential struct {
	ID        []byte
	PublicKey []byte // COSE key
	Alg       int
	SignCount uint32
	AAGUID    string
	Backup    bool // synced passkey (backup eligible)
}

// VerifyRegistration checks the response of navigator.credentials.create.
// Attestation statements are not verified (attestation "none"): Catherium
// does not restrict authenticator models.
func VerifyRegistration(rp RP, challenge, clientDataJSON, attestationObject []byte) (Credential, error) {
	var c Credential
	if err := checkClientData(clientDataJSON, "webauthn.create", rp, challenge); err != nil {
		return c, err
	}
	v, used, err := decodeCBOR(attestationObject)
	if err != nil || used != len(attestationObject) {
		return c, errors.New("invalid attestation object")
	}
	m, _ := v.(map[any]any)
	ad, ok := m["authData"].([]byte)
	if !ok {
		return c, errors.New("attestation object without authenticator data")
	}
	a, err := parseAuthData(ad, true)
	if err != nil {
		return c, err
	}
	if err := a.check(rp); err != nil {
		return c, err
	}
	key, alg, err := parseCOSE(a.pubKey)
	if err != nil {
		return c, err
	}
	_ = key
	return Credential{ID: a.credID, PublicKey: a.pubKey, Alg: alg, SignCount: a.signCount, AAGUID: hex.EncodeToString(a.aaguid), Backup: a.flags&flagBE != 0}, nil
}

// ErrCloned is returned when the signature counter went backwards.
var ErrCloned = errors.New("the passkey's signature counter went backwards: it may have been cloned")

// VerifyAssertion checks the response of navigator.credentials.get for the
// stored credential and returns the new signature counter.
func VerifyAssertion(rp RP, challenge []byte, cred Credential, clientDataJSON, authenticatorData, signature []byte) (uint32, error) {
	if err := checkClientData(clientDataJSON, "webauthn.get", rp, challenge); err != nil {
		return 0, err
	}
	a, err := parseAuthData(authenticatorData, false)
	if err != nil {
		return 0, err
	}
	if err := a.check(rp); err != nil {
		return 0, err
	}
	key, alg, err := parseCOSE(cred.PublicKey)
	if err != nil {
		return 0, err
	}
	h := sha256.Sum256(clientDataJSON)
	msg := append(append([]byte(nil), authenticatorData...), h[:]...)
	if err := verify(key, alg, msg, signature); err != nil {
		return 0, err
	}
	if a.signCount != 0 || cred.SignCount != 0 {
		if a.signCount <= cred.SignCount {
			return 0, ErrCloned
		}
	}
	return a.signCount, nil
}

func verify(key crypto.PublicKey, alg int, msg, sig []byte) error {
	bad := errors.New("invalid passkey signature")
	switch k := key.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(k, msg, sig) {
			return bad
		}
	case *ecdsa.PublicKey:
		h := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(k, h[:], sig) {
			return bad
		}
	case *rsa.PublicKey:
		h := sha256.Sum256(msg)
		if rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig) != nil {
			return bad
		}
	default:
		return errors.New("unsupported key")
	}
	return nil
}

func parseCOSE(b []byte) (crypto.PublicKey, int, error) {
	v, used, err := decodeCBOR(b)
	if err != nil || used != len(b) {
		return nil, 0, errors.New("invalid COSE key")
	}
	m, ok := v.(map[any]any)
	if !ok {
		return nil, 0, errors.New("invalid COSE key")
	}
	geti := func(k int64) int64 { x, _ := m[k].(int64); return x }
	getb := func(k int64) []byte { x, _ := m[k].([]byte); return x }
	kty, alg := geti(1), int(geti(3))
	switch {
	case kty == 1 && alg == AlgEdDSA && geti(-1) == 6:
		x := getb(-2)
		if len(x) != ed25519.PublicKeySize {
			return nil, 0, errors.New("invalid Ed25519 key")
		}
		return ed25519.PublicKey(x), alg, nil
	case kty == 2 && alg == AlgES256 && geti(-1) == 1:
		x, y := getb(-2), getb(-3)
		if len(x) != 32 || len(y) != 32 {
			return nil, 0, errors.New("invalid P-256 key")
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil, 0, errors.New("invalid P-256 key")
		}
		return pub, alg, nil
	case kty == 3 && alg == AlgRS256:
		n, e := getb(-1), getb(-2)
		if len(n) < 256 || len(e) == 0 || len(e) > 4 {
			return nil, 0, errors.New("invalid RSA key (at least 2048 bits)")
		}
		ev := 0
		for _, c := range e {
			ev = ev<<8 | int(c)
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: ev}, alg, nil
	}
	return nil, 0, fmt.Errorf("unsupported passkey algorithm (kty %d, alg %d)", kty, alg)
}
