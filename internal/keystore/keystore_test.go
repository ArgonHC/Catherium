package keystore

import (
	"bytes"
	"testing"
)

func TestEnvelope(t *testing.T) {
	k := RandomKey()
	ct, err := Encrypt(k, []byte("secret"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := Decrypt(k, ct, []byte("aad")); err != nil || string(pt) != "secret" {
		t.Fatal("round trip failed")
	}
	if _, err := Decrypt(k, ct, []byte("other")); err == nil {
		t.Fatal("wrong AAD accepted")
	}
	ct[len(ct)-1] ^= 1
	if _, err := Decrypt(k, ct, []byte("aad")); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}

func TestSlots(t *testing.T) {
	mk := RandomKey()
	if _, err := NewPassphraseSlot(mk, "id", "p", "too short"); err == nil {
		t.Fatal("short passphrase accepted")
	}
	s, err := NewPassphraseSlot(mk, "id", "p", "a sufficiently long passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.UnwrapPassphrase("a sufficiently long passphrase"); err != nil || !bytes.Equal(got, mk) {
		t.Fatal("passphrase slot")
	}
	if _, err := s.UnwrapPassphrase("a sufficiently long passphrasE"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	rk := RandomKey()
	r, _ := NewRawSlot(mk, "id", SlotRecovery, "r", rk)
	parsed, err := ParseRecoveryKey(FormatRecoveryKey(rk))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := r.UnwrapRaw(parsed); err != nil || !bytes.Equal(got, mk) {
		t.Fatal("recovery slot")
	}
}

func TestManager(t *testing.T) {
	var m Manager
	if _, err := m.SealValue("x", []byte("v"), "a"); err != ErrSealed {
		t.Fatal("sealed manager must refuse")
	}
	m.Load(RandomKey(), "id")
	blob, err := m.SealValue("x", []byte("v"), "a")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := m.OpenValue("x", blob, "a"); err != nil || string(v) != "v" {
		t.Fatal("open")
	}
	if _, err := m.OpenValue("y", blob, "a"); err == nil {
		t.Fatal("other purpose key accepted")
	}
	m.Seal()
	if m.Unsealed() {
		t.Fatal("still unsealed")
	}
}
