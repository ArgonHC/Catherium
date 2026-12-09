// Package keystore implements Catherium's key hierarchy:
//
//	unseal passphrase --Argon2id--> slot KEK --+
//	recovery key ------HKDF-------> slot KEK --+--unwrap--> master key (memory only)
//	systemd credential --HKDF-----> slot KEK --+                 |
//	                                                             v AES-256-GCM, AAD bound
//	                                        SSH private keys, system passwords, SNMP secrets
//
// The app key (a systemd credential) is separate: it protects data that is
// needed before unseal, such as TOTP secrets and the HTTPS key.
package keystore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

var magic = []byte("CTK1")

// ErrSealed is returned when key material is requested while sealed.
var ErrSealed = errors.New("Catherium is sealed: unseal it to use stored credentials")

// ErrDecrypt is returned for a wrong key or tampered ciphertext.
var ErrDecrypt = errors.New("keystore: decryption failed (wrong secret or tampered data)")

// Encrypt seals plaintext with a 256-bit key using AES-256-GCM and a random
// 96-bit nonce. The output is "CTK1" || nonce || ciphertext+tag.
func Encrypt(key, plaintext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte{}, magic...)
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, plaintext, aad), nil
}

// Decrypt reverses Encrypt.
func Decrypt(key, blob, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(blob) < len(magic)+gcm.NonceSize()+gcm.Overhead() || !bytes.Equal(blob[:len(magic)], magic) {
		return nil, errors.New("keystore: unknown envelope format")
	}
	nonce := blob[len(magic) : len(magic)+gcm.NonceSize()]
	pt, err := gcm.Open(nil, nonce, blob[len(magic)+gcm.NonceSize():], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("keystore: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// RandomKey returns 32 random bytes.
func RandomKey() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k
}

// RandomID returns a random 128-bit hex identifier.
func RandomID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// KDFParams describes an Argon2id key derivation.
type KDFParams struct {
	Alg     string `json:"alg"` // "argon2id"
	Time    uint32 `json:"t"`
	MemKiB  uint32 `json:"m"`
	Threads uint8  `json:"p"`
	Salt    []byte `json:"salt"`
}

// Slot parameters: unlocking is rare, so they are well above the minimum
// for interactive logins (OWASP: m=19 MiB, t=2).
const (
	SlotTime    = 3
	SlotMemKiB  = 128 * 1024
	SlotThreads = 2
)

// NewKDFParams returns fresh slot parameters with a random 16-byte salt.
func NewKDFParams() KDFParams {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic(err)
	}
	return KDFParams{Alg: "argon2id", Time: SlotTime, MemKiB: SlotMemKiB, Threads: SlotThreads, Salt: salt}
}

// Derive returns a 32-byte key from secret.
func (p KDFParams) Derive(secret string) ([]byte, error) {
	if p.Alg != "argon2id" {
		return nil, fmt.Errorf("keystore: unsupported KDF %q", p.Alg)
	}
	if p.Time < 1 || p.MemKiB < 19*1024 || p.Threads < 1 || len(p.Salt) < 16 {
		return nil, errors.New("keystore: KDF parameters too weak")
	}
	return argon2.IDKey([]byte(secret), p.Salt, p.Time, p.MemKiB, p.Threads, 32), nil
}

// Slot kinds.
const (
	SlotPassphrase = "passphrase"
	SlotRecovery   = "recovery"
	SlotCredential = "credential"
)

// Slot wraps the master key under one unlock secret.
type Slot struct {
	ID      string     `json:"id"`
	Kind    string     `json:"kind"`
	Label   string     `json:"label"`
	KDF     *KDFParams `json:"kdf,omitempty"`
	Wrapped []byte     `json:"wrapped"`
	MKID    string     `json:"mk_id"`
	Created time.Time  `json:"created"`
}

func slotAAD(mkID string) []byte { return []byte("catherium/mk/v1|" + mkID) }

func rawSlotKey(kind string, secret []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, secret, nil, "catherium/slot/"+kind+"/v1", 32)
}

// MinPassphraseLength is enforced for unseal passphrases.
const MinPassphraseLength = 16

// NewPassphraseSlot wraps mk under a passphrase.
func NewPassphraseSlot(mk []byte, mkID, label, passphrase string) (Slot, error) {
	if len([]rune(passphrase)) < MinPassphraseLength {
		return Slot{}, fmt.Errorf("the unseal passphrase must have at least %d characters", MinPassphraseLength)
	}
	p := NewKDFParams()
	kek, err := p.Derive(passphrase)
	if err != nil {
		return Slot{}, err
	}
	w, err := Encrypt(kek, mk, slotAAD(mkID))
	if err != nil {
		return Slot{}, err
	}
	return Slot{ID: RandomID()[:12], Kind: SlotPassphrase, Label: label, KDF: &p, Wrapped: w, MKID: mkID, Created: time.Now().UTC()}, nil
}

// NewRawSlot wraps mk under a high-entropy secret (recovery key or credential).
func NewRawSlot(mk []byte, mkID, kind, label string, secret []byte) (Slot, error) {
	if len(secret) < 32 {
		return Slot{}, errors.New("keystore: raw slot secret must be at least 32 bytes")
	}
	kek, err := rawSlotKey(kind, secret)
	if err != nil {
		return Slot{}, err
	}
	w, err := Encrypt(kek, mk, slotAAD(mkID))
	if err != nil {
		return Slot{}, err
	}
	return Slot{ID: RandomID()[:12], Kind: kind, Label: label, Wrapped: w, MKID: mkID, Created: time.Now().UTC()}, nil
}

// UnwrapPassphrase returns the master key if passphrase is correct.
func (s Slot) UnwrapPassphrase(passphrase string) ([]byte, error) {
	if s.Kind != SlotPassphrase || s.KDF == nil {
		return nil, errors.New("keystore: not a passphrase slot")
	}
	kek, err := s.KDF.Derive(passphrase)
	if err != nil {
		return nil, err
	}
	return Decrypt(kek, s.Wrapped, slotAAD(s.MKID))
}

// UnwrapRaw returns the master key for a recovery or credential slot.
func (s Slot) UnwrapRaw(secret []byte) ([]byte, error) {
	if s.Kind == SlotPassphrase {
		return nil, errors.New("keystore: not a raw slot")
	}
	kek, err := rawSlotKey(s.Kind, secret)
	if err != nil {
		return nil, err
	}
	return Decrypt(kek, s.Wrapped, slotAAD(s.MKID))
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// FormatRecoveryKey renders a 32-byte key as grouped base32 for printing.
func FormatRecoveryKey(k []byte) string {
	s := b32.EncodeToString(k)
	var parts []string
	for len(s) > 4 {
		parts = append(parts, s[:4])
		s = s[4:]
	}
	parts = append(parts, s)
	return strings.Join(parts, "-")
}

// ParseRecoveryKey reverses FormatRecoveryKey (case and separators ignored).
func ParseRecoveryKey(s string) ([]byte, error) {
	clean := strings.ToUpper(strings.NewReplacer("-", "", " ", "", "\n", "", "\r", "").Replace(s))
	k, err := b32.DecodeString(clean)
	if err != nil || len(k) != 32 {
		return nil, errors.New("malformed recovery key")
	}
	return k, nil
}

// Manager holds the unsealed master key in memory.
type Manager struct {
	mu   sync.RWMutex
	mk   []byte
	mkID string
	at   time.Time
}

// Unsealed reports whether the master key is loaded.
func (m *Manager) Unsealed() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mk != nil
}

// UnsealedAt returns when the store was unsealed.
func (m *Manager) UnsealedAt() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.at
}

// Load installs the master key.
func (m *Manager) Load(mk []byte, mkID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mk = append([]byte{}, mk...)
	m.mkID = mkID
	m.at = time.Now()
}

// Seal wipes the master key from memory (best effort: the Go runtime may
// hold copies until garbage collection).
func (m *Manager) Seal() {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.mk)
	m.mk = nil
}

// MKID returns the active master key id.
func (m *Manager) MKID() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mkID
}

// WithMK runs fn with the master key. It returns ErrSealed if sealed.
func (m *Manager) WithMK(fn func(mk []byte) error) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.mk == nil {
		return ErrSealed
	}
	return fn(m.mk)
}

// SealValue encrypts a secret under a purpose key derived from the master key.
// aad binds the ciphertext to its record (e.g. "system|<id>|password").
func (m *Manager) SealValue(purpose string, plaintext []byte, aad string) ([]byte, error) {
	var out []byte
	err := m.WithMK(func(mk []byte) error {
		var err error
		out, err = Encrypt(SubKey(mk, purpose), plaintext, []byte(aad))
		return err
	})
	return out, err
}

// OpenValue reverses SealValue.
func (m *Manager) OpenValue(purpose string, blob []byte, aad string) ([]byte, error) {
	var out []byte
	err := m.WithMK(func(mk []byte) error {
		var err error
		out, err = Decrypt(SubKey(mk, purpose), blob, []byte(aad))
		return err
	})
	return out, err
}

// SubKey derives a purpose-specific 32-byte key from a root secret.
func SubKey(root []byte, purpose string) []byte {
	k, err := hkdf.Key(sha256.New, root, nil, "catherium/"+purpose+"/v1", 32)
	if err != nil {
		panic(err)
	}
	return k
}
