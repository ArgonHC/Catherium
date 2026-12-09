// Package core holds Catherium's state and rules: setup, sealing, users,
// managed systems, settings and the audit log. Web handlers and the CLI call
// into core; they never touch the database directly.
package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ArgonHC/Catherium/internal/auth"
	"github.com/ArgonHC/Catherium/internal/keystore"
	"github.com/ArgonHC/Catherium/internal/store"
)

// Core is the application state.
type Core struct {
	DB     *store.DB
	Keys   *keystore.Manager
	Log    *slog.Logger
	appKey []byte

	auditMu sync.Mutex

	// OnUnseal and OnSeal are called after the state changed.
	OnUnseal func()
	OnSeal   func()
}

// Actor identifies who performs an action (for the audit log).
type Actor struct {
	Name string
	IP   string
}

// System actor for scheduled work.
var SystemActor = Actor{Name: "system", IP: "-"}

// New creates a Core. appKey must be 32 bytes.
func New(db *store.DB, appKey []byte, log *slog.Logger) (*Core, error) {
	if len(appKey) != 32 {
		return nil, errors.New("the app key must be 32 bytes")
	}
	return &Core{DB: db, Keys: &keystore.Manager{}, Log: log, appKey: appKey}, nil
}

// meta keys
const (
	metaSetup       = "setup_complete"
	metaMKID        = "mk_id"
	metaAppKeyCheck = "app_key_check"
	metaAppKeyWrap  = "app_key_wrapped"
	metaSSHPub      = "ssh_public_key"
	metaSSHPriv     = "ssh_private_key"
	metaSettings    = "settings"
	metaTLS         = "service_tls"
)

func (c *Core) getMeta(key string) ([]byte, error) {
	var v []byte
	err := c.DB.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	return v, store.NotFound(err)
}

func setMeta(tx interface {
	Exec(string, ...any) (sql.Result, error)
}, key string, value []byte) error {
	_, err := tx.Exec(`INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// IsSetup reports whether 'catherium setup' has completed.
func (c *Core) IsSetup() bool {
	v, err := c.getMeta(metaSetup)
	return err == nil && string(v) == "1"
}

// CheckAppKey verifies that the configured app key belongs to this database.
func (c *Core) CheckAppKey() error {
	blob, err := c.getMeta(metaAppKeyCheck)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := keystore.Decrypt(keystore.SubKey(c.appKey, "check"), blob, []byte("catherium/app-key-check")); err != nil {
		return errors.New("the app key does not match this database (wrong credential file?); see 'catherium recover-app-key'")
	}
	return nil
}

// SealApp encrypts data with a key derived from the app key (data needed
// before unseal: TOTP secrets, the HTTPS key, the audit MAC).
func (c *Core) SealApp(purpose string, plaintext []byte, aad string) ([]byte, error) {
	return keystore.Encrypt(keystore.SubKey(c.appKey, purpose), plaintext, []byte(aad))
}

// OpenApp reverses SealApp.
func (c *Core) OpenApp(purpose string, blob []byte, aad string) ([]byte, error) {
	return keystore.Decrypt(keystore.SubKey(c.appKey, purpose), blob, []byte(aad))
}

// SetupParams are the inputs of the first-time setup.
type SetupParams struct {
	AdminUsername string
	AdminPassword string
	Passphrase    string
}

// Setup initialises an empty database: master key with passphrase and
// recovery slots, the first user and Catherium's SSH key pair. It returns
// the formatted recovery key, which is shown once.
func (c *Core) Setup(p SetupParams) (string, error) {
	if c.IsSetup() {
		return "", errors.New("Catherium is already set up")
	}
	if err := ValidateUsername(p.AdminUsername); err != nil {
		return "", err
	}
	if err := auth.CheckPasswordPolicy(p.AdminPassword, p.AdminUsername); err != nil {
		return "", err
	}
	if p.Passphrase == p.AdminPassword {
		return "", errors.New("the unseal passphrase must differ from the admin password")
	}
	mk := keystore.RandomKey()
	defer clear(mk)
	mkID := keystore.RandomID()[:16]
	ps, err := keystore.NewPassphraseSlot(mk, mkID, "unseal passphrase", p.Passphrase)
	if err != nil {
		return "", err
	}
	rk := keystore.RandomKey()
	rs, err := keystore.NewRawSlot(mk, mkID, keystore.SlotRecovery, "recovery key", rk)
	if err != nil {
		return "", err
	}
	pwHash, err := auth.HashPassword(p.AdminPassword)
	if err != nil {
		return "", err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	privEnc, err := keystore.Encrypt(keystore.SubKey(mk, "ssh-identity"), priv, []byte("catherium/ssh-identity"))
	if err != nil {
		return "", err
	}
	check, err := c.SealApp("check", []byte("ok"), "catherium/app-key-check")
	if err != nil {
		return "", err
	}
	appWrap, err := keystore.Encrypt(keystore.SubKey(mk, "app-key-backup"), c.appKey, []byte("catherium/app-key-backup"))
	if err != nil {
		return "", err
	}
	now := time.Now().Unix()
	err = c.DB.Tx(func(tx *sql.Tx) error {
		for _, s := range []keystore.Slot{ps, rs} {
			b, _ := json.Marshal(s)
			if _, err := tx.Exec(`INSERT INTO keyslots(id, kind, label, data, created) VALUES(?,?,?,?,?)`, s.ID, s.Kind, s.Label, string(b), now); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`INSERT INTO users(id, username, password_hash, created) VALUES(?,?,?,?)`,
			keystore.RandomID(), p.AdminUsername, pwHash, now); err != nil {
			return err
		}
		set, _ := json.Marshal(DefaultSettings())
		for k, v := range map[string][]byte{
			metaMKID: []byte(mkID), metaAppKeyCheck: check, metaAppKeyWrap: appWrap,
			metaSSHPub: ssh.MarshalAuthorizedKey(sshPub), metaSSHPriv: privEnc, metaSettings: set, metaSetup: []byte("1"),
		} {
			if err := setMeta(tx, k, v); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	c.Audit(Actor{Name: "setup", IP: "-"}, "setup", "", fmt.Sprintf("first user %q", p.AdminUsername), nil)
	return keystore.FormatRecoveryKey(rk), nil
}

// RecoverAppKey returns the app key stored under the master key, unlocked
// with the unseal passphrase or the recovery key.
func RecoverAppKey(db *store.DB, secret string) ([]byte, error) {
	mk, _, err := unlock(db, secret, nil)
	if err != nil {
		return nil, err
	}
	defer clear(mk)
	var blob []byte
	if err := db.QueryRow(`SELECT value FROM meta WHERE key = ?`, metaAppKeyWrap).Scan(&blob); err != nil {
		return nil, store.NotFound(err)
	}
	return keystore.Decrypt(keystore.SubKey(mk, "app-key-backup"), blob, []byte("catherium/app-key-backup"))
}

func slots(db *store.DB) ([]keystore.Slot, error) {
	rows, err := db.Query(`SELECT data FROM keyslots ORDER BY created`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []keystore.Slot
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		var s keystore.Slot
		if err := json.Unmarshal([]byte(d), &s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// unlock tries the secret against every matching slot: a passphrase against
// passphrase slots, a recovery key against the recovery slot and raw bytes
// (credential) against credential slots.
func unlock(db *store.DB, secret string, credential []byte) ([]byte, string, error) {
	ss, err := slots(db)
	if err != nil {
		return nil, "", err
	}
	var rk []byte
	if secret != "" {
		rk, _ = keystore.ParseRecoveryKey(secret)
	}
	for _, s := range ss {
		var mk []byte
		var err error
		switch {
		case credential != nil && s.Kind == keystore.SlotCredential:
			mk, err = s.UnwrapRaw(credential)
		case secret != "" && s.Kind == keystore.SlotPassphrase:
			mk, err = s.UnwrapPassphrase(secret)
		case rk != nil && s.Kind == keystore.SlotRecovery:
			mk, err = s.UnwrapRaw(rk)
		default:
			continue
		}
		if err == nil {
			return mk, s.MKID, nil
		}
	}
	return nil, "", errors.New("wrong passphrase or recovery key")
}

// Unseal loads the master key with the passphrase or the recovery key.
func (c *Core) Unseal(actor Actor, secret string) error {
	if c.Keys.Unsealed() {
		return nil
	}
	mk, mkID, err := unlock(c.DB, secret, nil)
	if err != nil {
		c.Audit(actor, "unseal", "", "", err)
		return err
	}
	c.Keys.Load(mk, mkID)
	clear(mk)
	c.Audit(actor, "unseal", "", "", nil)
	if c.OnUnseal != nil {
		go c.OnUnseal()
	}
	return nil
}

// UnsealWithCredential loads the master key with a systemd credential.
func (c *Core) UnsealWithCredential(cred []byte) error {
	mk, mkID, err := unlock(c.DB, "", cred)
	if err != nil {
		return err
	}
	c.Keys.Load(mk, mkID)
	clear(mk)
	c.Audit(Actor{Name: "auto-unseal", IP: "-"}, "unseal", "", "systemd credential", nil)
	if c.OnUnseal != nil {
		go c.OnUnseal()
	}
	return nil
}

// Seal drops the master key from memory.
func (c *Core) Seal(actor Actor) {
	c.Keys.Seal()
	c.Audit(actor, "seal", "", "", nil)
	if c.OnSeal != nil {
		c.OnSeal()
	}
}

// ChangePassphrase replaces the passphrase slot after verifying the old one.
func (c *Core) ChangePassphrase(actor Actor, old, newPass string) error {
	mk, mkID, err := unlock(c.DB, old, nil)
	if err != nil {
		c.Audit(actor, "passphrase.change", "", "", err)
		return errors.New("the current passphrase is wrong")
	}
	defer clear(mk)
	ns, err := keystore.NewPassphraseSlot(mk, mkID, "unseal passphrase", newPass)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(ns)
	err = c.DB.Tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM keyslots WHERE kind = ?`, keystore.SlotPassphrase); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO keyslots(id, kind, label, data, created) VALUES(?,?,?,?,?)`, ns.ID, ns.Kind, ns.Label, string(b), time.Now().Unix())
		return err
	})
	c.Audit(actor, "passphrase.change", "", "", err)
	return err
}

// AddCredentialSlot creates an auto-unseal slot for a random secret, which
// the caller stores as an encrypted systemd credential.
func (c *Core) AddCredentialSlot(actor Actor, secret string, cred []byte, label string) error {
	mk, mkID, err := unlock(c.DB, secret, nil)
	if err != nil {
		return err
	}
	defer clear(mk)
	s, err := keystore.NewRawSlot(mk, mkID, keystore.SlotCredential, label, cred)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(s)
	_, err = c.DB.Exec(`INSERT INTO keyslots(id, kind, label, data, created) VALUES(?,?,?,?,?)`, s.ID, s.Kind, s.Label, string(b), time.Now().Unix())
	c.Audit(actor, "keyslot.add", s.ID, label, err)
	return err
}

// SSHPublicKey returns Catherium's own public key in authorized_keys format.
func (c *Core) SSHPublicKey() string {
	b, err := c.getMeta(metaSSHPub)
	if err != nil {
		return ""
	}
	return string(b)
}

// SSHSigner returns Catherium's own SSH identity. It requires the unsealed
// master key.
func (c *Core) SSHSigner() (ssh.Signer, error) {
	blob, err := c.getMeta(metaSSHPriv)
	if err != nil {
		return nil, err
	}
	var signer ssh.Signer
	err = c.Keys.WithMK(func(mk []byte) error {
		priv, err := keystore.Decrypt(keystore.SubKey(mk, "ssh-identity"), blob, []byte("catherium/ssh-identity"))
		if err != nil {
			return err
		}
		signer, err = ssh.NewSignerFromKey(ed25519.PrivateKey(priv))
		return err
	})
	return signer, err
}
