package core

import (
	"encoding/json"
	"errors"

	"github.com/ArgonHC/Catherium/internal/store"
)

const (
	metaACMEAccount = "acme_account"
	metaACMEEAB     = "acme_eab"
)

// ACMEAccount is the stored ACME account (key encrypted with the app key,
// so renewals work while Catherium is sealed).
type ACMEAccount struct {
	Directory   string `json:"directory"`
	URL         string `json:"url"`
	Key         []byte `json:"key"`         // PKCS#8 DER, decrypted
	Fingerprint string `json:"fingerprint"` // of the last certificate obtained
}

type acmeAccountBlob struct {
	Directory   string `json:"directory"`
	URL         string `json:"url"`
	Key         []byte `json:"key"` // sealed
	Fingerprint string `json:"fingerprint"`
}

// LoadACMEAccount returns the stored account, or store.ErrNotFound.
func (c *Core) LoadACMEAccount() (ACMEAccount, error) {
	b, err := c.getMeta(metaACMEAccount)
	if err != nil {
		return ACMEAccount{}, err
	}
	var blob acmeAccountBlob
	if err := json.Unmarshal(b, &blob); err != nil {
		return ACMEAccount{}, err
	}
	key, err := c.OpenApp("acme", blob.Key, "acme-account")
	if err != nil {
		return ACMEAccount{}, errors.New("cannot decrypt the ACME account key")
	}
	return ACMEAccount{Directory: blob.Directory, URL: blob.URL, Key: key, Fingerprint: blob.Fingerprint}, nil
}

// SaveACMEAccount stores the account.
func (c *Core) SaveACMEAccount(a ACMEAccount) error {
	sealed, err := c.SealApp("acme", a.Key, "acme-account")
	if err != nil {
		return err
	}
	b, _ := json.Marshal(acmeAccountBlob{Directory: a.Directory, URL: a.URL, Key: sealed, Fingerprint: a.Fingerprint})
	return setMeta(c.DB, metaACMEAccount, b)
}

// ACMEEABKey returns the stored external account binding HMAC key.
func (c *Core) ACMEEABKey() ([]byte, error) {
	b, err := c.getMeta(metaACMEEAB)
	if errors.Is(err, store.ErrNotFound) || len(b) == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return c.OpenApp("acme", b, "acme-eab")
}

// SetACMEEABKey stores (or with nil removes) the EAB HMAC key.
func (c *Core) SetACMEEABKey(actor Actor, key []byte) error {
	var err error
	if key == nil {
		_, err = c.DB.Exec(`DELETE FROM meta WHERE key = ?`, metaACMEEAB)
	} else {
		var b []byte
		if b, err = c.SealApp("acme", key, "acme-eab"); err == nil {
			err = setMeta(c.DB, metaACMEEAB, b)
		}
	}
	c.Audit(actor, "acme.eab", "", map[bool]string{true: "removed", false: "set"}[key == nil], err)
	return err
}
