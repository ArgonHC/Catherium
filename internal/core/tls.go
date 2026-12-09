package core

import (
	"encoding/json"
	"errors"

	"github.com/ArgonHC/Catherium/internal/store"
)

// ServiceTLS is Catherium's own HTTPS certificate.
type ServiceTLS struct {
	ChainPEM   string `json:"chain_pem"` // leaf first
	KeyEnc     []byte `json:"key_enc"`   // PEM private key, encrypted with the app key
	SelfSigned bool   `json:"self_signed"`
}

// ServiceTLS returns the stored certificate (ErrNotFound if none).
func (c *Core) ServiceTLS() (ServiceTLS, []byte, error) {
	var t ServiceTLS
	b, err := c.getMeta(metaTLS)
	if err != nil {
		return t, nil, err
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return t, nil, err
	}
	key, err := c.OpenApp("service-tls", t.KeyEnc, "catherium/service-tls")
	if err != nil {
		return t, nil, errors.New("the HTTPS key cannot be decrypted (wrong app key?)")
	}
	return t, key, nil
}

// SaveServiceTLS stores a certificate chain and its PEM key.
func (c *Core) SaveServiceTLS(actor Actor, chainPEM string, keyPEM []byte, selfSigned bool, detail string) error {
	enc, err := c.SealApp("service-tls", keyPEM, "catherium/service-tls")
	if err == nil {
		b, _ := json.Marshal(ServiceTLS{ChainPEM: chainPEM, KeyEnc: enc, SelfSigned: selfSigned})
		err = setMeta(c.DB, metaTLS, b)
	}
	c.Audit(actor, "tls.save", "", detail, err)
	return err
}

// HasServiceTLS reports whether a certificate is stored.
func (c *Core) HasServiceTLS() bool {
	_, err := c.getMeta(metaTLS)
	return !errors.Is(err, store.ErrNotFound) && err == nil
}
