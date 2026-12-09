package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
)

// Settings are changed in the web UI and stored in the database.
type Settings struct {
	// ServiceUser is the account Catherium creates on managed systems.
	ServiceUser string `json:"service_user"`
	// SourceAddresses restricts Catherium's key on managed systems to these
	// addresses or CIDRs (authorized_keys from=). Empty: no restriction.
	SourceAddresses string `json:"source_addresses"`
}

// DefaultSettings returns the settings of a new installation.
func DefaultSettings() Settings {
	return Settings{ServiceUser: "catherium"}
}

// Settings returns the current settings.
func (c *Core) Settings() Settings {
	s := DefaultSettings()
	if b, err := c.getMeta(metaSettings); err == nil {
		json.Unmarshal(b, &s)
	}
	return s
}

// Validate checks the settings.
func (s Settings) Validate() error {
	if !unixNameRe.MatchString(s.ServiceUser) {
		return errors.New("the service user must be a valid Linux user name (lower-case letters, digits, '-', '_'; max. 32)")
	}
	for _, a := range s.SourceList() {
		if net.ParseIP(a) == nil {
			if _, _, err := net.ParseCIDR(a); err != nil {
				return fmt.Errorf("%q is neither an IP address nor a CIDR network", a)
			}
		}
	}
	return nil
}

// SourceList returns SourceAddresses as a cleaned list.
func (s Settings) SourceList() []string {
	var out []string
	for _, f := range strings.FieldsFunc(s.SourceAddresses, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// SaveSettings validates and stores the settings.
func (c *Core) SaveSettings(actor Actor, s Settings) error {
	s.SourceAddresses = strings.Join(s.SourceList(), ", ")
	err := s.Validate()
	if err == nil {
		b, _ := json.Marshal(s)
		err = setMeta(c.DB, metaSettings, b)
	}
	c.Audit(actor, "settings.save", "", fmt.Sprintf("service user %q, source addresses %q", s.ServiceUser, s.SourceAddresses), err)
	return err
}
