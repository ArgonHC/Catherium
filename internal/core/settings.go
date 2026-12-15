package core

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/ArgonHC/Catherium/internal/spool"
)

// Settings are changed in the web UI and stored in the database.
type Settings struct {
	// ServiceUser is the account Catherium creates on managed systems.
	ServiceUser string `json:"service_user"`
	// SourceAddresses restricts Catherium's key on managed systems to these
	// addresses or CIDRs (authorized_keys from=). Empty: no restriction.
	SourceAddresses string `json:"source_addresses"`
	// Thresholds for alerts.
	Thresholds Thresholds `json:"thresholds"`
	// TempDir buffers uploads and buffered relay transfers ("" = the
	// service's private /tmp).
	TempDir string `json:"temp_dir,omitempty"`
	// Backup schedules daily database backups.
	Backup BackupSettings `json:"backup"`
	// ACME requests Catherium's HTTPS certificate automatically.
	ACME ACMESettings `json:"acme"`
}

// ACME challenge types.
const (
	ChallengeHTTP01    = "http-01"
	ChallengeTLSALPN01 = "tls-alpn-01"
)

// ACMESettings configure the ACME client (RFC 8555), for example for
// Let's Encrypt or an internal CA such as Iridium or step-ca.
type ACMESettings struct {
	Enabled      bool   `json:"enabled"`
	DirectoryURL string `json:"directory_url,omitempty"`
	Email        string `json:"email,omitempty"`
	Challenge    string `json:"challenge,omitempty"` // http-01 (default) or tls-alpn-01
	HTTPAddr     string `json:"http_addr,omitempty"` // listener for http-01, default ":80"
	RootCAs      string `json:"root_cas,omitempty"`  // extra PEM roots to trust the ACME server
	EABKeyID     string `json:"eab_kid,omitempty"`   // external account binding key ID
}

// ChallengeType returns the effective challenge.
func (a ACMESettings) ChallengeType() string {
	if a.Challenge == "" {
		return ChallengeHTTP01
	}
	return a.Challenge
}

// Listen returns the effective http-01 listen address.
func (a ACMESettings) Listen() string {
	if a.HTTPAddr == "" {
		return ":80"
	}
	return a.HTTPAddr
}

// Validate checks the ACME settings.
func (a ACMESettings) Validate() error {
	if !a.Enabled && a.DirectoryURL == "" {
		return nil
	}
	u, err := url.Parse(a.DirectoryURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("the ACME directory URL must be an https:// URL")
	}
	if a.Email != "" && (!strings.Contains(a.Email, "@") || strings.ContainsAny(a.Email, " <>,\n")) {
		return errors.New("invalid contact email address")
	}
	if a.Challenge != "" && a.Challenge != ChallengeHTTP01 && a.Challenge != ChallengeTLSALPN01 {
		return errors.New("unknown challenge type")
	}
	if a.HTTPAddr != "" {
		if _, _, err := net.SplitHostPort(a.HTTPAddr); err != nil {
			return errors.New("the http-01 listen address must look like :80 or 192.0.2.10:80")
		}
	}
	if strings.TrimSpace(a.RootCAs) != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(a.RootCAs)) {
		return errors.New("the root certificates are not valid PEM")
	}
	if len(a.EABKeyID) > 256 {
		return errors.New("the EAB key ID is too long")
	}
	return nil
}

// BackupSettings control the scheduled database backup.
type BackupSettings struct {
	Enabled bool   `json:"enabled"`
	Hour    int    `json:"hour"` // local time
	Keep    int    `json:"keep"`
	Dir     string `json:"dir,omitempty"` // "" = /var/backups/catherium
}

// DefaultBackupDir is created by install.sh.
const DefaultBackupDir = "/var/backups/catherium"

// BackupDir returns the effective directory.
func (b BackupSettings) BackupDir() string {
	if b.Dir == "" {
		return DefaultBackupDir
	}
	return b.Dir
}

// Validate checks the backup settings.
func (b BackupSettings) Validate() error {
	if b.Hour < 0 || b.Hour > 23 {
		return errors.New("backup hour: 0–23")
	}
	if b.Keep < 1 || b.Keep > 365 {
		return errors.New("keep 1–365 backups")
	}
	return spool.ValidPath(b.Dir)
}

// Thresholds decide when an alert fires. A warning value of 0 disables a check.
type Thresholds struct {
	DownMinutes  int     `json:"down_minutes"` // unreachable for this long
	CPUWarn      float64 `json:"cpu_warn"`     // % averaged over CPUMinutes
	CPUMinutes   int     `json:"cpu_minutes"`
	MemWarn      float64 `json:"mem_warn"` // %
	MemCrit      float64 `json:"mem_crit"`
	DiskWarn     float64 `json:"disk_warn"` // % per file system or volume
	DiskCrit     float64 `json:"disk_crit"`
	OffsetWarn   float64 `json:"offset_warn"` // seconds
	OffsetCrit   float64 `json:"offset_crit"`
	DiskTempWarn float64 `json:"disk_temp_warn"` // °C, NAS disks
	DiskTempCrit float64 `json:"disk_temp_crit"`
	TempWarn     float64 `json:"temp_warn"` // °C, other sensors
	TempCrit     float64 `json:"temp_crit"`
	CertDays     int     `json:"cert_days"` // warn before Catherium's certificate expires
}

// DefaultThresholds are sensible values for a homelab.
func DefaultThresholds() Thresholds {
	return Thresholds{DownMinutes: 3, CPUWarn: 90, CPUMinutes: 10, MemWarn: 90, MemCrit: 97, DiskWarn: 85, DiskCrit: 95,
		OffsetWarn: 2, OffsetCrit: 30, DiskTempWarn: 50, DiskTempCrit: 60, TempWarn: 75, TempCrit: 90, CertDays: 14}
}

// Validate checks the thresholds.
func (t Thresholds) Validate() error {
	pct := func(name string, w, c float64) error {
		if w < 0 || w > 100 || c < 0 || c > 100 || (w > 0 && c > 0 && c < w) {
			return fmt.Errorf("%s: values are percentages, and critical must not be below warning", name)
		}
		return nil
	}
	return errors.Join(
		pct("memory", t.MemWarn, t.MemCrit), pct("disk", t.DiskWarn, t.DiskCrit), pct("CPU", t.CPUWarn, 100),
		func() error {
			if t.DownMinutes < 1 || t.DownMinutes > 1440 || t.CPUMinutes < 1 || t.CPUMinutes > 1440 {
				return errors.New("minutes must be between 1 and 1440")
			}
			if t.OffsetWarn < 0 || t.OffsetCrit < t.OffsetWarn && t.OffsetCrit > 0 || t.DiskTempCrit < t.DiskTempWarn && t.DiskTempCrit > 0 ||
				t.TempCrit < t.TempWarn && t.TempCrit > 0 {
				return errors.New("critical values must not be below warning values")
			}
			if t.CertDays < 0 || t.CertDays > 365 {
				return errors.New("certificate warning: 0–365 days")
			}
			return nil
		}())
}

// DefaultSettings returns the settings of a new installation.
func DefaultSettings() Settings {
	return Settings{ServiceUser: "catherium", Thresholds: DefaultThresholds(), Backup: BackupSettings{Enabled: true, Hour: 3, Keep: 14}}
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
	if err := s.Thresholds.Validate(); err != nil {
		return err
	}
	if err := spool.ValidPath(s.TempDir); err != nil {
		return err
	}
	if err := s.Backup.Validate(); err != nil {
		return err
	}
	if err := s.ACME.Validate(); err != nil {
		return err
	}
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
	c.Audit(actor, "settings.save", "", fmt.Sprintf("service user %q, source addresses %q, temp dir %q, backup %+v, acme %v %q %s, thresholds %+v", s.ServiceUser, s.SourceAddresses, s.TempDir, s.Backup, s.ACME.Enabled, s.ACME.DirectoryURL, s.ACME.ChallengeType(), s.Thresholds), err)
	return err
}
