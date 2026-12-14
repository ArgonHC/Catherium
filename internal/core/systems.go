package core

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ArgonHC/Catherium/internal/keystore"
	"github.com/ArgonHC/Catherium/internal/snmp"
	"github.com/ArgonHC/Catherium/internal/store"
)

// Authentication methods for managed systems.
const (
	AuthCatheriumKey = "catherium-key" // Catherium's own Ed25519 key (recommended)
	AuthPrivateKey   = "private-key"   // an uploaded private key
	AuthPassword     = "password"      // SSH password
	AuthNone         = "none"          // SNMP-only system, no SSH
)

// Host key states.
const (
	HostKeyUnknown = "unknown" // never fetched
	HostKeyPending = "pending" // fetched, waiting for confirmation
	HostKeyTrusted = "trusted" // confirmed by an admin
	HostKeyChanged = "changed" // the system presented a different key: blocked
)

// System is a managed machine.
type System struct {
	ID            string
	Name          string
	Address       string
	Port          int
	Username      string
	AuthMethod    string
	HasSecret     bool
	HostKey       string // authorized_keys format
	HostKeyStatus string
	PendingKey    string
	Tags          []string
	Notes         string
	Enabled       bool
	Facts         Facts
	FactsAt       time.Time
	LastSeen      time.Time
	LastError     string
	LastErrorAt   time.Time
	Created       time.Time
	Updated       time.Time

	SSHEnabled  bool
	SNMPVersion string // "" (off), "2c" or "3"
	SNMPPort    int
	SNMPData    *snmp.Data
	SNMPAt      time.Time
	SNMPError   string
}

// SSHReady reports whether the system can be polled over SSH.
func (s System) SSHReady() bool {
	return s.SSHEnabled && s.HostKeyStatus == HostKeyTrusted
}

// Facts is the inventory collected from a system.
type Facts struct {
	Hostname     string      `json:"hostname,omitempty"`
	FQDN         string      `json:"fqdn,omitempty"`
	OSID         string      `json:"os_id,omitempty"`
	OSLike       string      `json:"os_like,omitempty"`
	OSName       string      `json:"os_name,omitempty"`
	OSVersion    string      `json:"os_version,omitempty"`
	Kernel       string      `json:"kernel,omitempty"`
	Arch         string      `json:"arch,omitempty"`
	Virt         string      `json:"virt,omitempty"`
	CPUModel     string      `json:"cpu_model,omitempty"`
	CPUs         int         `json:"cpus,omitempty"`
	MemTotal     int64       `json:"mem_total,omitempty"`
	BootTime     int64       `json:"boot_time,omitempty"`
	Interfaces   []Interface `json:"interfaces,omitempty"`
	DefaultRoute string      `json:"default_route,omitempty"`
	DNSServers   []string    `json:"dns_servers,omitempty"`
	SearchDomain []string    `json:"search_domains,omitempty"`
	NTPServers   []string    `json:"ntp_servers,omitempty"`
	NTPSynced    string      `json:"ntp_synced,omitempty"`
	Timezone     string      `json:"timezone,omitempty"`
	Filesystems  []FS        `json:"filesystems,omitempty"`
	PkgManager   string      `json:"pkg_manager,omitempty"`
	Sudo         bool        `json:"sudo,omitempty"`
	ReverseDNS   []string    `json:"reverse_dns,omitempty"`
}

// Interface is a network interface with its addresses.
type Interface struct {
	Name      string   `json:"name"`
	State     string   `json:"state,omitempty"`
	MAC       string   `json:"mac,omitempty"`
	MTU       int      `json:"mtu,omitempty"`
	VLAN      int      `json:"vlan,omitempty"`
	Parent    string   `json:"parent,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
}

// FS is a mounted filesystem.
type FS struct {
	Device string `json:"device"`
	Type   string `json:"type,omitempty"`
	Mount  string `json:"mount"`
	Size   int64  `json:"size"`
	Used   int64  `json:"used"`
}

// OS returns a display name such as "Debian GNU/Linux 13 (trixie)".
func (f Facts) OS() string {
	if f.OSName != "" {
		return f.OSName
	}
	return f.OSID
}

// PrimaryIPs returns the global addresses (without prefix length).
func (f Facts) PrimaryIPs() []string {
	var out []string
	for _, i := range f.Interfaces {
		if i.Name == "lo" {
			continue
		}
		for _, a := range i.Addresses {
			ip, _, err := net.ParseCIDR(a)
			if err != nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			out = append(out, ip.String())
		}
	}
	return out
}

// HostKeyFingerprint returns the SHA256 fingerprint of the trusted key.
func (s System) HostKeyFingerprint() string { return Fingerprint(s.HostKey) }

// PendingKeyFingerprint returns the SHA256 fingerprint of the pending key.
func (s System) PendingKeyFingerprint() string { return Fingerprint(s.PendingKey) }

// Fingerprint formats an authorized_keys line as "ssh-ed25519 SHA256:…".
func Fingerprint(authorizedKey string) string {
	if authorizedKey == "" {
		return ""
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorizedKey))
	if err != nil {
		return "invalid key"
	}
	return k.Type() + " " + ssh.FingerprintSHA256(k)
}

// Target returns "user@address:port" for display.
func (s System) Target() string {
	return fmt.Sprintf("%s@%s", s.Username, net.JoinHostPort(s.Address, fmt.Sprint(s.Port)))
}

var (
	unixNameRe   = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	systemNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	hostnameRe   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*\.?$`)
	tagRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	sshUserRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,31}$`)
)

// SystemInput holds the editable fields of a system.
type SystemInput struct {
	Name       string
	Address    string
	Port       int
	Username   string
	AuthMethod string
	Secret     string // password or PEM private key; empty keeps the stored one
	KeyPass    string // passphrase of an encrypted private key
	Tags       string
	Notes      string
	Enabled    bool

	SSHEnabled  bool
	SNMPVersion string // "" disables SNMP
	SNMPPort    int
	SNMP        snmp.Config // credentials; empty secrets keep the stored ones
}

func (in *SystemInput) normalise() error {
	in.Name = strings.TrimSpace(in.Name)
	in.Address = strings.TrimSpace(in.Address)
	in.Username = strings.TrimSpace(in.Username)
	if !systemNameRe.MatchString(in.Name) {
		return errors.New("the name has 1–63 characters: letters, digits, '.', '_' and '-'")
	}
	if net.ParseIP(in.Address) == nil && !hostnameRe.MatchString(in.Address) || len(in.Address) > 253 {
		return errors.New("the address must be an IP address or a DNS name")
	}
	if in.Port == 0 {
		in.Port = 22
	}
	if in.Port < 1 || in.Port > 65535 {
		return errors.New("the port must be between 1 and 65535")
	}
	if in.SSHEnabled {
		if !sshUserRe.MatchString(in.Username) {
			return errors.New("the SSH user name is not valid")
		}
		switch in.AuthMethod {
		case AuthCatheriumKey, AuthPrivateKey, AuthPassword:
		default:
			return errors.New("unknown authentication method")
		}
	} else {
		in.AuthMethod, in.Secret, in.KeyPass = AuthNone, "", ""
		if in.Username == "" {
			in.Username = "catherium"
		}
		if !sshUserRe.MatchString(in.Username) {
			return errors.New("the SSH user name is not valid")
		}
	}
	switch in.SNMPVersion {
	case "", "2c", "3":
	default:
		return errors.New("SNMP version must be 2c or 3")
	}
	if in.SNMPPort == 0 {
		in.SNMPPort = 161
	}
	if in.SNMPPort < 1 || in.SNMPPort > 65535 {
		return errors.New("the SNMP port must be between 1 and 65535")
	}
	if !in.SSHEnabled && in.SNMPVersion == "" {
		return errors.New("enable SSH, SNMP or both")
	}
	in.SNMP.Version = in.SNMPVersion
	if len(in.Notes) > 4000 {
		return errors.New("notes are limited to 4000 characters")
	}
	if len(in.Secret) > 64<<10 {
		return errors.New("the private key or password is too large")
	}
	return nil
}

func parseTags(s string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, t := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == ',' || r == ' ' }) {
		if !tagRe.MatchString(t) {
			return nil, fmt.Errorf("tag %q: use lower-case letters, digits, '.', '_' and '-' (max. 32)", t)
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	if len(out) > 20 {
		return nil, errors.New("at most 20 tags per system")
	}
	return out, nil
}

// systemSecret is what is stored encrypted for password and key auth.
type systemSecret struct {
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	KeyPass    string `json:"key_pass,omitempty"`
}

func (c *Core) sealSecret(id string, in SystemInput) ([]byte, error) {
	var sec systemSecret
	switch in.AuthMethod {
	case AuthPassword:
		sec.Password = in.Secret
	case AuthPrivateKey:
		sec.PrivateKey, sec.KeyPass = strings.TrimSpace(in.Secret)+"\n", in.KeyPass
		if _, err := parsePrivateKey(sec.PrivateKey, sec.KeyPass); err != nil {
			return nil, err
		}
	default:
		return nil, nil
	}
	b, _ := json.Marshal(sec)
	defer clear(b)
	return c.Keys.SealValue("system-secret", b, "system|"+id)
}

func parsePrivateKey(pemKey, pass string) (ssh.Signer, error) {
	var s ssh.Signer
	var err error
	if pass != "" {
		s, err = ssh.ParsePrivateKeyWithPassphrase([]byte(pemKey), []byte(pass))
	} else {
		s, err = ssh.ParsePrivateKey([]byte(pemKey))
	}
	if err != nil {
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			return nil, errors.New("the private key is encrypted: enter its passphrase")
		}
		return nil, fmt.Errorf("the private key cannot be read: %w", err)
	}
	return s, nil
}

// CreateSystem adds a system. Password and key authentication need the
// unsealed keystore because the secret is stored encrypted.
func (c *Core) CreateSystem(actor Actor, in SystemInput) (System, error) {
	var s System
	err := func() error {
		if err := in.normalise(); err != nil {
			return err
		}
		tags, err := parseTags(in.Tags)
		if err != nil {
			return err
		}
		if in.SSHEnabled && in.AuthMethod != AuthCatheriumKey && in.Secret == "" {
			return errors.New("enter the password or private key")
		}
		id := keystore.RandomID()
		secret, err := c.sealSecret(id, in)
		if err != nil {
			return err
		}
		var snmpSecret []byte
		if in.SNMPVersion != "" {
			if snmpSecret, err = c.sealSNMP(id, in.SNMP); err != nil {
				return err
			}
		}
		now := time.Now().Unix()
		_, err = c.DB.Exec(`INSERT INTO systems(id, name, address, port, username, auth_method, secret, tags, notes, enabled, created, updated,
			ssh_enabled, snmp_version, snmp_port, snmp_secret)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, in.Name, in.Address, in.Port, in.Username, in.AuthMethod, secret,
			strings.Join(tags, ","), in.Notes, in.Enabled, now, now, in.SSHEnabled, in.SNMPVersion, in.SNMPPort, snmpSecret)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return errors.New("a system with this name already exists")
			}
			return err
		}
		s, err = c.System(id)
		return err
	}()
	c.Audit(actor, "system.create", in.Name, in.describe(), err)
	return s, err
}

// UpdateSystem changes a system. Changing the address or port resets the
// trusted host key, because a different machine may answer there.
func (c *Core) UpdateSystem(actor Actor, id string, in SystemInput) error {
	old, err := c.System(id)
	if err != nil {
		return err
	}
	err = func() error {
		if err := in.normalise(); err != nil {
			return err
		}
		tags, err := parseTags(in.Tags)
		if err != nil {
			return err
		}
		var snmpSecret []byte
		if in.SNMPVersion != "" {
			cfg := in.SNMP
			if old.SNMPVersion == in.SNMPVersion {
				// Keep stored secrets that were left empty in the form.
				if prev, err := c.SNMPConfig(old); err == nil {
					if cfg.Community == "" {
						cfg.Community = prev.Community
					}
					if cfg.AuthPass == "" && cfg.User == prev.User {
						cfg.AuthPass = prev.AuthPass
					}
					if cfg.PrivPass == "" && cfg.User == prev.User {
						cfg.PrivPass = prev.PrivPass
					}
				}
			}
			if snmpSecret, err = c.sealSNMP(id, cfg); err != nil {
				return err
			}
		}
		return c.DB.Tx(func(tx *sql.Tx) error {
			if _, err := tx.Exec(`UPDATE systems SET ssh_enabled = ?, snmp_version = ?, snmp_port = ?, snmp_secret = ? WHERE id = ?`,
				in.SSHEnabled, in.SNMPVersion, in.SNMPPort, snmpSecret, id); err != nil {
				return err
			}
			if !in.SSHEnabled {
				if _, err := tx.Exec(`UPDATE systems SET secret = NULL WHERE id = ?`, id); err != nil {
					return err
				}
			} else if in.AuthMethod == AuthCatheriumKey {
				if _, err := tx.Exec(`UPDATE systems SET secret = NULL WHERE id = ?`, id); err != nil {
					return err
				}
			} else if in.Secret != "" {
				secret, err := c.sealSecret(id, in)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(`UPDATE systems SET secret = ? WHERE id = ?`, secret, id); err != nil {
					return err
				}
			} else if !old.HasSecret || old.AuthMethod != in.AuthMethod {
				return errors.New("enter the password or private key for the new authentication method")
			}
			if old.Address != in.Address || old.Port != in.Port {
				if _, err := tx.Exec(`UPDATE systems SET host_key = '', host_key_status = ?, pending_key = '' WHERE id = ?`, HostKeyUnknown, id); err != nil {
					return err
				}
			}
			_, err := tx.Exec(`UPDATE systems SET name = ?, address = ?, port = ?, username = ?, auth_method = ?, tags = ?, notes = ?, enabled = ?, updated = ? WHERE id = ?`,
				in.Name, in.Address, in.Port, in.Username, in.AuthMethod, strings.Join(tags, ","), in.Notes, in.Enabled, time.Now().Unix(), id)
			if err != nil && strings.Contains(err.Error(), "UNIQUE") {
				return errors.New("a system with this name already exists")
			}
			return err
		})
	}()
	c.Audit(actor, "system.update", old.Name, in.describe(), err)
	return err
}

// DeleteSystem removes a system and its metrics.
func (c *Core) DeleteSystem(actor Actor, id string) error {
	s, err := c.System(id)
	if err != nil {
		return err
	}
	_, err = c.DB.Exec(`DELETE FROM systems WHERE id = ?`, id)
	if err == nil {
		c.DB.Exec(`DELETE FROM alerts WHERE system_id = ?`, id)
	}
	c.Audit(actor, "system.delete", s.Name, "", err)
	return err
}

const systemCols = `id, name, address, port, username, auth_method, secret IS NOT NULL, host_key, host_key_status, pending_key, tags, notes, enabled, facts, facts_at, last_seen, last_error, last_error_at, created, updated,
	ssh_enabled, snmp_version, snmp_port, snmp_data, snmp_at, snmp_error`

func scanSystem(row interface{ Scan(...any) error }) (System, error) {
	var s System
	var tags, facts, snmpData string
	var factsAt, seen, errAt, created, updated, snmpAt int64
	err := row.Scan(&s.ID, &s.Name, &s.Address, &s.Port, &s.Username, &s.AuthMethod, &s.HasSecret, &s.HostKey, &s.HostKeyStatus, &s.PendingKey,
		&tags, &s.Notes, &s.Enabled, &facts, &factsAt, &seen, &s.LastError, &errAt, &created, &updated,
		&s.SSHEnabled, &s.SNMPVersion, &s.SNMPPort, &snmpData, &snmpAt, &s.SNMPError)
	if err != nil {
		return s, store.NotFound(err)
	}
	if snmpData != "" && snmpData != "{}" {
		var d snmp.Data
		if json.Unmarshal([]byte(snmpData), &d) == nil {
			s.SNMPData = &d
		}
	}
	s.SNMPAt = unixOrZero(snmpAt)
	if tags != "" {
		s.Tags = strings.Split(tags, ",")
	}
	json.Unmarshal([]byte(facts), &s.Facts)
	s.FactsAt, s.LastSeen, s.LastErrorAt = unixOrZero(factsAt), unixOrZero(seen), unixOrZero(errAt)
	s.Created, s.Updated = unixOrZero(created), unixOrZero(updated)
	return s, nil
}

// System returns one system.
func (c *Core) System(id string) (System, error) {
	return scanSystem(c.DB.QueryRow(`SELECT `+systemCols+` FROM systems WHERE id = ?`, id))
}

// Systems lists all systems by name.
func (c *Core) Systems() ([]System, error) {
	rows, err := c.DB.Query(`SELECT ` + systemCols + ` FROM systems ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []System
	for rows.Next() {
		s, err := scanSystem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Credentials are the SSH authentication methods for one system.
type Credentials struct {
	Signer   ssh.Signer
	Password string
}

// SystemCredentials decrypts what is needed to log in. Requires unseal.
func (c *Core) SystemCredentials(s System) (Credentials, error) {
	switch s.AuthMethod {
	case AuthCatheriumKey:
		signer, err := c.SSHSigner()
		return Credentials{Signer: signer}, err
	case AuthPassword, AuthPrivateKey:
		var blob []byte
		if err := c.DB.QueryRow(`SELECT secret FROM systems WHERE id = ?`, s.ID).Scan(&blob); err != nil {
			return Credentials{}, err
		}
		if blob == nil {
			return Credentials{}, errors.New("no password or key is stored for this system")
		}
		pt, err := c.Keys.OpenValue("system-secret", blob, "system|"+s.ID)
		if err != nil {
			return Credentials{}, err
		}
		defer clear(pt)
		var sec systemSecret
		if err := json.Unmarshal(pt, &sec); err != nil {
			return Credentials{}, err
		}
		if s.AuthMethod == AuthPassword {
			return Credentials{Password: sec.Password}, nil
		}
		signer, err := parsePrivateKey(sec.PrivateKey, sec.KeyPass)
		return Credentials{Signer: signer}, err
	}
	return Credentials{}, errors.New("unknown authentication method")
}

// SetPendingHostKey records a host key presented by the system. If no key
// is trusted yet the status becomes pending; if a different key is trusted
// the system is blocked (changed).
func (c *Core) SetPendingHostKey(actor Actor, id string, key ssh.PublicKey) error {
	s, err := c.System(id)
	if err != nil {
		return err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	if s.HostKey == line {
		return nil
	}
	status := HostKeyPending
	if s.HostKeyStatus == HostKeyTrusted || s.HostKeyStatus == HostKeyChanged {
		status = HostKeyChanged
	}
	_, err = c.DB.Exec(`UPDATE systems SET pending_key = ?, host_key_status = ? WHERE id = ?`, line, status, id)
	if status == HostKeyChanged {
		c.Audit(actor, "system.hostkey.changed", s.Name, fmt.Sprintf("trusted %s, presented %s", Fingerprint(s.HostKey), Fingerprint(line)), err)
	}
	return err
}

// TrustHostKey confirms the pending key whose fingerprint the admin checked.
func (c *Core) TrustHostKey(actor Actor, id, fingerprint string) error {
	s, err := c.System(id)
	if err != nil {
		return err
	}
	err = func() error {
		if s.PendingKey == "" {
			return errors.New("no host key is waiting for confirmation")
		}
		if Fingerprint(s.PendingKey) != fingerprint {
			return errors.New("the host key changed while you were checking it: fetch it again")
		}
		_, err := c.DB.Exec(`UPDATE systems SET host_key = pending_key, pending_key = '', host_key_status = ? WHERE id = ?`, HostKeyTrusted, id)
		return err
	}()
	c.Audit(actor, "system.hostkey.trust", s.Name, fingerprint, err)
	return err
}

// RecordSeen stores a successful contact; RecordError a failed one.
func (c *Core) RecordSeen(id string) {
	c.DB.Exec(`UPDATE systems SET last_seen = ?, last_error = '' WHERE id = ?`, time.Now().Unix(), id)
}

// RecordError stores the last connection or command error.
func (c *Core) RecordError(id string, err error) {
	msg := err.Error()
	if len(msg) > 500 {
		msg = msg[:500]
	}
	c.DB.Exec(`UPDATE systems SET last_error = ?, last_error_at = ? WHERE id = ?`, msg, time.Now().Unix(), id)
}

// SaveFacts stores the collected inventory.
func (c *Core) SaveFacts(id string, f Facts) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	_, err = c.DB.Exec(`UPDATE systems SET facts = ?, facts_at = ?, last_seen = ?, last_error = '' WHERE id = ?`, string(b), time.Now().Unix(), time.Now().Unix(), id)
	return err
}

func (in SystemInput) describe() string {
	var parts []string
	if in.SSHEnabled {
		parts = append(parts, fmt.Sprintf("ssh %s@%s:%d (%s)", in.Username, in.Address, in.Port, in.AuthMethod))
	}
	if in.SNMPVersion != "" {
		parts = append(parts, fmt.Sprintf("snmp v%s %s:%d", in.SNMPVersion, in.Address, in.SNMPPort))
	}
	return strings.Join(parts, ", ")
}

// SNMP credentials are encrypted with the app key, not the master key, so
// that read-only SNMP monitoring and its alerts keep working while
// Catherium is sealed (e.g. after a reboot).
func (c *Core) sealSNMP(id string, cfg snmp.Config) ([]byte, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	b, _ := json.Marshal(cfg)
	defer clear(b)
	return c.SealApp("snmp-secret", b, "system|"+id)
}

// SNMPConfig returns the decrypted SNMP credentials of a system.
func (c *Core) SNMPConfig(s System) (snmp.Config, error) {
	var blob []byte
	if err := c.DB.QueryRow(`SELECT snmp_secret FROM systems WHERE id = ?`, s.ID).Scan(&blob); err != nil {
		return snmp.Config{}, err
	}
	if blob == nil {
		return snmp.Config{}, errors.New("no SNMP credentials stored")
	}
	pt, err := c.OpenApp("snmp-secret", blob, "system|"+s.ID)
	if err != nil {
		return snmp.Config{}, err
	}
	defer clear(pt)
	var cfg snmp.Config
	err = json.Unmarshal(pt, &cfg)
	return cfg, err
}

// SaveSNMP stores the result of an SNMP poll (data or error).
func (c *Core) SaveSNMP(id string, d *snmp.Data, pollErr error) error {
	now := time.Now().Unix()
	if pollErr != nil {
		msg := pollErr.Error()
		if len(msg) > 500 {
			msg = msg[:500]
		}
		_, err := c.DB.Exec(`UPDATE systems SET snmp_error = ? WHERE id = ?`, msg, id)
		return err
	}
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	_, err = c.DB.Exec(`UPDATE systems SET snmp_data = ?, snmp_at = ?, snmp_error = '' WHERE id = ?`, string(b), now, id)
	return err
}
