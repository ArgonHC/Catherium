// Package config loads /etc/catherium/catherium.toml.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// DefaultPath is the configuration file used when --config is not given.
const DefaultPath = "/etc/catherium/catherium.toml"

// Config is the complete configuration.
type Config struct {
	Server  Server  `toml:"server"`
	Session Session `toml:"session"`
	Collect Collect `toml:"collect"`
	Syslog  Syslog  `toml:"syslog"`
	Updates Updates `toml:"updates"`
	Jobs    Jobs    `toml:"jobs"`
	Files   Files   `toml:"files"`
	Log     Log     `toml:"log"`
}

// Files controls the file browser.
type Files struct {
	MaxUploadMB int `toml:"max_upload_mb"` // per file
	MaxEditKB   int `toml:"max_edit_kb"`   // text files shown and edited in the browser
}

// Jobs controls jobs, package update checks and transfers.
type Jobs struct {
	Workers     int      `toml:"workers"`      // systems worked on in parallel per run
	UpdateCheck Duration `toml:"update_check"` // how often systems are checked for package updates, "0s" = never
	Retain      Duration `toml:"retain"`       // run history
	MaxOutput   int      `toml:"max_output"`   // bytes of output kept per system and run
}

// Syslog controls the built-in syslog receiver.
type Syslog struct {
	Enabled bool     `toml:"enabled"`
	UDP     string   `toml:"udp"`    // ":514", "" = off
	TCP     string   `toml:"tcp"`    // ":514", "" = off
	TLS     string   `toml:"tls"`    // ":6514" with Catherium's certificate, "" = off
	Retain  Duration `toml:"retain"` // 30 days
	// Allow lists additional senders (IPs or CIDRs) besides the managed systems.
	Allow []string `toml:"allow"`
	// AcceptUnknown accepts messages from any sender.
	AcceptUnknown bool    `toml:"accept_unknown"`
	Rate          float64 `toml:"rate"`     // messages per second and sender
	MaxSize       int     `toml:"max_size"` // bytes per message
}

// Server holds listener and storage settings.
type Server struct {
	Listen     string `toml:"listen"`       // ":8443"
	BaseURL    string `toml:"base_url"`     // https://catherium.example.internal:8443
	DataDir    string `toml:"data_dir"`     // /var/lib/catherium
	AppKeyFile string `toml:"app_key_file"` // /etc/catherium/credentials/catherium-app-key.cred
	// TrustedProxies lists reverse proxies whose X-Forwarded-For is used
	// for the client address. Empty: the TCP peer is the client.
	TrustedProxies []string `toml:"trusted_proxies"`
}

// Session controls web sessions.
type Session struct {
	IdleMinutes int `toml:"idle_minutes"`
	MaxHours    int `toml:"max_hours"`
}

// Collect controls how often systems are polled.
type Collect struct {
	MetricsInterval Duration `toml:"metrics_interval"` // 30s
	FactsInterval   Duration `toml:"facts_interval"`   // 1h
	Workers         int      `toml:"workers"`          // concurrent SSH polls
	CommandTimeout  Duration `toml:"command_timeout"`  // 20s
	ConnectTimeout  Duration `toml:"connect_timeout"`  // 10s
	MetricsRetain   Duration `toml:"metrics_retain"`   // 48h (raw samples)
	History5m       Duration `toml:"history_5m"`       // 30 days of 5-minute averages
	History1h       Duration `toml:"history_1h"`       // 400 days of hourly averages
	SNMPTimeout     Duration `toml:"snmp_timeout"`     // 5s per request
}

// Updates controls the GitHub release check for Catherium itself.
type Updates struct {
	Check bool   `toml:"check"`
	Repo  string `toml:"repo"`
}

// Log controls logging.
type Log struct {
	Level string `toml:"level"`
}

// Duration parses TOML strings such as "30s" or "1h".
type Duration struct{ time.Duration }

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

// MarshalText implements encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// Default returns the built-in defaults.
func Default() *Config {
	return &Config{
		Server:  Server{Listen: ":8443", DataDir: "/var/lib/catherium", AppKeyFile: "/etc/catherium/credentials/catherium-app-key.cred"},
		Session: Session{IdleMinutes: 30, MaxHours: 12},
		Collect: Collect{MetricsInterval: Duration{30 * time.Second}, FactsInterval: Duration{time.Hour}, Workers: 8,
			CommandTimeout: Duration{20 * time.Second}, ConnectTimeout: Duration{10 * time.Second}, MetricsRetain: Duration{48 * time.Hour},
			History5m: Duration{30 * 24 * time.Hour}, History1h: Duration{400 * 24 * time.Hour}, SNMPTimeout: Duration{5 * time.Second}},
		Syslog:  Syslog{Enabled: true, UDP: ":514", TCP: ":514", Retain: Duration{30 * 24 * time.Hour}, Rate: 200, MaxSize: 8192},
		Updates: Updates{Check: true, Repo: "ArgonHC/Catherium"},
		Files:   Files{MaxUploadMB: 10240, MaxEditKB: 1024},
		Jobs:    Jobs{Workers: 4, UpdateCheck: Duration{6 * time.Hour}, Retain: Duration{90 * 24 * time.Hour}, MaxOutput: 256 << 10},
		Log:     Log{Level: "info"},
	}
}

// Load reads path on top of the defaults and validates the result.
func Load(path string) (*Config, error) {
	c := Default()
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	md, err := toml.Decode(string(b), c)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		var keys []string
		for _, k := range und {
			keys = append(keys, k.String())
		}
		return nil, fmt.Errorf("%s: unknown settings: %s", path, strings.Join(keys, ", "))
	}
	return c, c.Validate()
}

// Validate checks the configuration for obvious mistakes.
func (c *Config) Validate() error {
	var errs []error
	if _, _, err := net.SplitHostPort(c.Server.Listen); err != nil {
		errs = append(errs, fmt.Errorf("server.listen %q: %w", c.Server.Listen, err))
	}
	if c.Server.BaseURL == "" {
		errs = append(errs, errors.New("server.base_url is required (e.g. https://catherium.example.internal:8443)"))
	} else if u, err := url.Parse(c.Server.BaseURL); err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") {
		errs = append(errs, fmt.Errorf("server.base_url %q must be an https:// URL without a path", c.Server.BaseURL))
	}
	if !strings.HasPrefix(c.Server.DataDir, "/") {
		errs = append(errs, errors.New("server.data_dir must be an absolute path"))
	}
	for _, p := range c.Server.TrustedProxies {
		if net.ParseIP(p) == nil {
			if _, _, err := net.ParseCIDR(p); err != nil {
				errs = append(errs, fmt.Errorf("server.trusted_proxies: %q is neither an IP address nor a CIDR", p))
			}
		}
	}
	if c.Session.IdleMinutes < 5 || c.Session.IdleMinutes > 24*60 {
		errs = append(errs, errors.New("session.idle_minutes must be between 5 and 1440"))
	}
	if c.Session.MaxHours < 1 || c.Session.MaxHours > 168 {
		errs = append(errs, errors.New("session.max_hours must be between 1 and 168"))
	}
	if c.Collect.MetricsInterval.Duration < 10*time.Second {
		errs = append(errs, errors.New("collect.metrics_interval must be at least 10s"))
	}
	if c.Collect.FactsInterval.Duration < time.Minute {
		errs = append(errs, errors.New("collect.facts_interval must be at least 1m"))
	}
	if c.Collect.Workers < 1 || c.Collect.Workers > 64 {
		errs = append(errs, errors.New("collect.workers must be between 1 and 64"))
	}
	if c.Collect.CommandTimeout.Duration < time.Second || c.Collect.ConnectTimeout.Duration < time.Second {
		errs = append(errs, errors.New("collect.command_timeout and collect.connect_timeout must be at least 1s"))
	}
	if c.Collect.MetricsRetain.Duration < time.Hour {
		errs = append(errs, errors.New("collect.metrics_retain must be at least 1h"))
	}
	if c.Collect.History5m.Duration < c.Collect.MetricsRetain.Duration || c.Collect.History1h.Duration < c.Collect.History5m.Duration {
		errs = append(errs, errors.New("collect: metrics_retain <= history_5m <= history_1h is required"))
	}
	if c.Collect.SNMPTimeout.Duration < 500*time.Millisecond || c.Collect.SNMPTimeout.Duration > time.Minute {
		errs = append(errs, errors.New("collect.snmp_timeout must be between 500ms and 1m"))
	}
	for name, a := range map[string]string{"udp": c.Syslog.UDP, "tcp": c.Syslog.TCP, "tls": c.Syslog.TLS} {
		if a != "" {
			if _, _, err := net.SplitHostPort(a); err != nil {
				errs = append(errs, fmt.Errorf("syslog.%s %q: %w", name, a, err))
			}
		}
	}
	for _, p := range c.Syslog.Allow {
		if net.ParseIP(p) == nil {
			if _, _, err := net.ParseCIDR(p); err != nil {
				errs = append(errs, fmt.Errorf("syslog.allow: %q is neither an IP address nor a CIDR", p))
			}
		}
	}
	if c.Files.MaxUploadMB < 1 || c.Files.MaxUploadMB > 1<<20 {
		errs = append(errs, errors.New("files.max_upload_mb must be between 1 and 1048576"))
	}
	if c.Files.MaxEditKB < 1 || c.Files.MaxEditKB > 16384 {
		errs = append(errs, errors.New("files.max_edit_kb must be between 1 and 16384"))
	}
	if c.Jobs.Workers < 1 || c.Jobs.Workers > 64 {
		errs = append(errs, errors.New("jobs.workers must be between 1 and 64"))
	}
	if d := c.Jobs.UpdateCheck.Duration; d != 0 && d < 15*time.Minute {
		errs = append(errs, errors.New("jobs.update_check must be at least 15m (or 0s to switch the checks off)"))
	}
	if c.Jobs.Retain.Duration < 24*time.Hour {
		errs = append(errs, errors.New("jobs.retain must be at least 24h"))
	}
	if c.Jobs.MaxOutput < 4096 || c.Jobs.MaxOutput > 16<<20 {
		errs = append(errs, errors.New("jobs.max_output must be between 4096 and 16777216 bytes"))
	}
	if c.Syslog.Retain.Duration < time.Hour {
		errs = append(errs, errors.New("syslog.retain must be at least 1h"))
	}
	if c.Syslog.Rate < 1 || c.Syslog.Rate > 100000 {
		errs = append(errs, errors.New("syslog.rate must be between 1 and 100000"))
	}
	if c.Syslog.MaxSize < 480 || c.Syslog.MaxSize > 65536 {
		errs = append(errs, errors.New("syslog.max_size must be between 480 and 65536"))
	}
	if c.Updates.Repo != "" && strings.Count(c.Updates.Repo, "/") != 1 {
		errs = append(errs, errors.New("updates.repo must look like owner/name"))
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, errors.New("log.level must be debug, info, warn or error"))
	}
	return errors.Join(errs...)
}

// Host returns the host name (without port) of the base URL.
func (c *Config) Host() string {
	u, err := url.Parse(c.Server.BaseURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
