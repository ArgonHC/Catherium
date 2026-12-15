// Package app wires Catherium's components together and runs the service.
package app

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/ArgonHC/Catherium/internal/backup"
	"github.com/ArgonHC/Catherium/internal/buildinfo"
	"github.com/ArgonHC/Catherium/internal/certacme"
	"github.com/ArgonHC/Catherium/internal/collect"
	"github.com/ArgonHC/Catherium/internal/config"
	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/jobs"
	"github.com/ArgonHC/Catherium/internal/monitor"
	"github.com/ArgonHC/Catherium/internal/notify"
	"github.com/ArgonHC/Catherium/internal/selfupdate"
	"github.com/ArgonHC/Catherium/internal/sshx"
	"github.com/ArgonHC/Catherium/internal/store"
	"github.com/ArgonHC/Catherium/internal/tlscert"
	"github.com/ArgonHC/Catherium/internal/web"
)

// ErrNotSetup makes 'catherium serve' exit with code 78 (EX_CONFIG) so
// systemd does not restart it in a loop before 'catherium setup' ran.
var ErrNotSetup = errors.New("Catherium is not set up yet: run 'sudo catherium setup'")

// Credential names (systemd LoadCredentialEncrypted).
const (
	AppKeyCredential = "catherium-app-key"
	UnsealCredential = "catherium-unseal"
)

// ParseKey accepts 64 hex characters (optionally followed by a newline).
func ParseKey(b []byte) ([]byte, error) {
	s := strings.TrimSpace(string(b))
	if k, err := hex.DecodeString(s); err == nil && len(k) == 32 {
		return k, nil
	}
	return nil, errors.New("expected a 32-byte key (64 hex characters)")
}

// LoadAppKey finds the app key: an explicit path ("-" = stdin), the systemd
// credential catherium-app-key, or server.app_key_file.
func LoadAppKey(cfg *config.Config, explicit string) ([]byte, error) {
	var candidates []string
	if explicit != "" {
		candidates = append(candidates, explicit)
	}
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		candidates = append(candidates, filepath.Join(dir, AppKeyCredential))
	}
	if cfg.Server.AppKeyFile != "" {
		candidates = append(candidates, cfg.Server.AppKeyFile)
	}
	for _, p := range candidates {
		var b []byte
		var err error
		switch {
		case p == "-":
			b, err = io.ReadAll(io.LimitReader(os.Stdin, 4096))
		case strings.HasSuffix(p, ".cred"):
			if _, serr := os.Stat(p); serr != nil {
				err = serr
				break
			}
			// Outside the service: decrypt the systemd credential (needs root).
			b, err = exec.Command("systemd-creds", "decrypt", "--name="+AppKeyCredential, p, "-").Output()
			if err != nil {
				err = fmt.Errorf("systemd-creds decrypt %s: %w (run as root)", p, err)
			}
		default:
			b, err = os.ReadFile(p)
		}
		if err != nil {
			if p == explicit {
				return nil, err
			}
			continue
		}
		k, err := ParseKey(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		return k, nil
	}
	return nil, errors.New("app key not found: expected the systemd credential '" + AppKeyCredential + "', server.app_key_file or --app-key-file")
}

// WriteAppKey stores the app key at explicit or server.app_key_file. A path
// ending in .cred is written with systemd-creds encrypt (bound to the host
// key and, if present, the TPM2).
func WriteAppKey(cfg *config.Config, explicit string, key []byte) error {
	p := explicit
	if p == "" {
		p = cfg.Server.AppKeyFile
	}
	if p == "" {
		return errors.New("no app key location: set server.app_key_file or pass --app-key-file")
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	data := hex.EncodeToString(key)
	if strings.HasSuffix(p, ".cred") {
		cmd := exec.Command("systemd-creds", "encrypt", "--name="+AppKeyCredential, "-", p)
		cmd.Stdin = strings.NewReader(data)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("systemd-creds encrypt: %v: %s", err, out)
		}
		return nil
	}
	if err := os.WriteFile(p+".tmp", []byte(data+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

// NewLogger returns a text logger at the configured level.
func NewLogger(level string) *slog.Logger {
	var l slog.Level
	l.UnmarshalText([]byte(level))
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

// Serve runs the service until ctx is cancelled.
func Serve(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	appKey, err := LoadAppKey(cfg, "")
	if err != nil {
		return err
	}
	db, err := store.Open(cfg.Server.DataDir, false)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		return err
	}
	c, err := core.New(db, appKey, log)
	if err != nil {
		return err
	}
	if !c.IsSetup() {
		return ErrNotSetup
	}
	if err := c.CheckAppKey(); err != nil {
		return err
	}
	tlsMgr, err := tlscert.New(c, []string{cfg.Host()})
	if err != nil {
		return fmt.Errorf("HTTPS certificate: %w", err)
	}
	if ti := tlsMgr.Info(); ti.Fingerprint != "" {
		log.Info("HTTPS certificate", "subject", ti.Subject, "self_signed", ti.SelfSigned, "not_after", ti.NotAfter, "sha256_fingerprint", ti.Fingerprint)
	}
	pool := sshx.New(c, cfg.Collect.ConnectTimeout.Duration, cfg.Collect.CommandTimeout.Duration)
	coll := collect.New(c, pool, log, cfg.Collect.MetricsInterval.Duration, cfg.Collect.FactsInterval.Duration,
		cfg.Collect.Workers, cfg.Collect.MetricsRetain.Duration)
	coll.SNMPTimeout = cfg.Collect.SNMPTimeout.Duration
	coll.History = core.History{Raw: cfg.Collect.MetricsRetain.Duration, FiveMin: cfg.Collect.History5m.Duration, Hour: cfg.Collect.History1h.Duration}
	upd := selfupdate.New(cfg.Updates.Repo, buildinfo.Version, cfg.Updates.Check)
	mon := monitor.New(c, notify.NewSender(cfg.Host()), log, cfg.Server.BaseURL)
	mon.CertExpiry = func() time.Time { return tlsMgr.Info().NotAfter }
	mon.UpdateAvailable = func() string {
		if st := upd.Status(); st.Available {
			return st.Latest.Tag
		}
		return ""
	}
	coll.OnRound = mon.Trigger
	runner := jobs.New(c, pool, log)
	runner.Workers, runner.CheckEvery, runner.Retain, runner.MaxOutput = cfg.Jobs.Workers, cfg.Jobs.UpdateCheck.Duration, cfg.Jobs.Retain.Duration, cfg.Jobs.MaxOutput
	runner.OnFinish = mon.Trigger
	runner.TempDir = func() string { return c.Settings().TempDir }
	backups := &backup.Scheduler{DB: db.DB, Log: log, Settings: func() backup.Settings {
		b := c.Settings().Backup
		return backup.Settings{Enabled: b.Enabled, Hour: b.Hour, Keep: b.Keep, Dir: b.BackupDir()}
	}}
	backups.OnResult = func(f backup.File, err error, manual bool) {
		if manual {
			return // the web handler audits manual backups
		}
		c.Audit(core.SystemActor, "backup.scheduled", f.Name, "", err)
		mon.Trigger()
	}
	acmeMgr := certacme.New(c, tlsMgr, log)
	acmeMgr.OnChange = mon.Trigger
	mon.CertError = acmeMgr.LastError
	mon.BackupError = func() string {
		if _, err := backups.Status(); err != nil {
			return err.Error()
		}
		return ""
	}
	ws, err := web.New(c, cfg, log)
	if err != nil {
		return err
	}
	ws.Pool, ws.Collector, ws.TLS, ws.Updates, ws.Monitor, ws.Jobs, ws.Backups, ws.ACME = pool, coll, tlsMgr, upd, mon, runner, backups, acmeMgr

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.OnSeal = pool.CloseAll
	c.OnUnseal = func() { coll.Round(ctx) }

	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		if b, err := os.ReadFile(filepath.Join(dir, UnsealCredential)); err == nil {
			if k, err := ParseKey(b); err == nil {
				if err := c.UnsealWithCredential(k); err != nil {
					log.Error("auto-unseal failed", "err", err)
				} else {
					log.Info("auto-unsealed with the systemd credential")
				}
			}
		}
	}

	srv := &http.Server{
		Addr: cfg.Server.Listen, Handler: ws.Handler(), TLSConfig: tlsMgr.TLSConfig(),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 120 * time.Second, IdleTimeout: 120 * time.Second,
		MaxHeaderBytes: 64 << 10, ErrorLog: log2std(log),
	}
	ln, err := net.Listen("tcp", cfg.Server.Listen)
	if err != nil {
		return err
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(tls.NewListener(ln, srv.TLSConfig)) }()
	log.Info("Catherium started", "version", buildinfo.Version, "listen", cfg.Server.Listen, "url", cfg.Server.BaseURL)
	sdNotify("READY=1")

	go coll.Run(ctx)
	ws.Syslog = startSyslog(ctx, c, cfg.Syslog, tlsMgr.TLSConfig, log)
	monDone := make(chan struct{})
	go func() { mon.Run(ctx); close(monDone) }()
	jobsDone := make(chan struct{})
	go func() { runner.Run(ctx); close(jobsDone) }()
	go maintenance(ctx, ws, upd, log)
	go backups.Run(ctx)
	go acmeMgr.Run(ctx)

	select {
	case <-ctx.Done():
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	sdNotify("STOPPING=1")
	sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer scancel()
	srv.Shutdown(sctx)
	cancel()
	select {
	case <-monDone:
	case <-sctx.Done():
	}
	select {
	case <-jobsDone:
	case <-sctx.Done():
	}
	pool.CloseAll()
	c.Keys.Seal()
	return nil
}

func maintenance(ctx context.Context, ws *web.Server, upd *selfupdate.Checker, log *slog.Logger) {
	gc := time.NewTicker(5 * time.Minute)
	defer gc.Stop()
	first := time.NewTimer(time.Minute)
	defer first.Stop()
	daily := time.NewTicker(24 * time.Hour)
	defer daily.Stop()
	check := func() {
		if st := upd.Check(); st.Err != "" {
			log.Warn("update check failed", "err", st.Err)
		} else if st.Available {
			log.Info("a new Catherium release is available", "release", st.Latest.Tag)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-gc.C:
			ws.GC()
		case <-first.C:
			check()
		case <-daily.C:
			check()
		}
	}
}

// log2std routes net/http's internal errors (TLS handshake noise) to debug.
func log2std(l *slog.Logger) *log.Logger {
	return slog.NewLogLogger(l.Handler(), slog.LevelDebug)
}

// sdNotify implements the systemd notify protocol (Type=notify).
func sdNotify(state string) {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return
	}
	if strings.HasPrefix(sock, "@") {
		sock = "\x00" + sock[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		return
	}
	defer conn.Close()
	conn.Write([]byte(state))
}
