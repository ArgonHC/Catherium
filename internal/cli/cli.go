// Package cli implements the catherium command line.
package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/ArgonHC/Catherium/internal/app"
	"github.com/ArgonHC/Catherium/internal/buildinfo"
	"github.com/ArgonHC/Catherium/internal/config"
	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/store"
)

const usage = `Catherium – web-based manager for Linux servers, VMs, containers and NAS systems

Usage: catherium [--config FILE] COMMAND [options]

Commands:
  serve                      run the service (used by systemd)
  setup                      initialise: first user, unseal passphrase, recovery key
  migrate                    apply database migrations
  is-setup                   exit 0 if setup has run, 78 otherwise (for scripts)
  backup --output FILE       write a consistent copy of the database
  version                    print the version
  doctor                     check configuration, files and permissions

  user list                  list users
  user add NAME              add a user (prompts for the initial password)
  user reset NAME            set a new initial password and reset TOTP
  user enable NAME           enable a user and clear a lockout

  keyslot add-credential     create a systemd credential for automatic unseal
  recover-app-key            restore a lost app key with the passphrase or recovery key
  audit verify               verify the audit log hash chain

The configuration file defaults to ` + config.DefaultPath + ` ($CATHERIUM_CONFIG).
`

type ctx struct {
	cfgPath string
	cfg     *config.Config
}

// Main runs the command line and returns the exit code.
func Main(args []string) int {
	gfs := flag.NewFlagSet("catherium", flag.ContinueOnError)
	gfs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	cfgPath := gfs.String("config", envOr("CATHERIUM_CONFIG", config.DefaultPath), "configuration file")
	if err := gfs.Parse(args); err != nil {
		return 2
	}
	rest := gfs.Args()
	if len(rest) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	c := &ctx{cfgPath: *cfgPath}
	cmd, cargs := rest[0], rest[1:]
	if (cmd == "user" || cmd == "keyslot" || cmd == "audit") && len(cargs) > 0 {
		cmd, cargs = cmd+" "+cargs[0], cargs[1:]
	}
	fn, ok := commands[cmd]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if err := fn(c, cargs); err != nil {
		if errors.Is(err, app.ErrNotSetup) {
			fmt.Fprintln(os.Stderr, "catherium:", err)
			return 78
		}
		fmt.Fprintln(os.Stderr, "catherium:", err)
		return 1
	}
	return 0
}

var commands map[string]func(*ctx, []string) error

func init() {
	commands = map[string]func(*ctx, []string) error{
		"serve": cmdServe, "setup": cmdSetup, "migrate": cmdMigrate, "is-setup": cmdIsSetup, "backup": cmdBackup, "version": cmdVersion, "doctor": cmdDoctor,
		"user list": cmdUserList, "user add": cmdUserAdd, "user reset": cmdUserReset, "user enable": cmdUserEnable,
		"keyslot add-credential": cmdKeyslotAddCredential, "recover-app-key": cmdRecoverAppKey, "audit verify": cmdAuditVerify,
		"help": func(*ctx, []string) error { fmt.Print(usage); return nil },
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func newFlags(name string) *flag.FlagSet {
	return flag.NewFlagSet(name, flag.ContinueOnError)
}

func (c *ctx) config() (*config.Config, error) {
	if c.cfg != nil {
		return c.cfg, nil
	}
	cfg, err := config.Load(c.cfgPath)
	if err != nil {
		return nil, err
	}
	c.cfg = cfg
	return cfg, nil
}

// openCore opens the database read-write with the app key.
func (c *ctx) openCore(appKeyFlag string) (*core.Core, func(), error) {
	cfg, err := c.config()
	if err != nil {
		return nil, nil, err
	}
	key, err := app.LoadAppKey(cfg, appKeyFlag)
	if err != nil {
		return nil, nil, err
	}
	db, err := store.Open(cfg.Server.DataDir, false)
	if err != nil {
		return nil, nil, err
	}
	co, err := core.New(db, key, app.NewLogger("warn"))
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	return co, func() {
		db.Close()
		fixOwnership(cfg.Server.DataDir)
	}, nil
}

// fixOwnership gives files that root created in the data directory to the
// directory's owner (the service user), so the service can open them.
func fixOwnership(dir string) {
	if os.Geteuid() != 0 {
		return
	}
	st, err := os.Stat(dir)
	if err != nil {
		return
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid == 0 {
		return
	}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil {
			os.Lchown(p, int(sys.Uid), int(sys.Gid))
		}
		return nil
	})
}

func cmdServe(c *ctx, args []string) error {
	cfg, err := c.config()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return app.Serve(ctx, cfg, app.NewLogger(cfg.Log.Level))
}

func cmdVersion(c *ctx, args []string) error {
	fmt.Printf("catherium %s (commit %s)\n", buildinfo.Version, buildinfo.Commit)
	return nil
}

func cmdMigrate(c *ctx, args []string) error {
	cfg, err := c.config()
	if err != nil {
		return err
	}
	db, err := store.Open(cfg.Server.DataDir, false)
	if err != nil {
		return err
	}
	defer fixOwnership(cfg.Server.DataDir)
	defer db.Close()
	before, _ := db.SchemaVersion()
	if err := db.Migrate(); err != nil {
		return err
	}
	after, _ := db.SchemaVersion()
	fmt.Printf("database schema %d -> %d\n", before, after)
	return nil
}

func cmdIsSetup(c *ctx, args []string) error {
	cfg, err := c.config()
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(cfg.Server.DataDir, store.FileName)); err != nil {
		return app.ErrNotSetup
	}
	db, err := store.Open(cfg.Server.DataDir, true)
	if err != nil {
		return err
	}
	defer db.Close()
	var v []byte
	if err := db.QueryRow(`SELECT value FROM meta WHERE key = 'setup_complete'`).Scan(&v); err != nil || string(v) != "1" {
		return app.ErrNotSetup
	}
	fmt.Println("set up")
	return nil
}

// cmdBackup writes a transactionally consistent copy of the database with
// VACUUM INTO. It works while the service runs. The copy holds only
// encrypted secrets; restoring it needs the app key and the unseal
// passphrase (or recovery key).
func cmdBackup(c *ctx, args []string) error {
	fs := newFlags("backup")
	out := fs.String("output", "", "destination file (must not exist)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("--output is required")
	}
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%s already exists", *out)
	}
	cfg, err := c.config()
	if err != nil {
		return err
	}
	db, err := store.Open(cfg.Server.DataDir, false)
	if err != nil {
		return err
	}
	defer fixOwnership(cfg.Server.DataDir)
	defer db.Close()
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	if _, err := db.Exec(`VACUUM INTO ?`, *out); err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	fmt.Println("database copied to", *out)
	return nil
}

func cmdSetup(c *ctx, args []string) error {
	fs := newFlags("setup")
	admin := fs.String("admin", "", "username of the first user")
	recoveryOut := fs.String("recovery-key-file", "", "also write the recovery key to this file (mode 0600)")
	yes := fs.Bool("yes", false, "do not wait for confirmation after showing the recovery key")
	akf := fs.String("app-key-file", "", "app key file (default: server.app_key_file)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := c.config()
	if err != nil {
		return err
	}
	if _, err := app.LoadAppKey(cfg, *akf); err != nil {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return err
		}
		if err := app.WriteAppKey(cfg, *akf, key); err != nil {
			return fmt.Errorf("creating the app key: %w", err)
		}
		fmt.Fprintln(os.Stderr, "Created a new app key.")
	}
	co, done, err := c.openCore(*akf)
	if err != nil {
		return err
	}
	defer done()
	if err := co.DB.Migrate(); err != nil {
		return err
	}
	if co.IsSetup() {
		return errors.New("Catherium is already set up")
	}
	interactive := isTerminal(os.Stdin.Fd())
	if interactive {
		fmt.Fprintf(os.Stderr, "\nCatherium setup for %s\n\n", cfg.Server.BaseURL)
	}
	if *admin == "" {
		*admin = "admin"
		if interactive {
			*admin = readLine("First username", "admin")
		}
	}
	pw, err := secretFromEnvOrPrompt("CATHERIUM_ADMIN_PASSWORD", "Password for "+*admin+" (12+ characters)", true)
	if err != nil {
		return err
	}
	if interactive {
		fmt.Fprintln(os.Stderr, "\nThe unseal passphrase decrypts the stored SSH keys and passwords after every restart (16+ characters).")
	}
	pass, err := secretFromEnvOrPrompt("CATHERIUM_UNSEAL_PASSPHRASE", "Unseal passphrase", true)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "\nDeriving keys …")
	rk, err := co.Setup(core.SetupParams{AdminUsername: *admin, AdminPassword: pw, Passphrase: pass})
	if err != nil {
		return err
	}
	if *recoveryOut != "" {
		if err := os.WriteFile(*recoveryOut, []byte(rk+"\n"), 0o600); err != nil {
			return err
		}
	}
	fmt.Printf(`
==============================================================================
 RECOVERY KEY: store it offline (password manager, printed in a safe).
 It unseals Catherium and restores the app key if the passphrase is lost.
 It is shown only once.

   %s
==============================================================================
`, rk)
	if interactive && !*yes {
		readLine("\nPress Enter once the recovery key is stored safely", "")
	}
	fmt.Printf(`
Setup complete.
  Web interface: %s   (user %q; you set up TOTP at the first sign-in)
Next: systemctl start catherium, open the web interface and unseal it.
`, cfg.Server.BaseURL, *admin)
	return nil
}

func cmdUserList(c *ctx, args []string) error {
	co, done, err := c.openCore("")
	if err != nil {
		return err
	}
	defer done()
	users, err := co.Users()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "USERNAME\tSTATUS\tTOTP\tLAST SIGN-IN")
	for _, u := range users {
		st := "active"
		switch {
		case u.Disabled:
			st = "disabled"
		case time.Now().Before(u.LockedUntil):
			st = "locked"
		}
		last := "never"
		if !u.LastLogin.IsZero() {
			last = u.LastLogin.Local().Format("2006-01-02 15:04")
		}
		fmt.Fprintf(tw, "%s\t%s\t%v\t%s\n", u.Username, st, u.TOTPEnabled, last)
	}
	return tw.Flush()
}

func userArg(args []string) (string, error) {
	if len(args) != 1 {
		return "", errors.New("expected exactly one username")
	}
	return args[0], nil
}

func cliActor() core.Actor {
	name := "cli"
	if u := os.Getenv("SUDO_USER"); u != "" {
		name = "cli:" + u
	} else if u := os.Getenv("USER"); u != "" {
		name = "cli:" + u
	}
	return core.Actor{Name: name, IP: "local"}
}

func cmdUserAdd(c *ctx, args []string) error {
	name, err := userArg(args)
	if err != nil {
		return err
	}
	co, done, err := c.openCore("")
	if err != nil {
		return err
	}
	defer done()
	pw, err := secretFromEnvOrPrompt("CATHERIUM_USER_PASSWORD", "Initial password for "+name, true)
	if err != nil {
		return err
	}
	if _, err := co.CreateUser(cliActor(), name, pw); err != nil {
		return err
	}
	fmt.Printf("User %s created. They set up TOTP and a new password at the first sign-in.\n", name)
	return nil
}

func cmdUserReset(c *ctx, args []string) error {
	name, err := userArg(args)
	if err != nil {
		return err
	}
	co, done, err := c.openCore("")
	if err != nil {
		return err
	}
	defer done()
	u, err := co.UserByName(name)
	if err != nil {
		return fmt.Errorf("user %q: %w", name, err)
	}
	pw, err := secretFromEnvOrPrompt("CATHERIUM_USER_PASSWORD", "New initial password for "+name, true)
	if err != nil {
		return err
	}
	if err := co.ResetUser(cliActor(), u.ID, pw); err != nil {
		return err
	}
	fmt.Printf("Password and TOTP of %s reset. Restart the service to end existing sessions: systemctl restart catherium\n", name)
	return nil
}

func cmdUserEnable(c *ctx, args []string) error {
	name, err := userArg(args)
	if err != nil {
		return err
	}
	co, done, err := c.openCore("")
	if err != nil {
		return err
	}
	defer done()
	u, err := co.UserByName(name)
	if err != nil {
		return fmt.Errorf("user %q: %w", name, err)
	}
	if err := co.SetUserDisabled(cliActor(), u.ID, false); err != nil {
		return err
	}
	fmt.Printf("User %s is enabled and unlocked.\n", name)
	return nil
}

func cmdKeyslotAddCredential(c *ctx, args []string) error {
	fs := newFlags("keyslot add-credential")
	out := fs.String("output", "/etc/catherium/credentials/"+app.UnsealCredential+".cred", "credential file (systemd-creds)")
	withKey := fs.String("with-key", "host+tpm2", "systemd-creds key binding: host+tpm2, tpm2 or host")
	if err := fs.Parse(args); err != nil {
		return err
	}
	co, done, err := c.openCore("")
	if err != nil {
		return err
	}
	defer done()
	secret, err := secretFromEnvOrPrompt("CATHERIUM_UNSEAL_PASSPHRASE", "Unseal passphrase or recovery key", false)
	if err != nil {
		return err
	}
	cred := make([]byte, 32)
	if _, err := rand.Read(cred); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o700); err != nil {
		return err
	}
	switch *withKey {
	case "host+tpm2", "tpm2", "host":
	default:
		return fmt.Errorf("--with-key must be host+tpm2, tpm2 or host")
	}
	cmd := exec.Command("systemd-creds", "encrypt", "--with-key="+*withKey, "--name="+app.UnsealCredential, "-", *out)
	cmd.Stdin = strings.NewReader(hex.EncodeToString(cred))
	if o, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("systemd-creds encrypt: %v: %s", err, o)
	}
	host, _ := os.Hostname()
	if err := co.AddCredentialSlot(cliActor(), secret, cred, "systemd credential on "+host); err != nil {
		os.Remove(*out)
		return err
	}
	fmt.Printf(`Credential written to %s.
Enable automatic unseal with a drop-in:
  sudo systemctl edit catherium
    [Service]
    LoadCredentialEncrypted=%s:%s
Then: sudo systemctl restart catherium
Note: anyone who can boot this machine can then use the stored credentials.
`, *out, app.UnsealCredential, *out)
	return nil
}

func cmdRecoverAppKey(c *ctx, args []string) error {
	fs := newFlags("recover-app-key")
	out := fs.String("output", "", "where to write the app key (default: server.app_key_file)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := c.config()
	if err != nil {
		return err
	}
	db, err := store.Open(cfg.Server.DataDir, false)
	if err != nil {
		return err
	}
	defer db.Close()
	secret, err := secretFromEnvOrPrompt("CATHERIUM_UNSEAL_PASSPHRASE", "Unseal passphrase or recovery key", false)
	if err != nil {
		return err
	}
	key, err := core.RecoverAppKey(db, secret)
	if err != nil {
		return err
	}
	if err := app.WriteAppKey(cfg, *out, key); err != nil {
		return err
	}
	fmt.Println("App key restored.")
	return nil
}

func cmdAuditVerify(c *ctx, args []string) error {
	co, done, err := c.openCore("")
	if err != nil {
		return err
	}
	defer done()
	n, broken, err := co.AuditVerify()
	if err != nil {
		return err
	}
	if broken != 0 {
		return fmt.Errorf("audit chain BROKEN at entry %d (of %d)", broken, n)
	}
	fmt.Printf("audit chain intact: %d entries\n", n)
	return nil
}

func cmdDoctor(c *ctx, args []string) error {
	ok := true
	report := func(good bool, msg string, a ...any) {
		mark := "ok  "
		if !good {
			mark, ok = "FAIL", false
		}
		fmt.Printf("[%s] %s\n", mark, fmt.Sprintf(msg, a...))
	}
	cfg, err := c.config()
	report(err == nil, "configuration %s %s", c.cfgPath, errText(err))
	if err != nil {
		return errors.New("fix the configuration first")
	}
	st, err := os.Stat(cfg.Server.DataDir)
	report(err == nil && st.IsDir(), "data directory %s %s", cfg.Server.DataDir, errText(err))
	if err == nil {
		report(st.Mode().Perm()&0o077 == 0, "data directory permissions %v (expected 0700)", st.Mode().Perm())
	}
	key, err := app.LoadAppKey(cfg, "")
	report(err == nil, "app key %s", errText(err))
	db, err := store.Open(cfg.Server.DataDir, true)
	report(err == nil, "database %s", errText(err))
	if err == nil {
		defer db.Close()
		report(db.CheckSchema() == nil, "database schema %s", errText(db.CheckSchema()))
		if key != nil {
			co, _ := core.New(db, key, app.NewLogger("error"))
			report(co.IsSetup(), "setup completed")
			report(co.CheckAppKey() == nil, "app key matches the database %s", errText(co.CheckAppKey()))
			if n, broken, err := co.AuditVerify(); err == nil {
				report(broken == 0, "audit chain (%d entries)", n)
			}
		}
	}
	if !ok {
		return errors.New("some checks failed")
	}
	return nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return "– " + err.Error()
}
