package core_test

import (
	"strings"
	"testing"
	"time"

	"github.com/ArgonHC/Catherium/internal/auth"
	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/testutil"
)

var actor = core.Actor{Name: "test", IP: "127.0.0.1"}

func TestSealUnseal(t *testing.T) {
	c, rk := testutil.NewCore(t)
	if !c.Keys.Unsealed() {
		t.Fatal("should be unsealed")
	}
	c.Seal(actor)
	if _, err := c.SSHSigner(); err == nil {
		t.Fatal("signer available while sealed")
	}
	if err := c.Unseal(actor, "wrong passphrase!!"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	if err := c.Unseal(actor, strings.ToLower(rk)); err != nil {
		t.Fatalf("recovery key: %v", err)
	}
	if _, err := c.SSHSigner(); err != nil {
		t.Fatal(err)
	}
	if err := c.ChangePassphrase(actor, testutil.Passphrase, "a brand new passphrase"); err != nil {
		t.Fatal(err)
	}
	c.Seal(actor)
	if err := c.Unseal(actor, testutil.Passphrase); err == nil {
		t.Fatal("old passphrase still works")
	}
	if err := c.Unseal(actor, "a brand new passphrase"); err != nil {
		t.Fatal(err)
	}
	if _, err := core.RecoverAppKey(c.DB, rk); err != nil {
		t.Fatalf("recover app key: %v", err)
	}
}

func TestLoginFlow(t *testing.T) {
	c, _ := testutil.NewCore(t)
	if _, err := c.CheckPassword(actor, "nobody", "x"); err != core.ErrBadLogin {
		t.Fatal("unknown user")
	}
	u, err := c.CheckPassword(actor, "ADMIN", testutil.Password)
	if err != nil {
		t.Fatalf("case-insensitive username: %v", err)
	}
	secret := auth.NewTOTPSecret()
	code, _ := auth.TOTPCode(secret, time.Now().Unix()/30)
	codes, err := c.EnableTOTP(actor, u.ID, secret, code)
	if err != nil || len(codes) != 10 {
		t.Fatalf("enable totp: %v", err)
	}
	if err := c.CheckSecondFactor(actor, u.ID, code); err == nil {
		t.Fatal("TOTP code replay accepted")
	}
	if err := c.CheckSecondFactor(actor, u.ID, codes[0]); err != nil {
		t.Fatalf("recovery code: %v", err)
	}
	if err := c.CheckSecondFactor(actor, u.ID, codes[0]); err == nil {
		t.Fatal("recovery code reused")
	}
	// Lockout after repeated failures.
	for range 8 {
		c.CheckPassword(actor, "admin", "wrong password")
	}
	if _, err := c.CheckPassword(actor, "admin", testutil.Password); err == nil {
		t.Fatal("locked account accepted the right password")
	}
}

func TestUsers(t *testing.T) {
	c, _ := testutil.NewCore(t)
	admin, _ := c.UserByName("admin")
	if err := c.SetUserDisabled(actor, admin.ID, true); err == nil {
		t.Fatal("last active user disabled")
	}
	u, err := c.CreateUser(actor, "jan", "another good password")
	if err != nil || !u.MustChangePassword {
		t.Fatalf("create: %v", err)
	}
	if _, err := c.CreateUser(actor, "JAN", "another good password"); err == nil {
		t.Fatal("duplicate (case-insensitive) user accepted")
	}
	if _, err := c.CreateUser(actor, "../x", "another good password"); err == nil {
		t.Fatal("invalid username accepted")
	}
	if err := c.ChangePassword(actor, u.ID, "another good password", "my own new password"); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteUser(actor, u.ID); err != nil {
		t.Fatal(err)
	}
}

func TestSystemsAndSecrets(t *testing.T) {
	c, _ := testutil.NewCore(t)
	in := core.SystemInput{Name: "nas", Address: "192.168.1.20", Port: 22, Username: "admin", AuthMethod: core.AuthPassword, Secret: "pw", Tags: "NAS, qnap, nas", Enabled: true, SSHEnabled: true}
	s, err := c.CreateSystem(actor, in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(s.Tags, ",") != "nas,qnap" || !s.HasSecret {
		t.Fatalf("system %+v", s)
	}
	creds, err := c.SystemCredentials(s)
	if err != nil || creds.Password != "pw" {
		t.Fatalf("credentials: %v", err)
	}
	var raw []byte
	c.DB.QueryRow(`SELECT secret FROM systems WHERE id = ?`, s.ID).Scan(&raw)
	if strings.Contains(string(raw), "pw\"") {
		t.Fatal("secret stored in plain text")
	}
	for _, bad := range []core.SystemInput{
		{Name: "x", Address: "host;rm", Username: "u", SSHEnabled: true, AuthMethod: core.AuthCatheriumKey},
		{Name: "x y", Address: "h", Username: "u", SSHEnabled: true, AuthMethod: core.AuthCatheriumKey},
		{Name: "x", Address: "h", Username: "-oProxyCommand=x", SSHEnabled: true, AuthMethod: core.AuthCatheriumKey},
		{Name: "x", Address: "h", Port: 70000, Username: "u", SSHEnabled: true, AuthMethod: core.AuthCatheriumKey},
		{Name: "x", Address: "h", Username: "u", SSHEnabled: true, AuthMethod: core.AuthPrivateKey, Secret: "not a key"},
	} {
		if _, err := c.CreateSystem(actor, bad); err == nil {
			t.Fatalf("invalid input accepted: %+v", bad)
		}
	}
	// Changing the address resets the trusted host key.
	c.DB.Exec(`UPDATE systems SET host_key = 'ssh-ed25519 AAAA', host_key_status = 'trusted' WHERE id = ?`, s.ID)
	in.Address, in.Secret = "192.168.1.21", ""
	if err := c.UpdateSystem(actor, s.ID, in); err != nil {
		t.Fatal(err)
	}
	s, _ = c.System(s.ID)
	if s.HostKeyStatus != core.HostKeyUnknown || s.HostKey != "" {
		t.Fatal("host key kept after address change")
	}
	c.Seal(actor)
	if _, err := c.CreateSystem(actor, core.SystemInput{Name: "y", Address: "h", Username: "u", AuthMethod: core.AuthPassword, Secret: "pw", SSHEnabled: true}); err == nil {
		t.Fatal("secret stored while sealed")
	}
}

func TestAuditChain(t *testing.T) {
	c, _ := testutil.NewCore(t)
	for i := range 5 {
		c.Audit(actor, "test", "t", strings.Repeat("x", i), nil)
	}
	n, broken, err := c.AuditVerify()
	if err != nil || broken != 0 || n < 5 {
		t.Fatalf("verify: %d %d %v", n, broken, err)
	}
	c.DB.Exec(`UPDATE audit SET detail = 'forged' WHERE seq = 3`)
	if _, broken, _ := c.AuditVerify(); broken != 3 {
		t.Fatalf("tampering not detected (broken=%d)", broken)
	}
	c.DB.Exec(`DELETE FROM audit WHERE seq = 3`)
	if _, broken, _ := c.AuditVerify(); broken == 0 {
		t.Fatal("deletion not detected")
	}
}

func TestSettings(t *testing.T) {
	c, _ := testutil.NewCore(t)
	s := c.Settings()
	s.SourceAddresses = "192.168.1.5 10.0.0.0/8,"
	if err := c.SaveSettings(actor, s); err != nil {
		t.Fatal(err)
	}
	if got := c.Settings().SourceList(); strings.Join(got, ",") != "192.168.1.5,10.0.0.0/8" {
		t.Fatalf("sources %v", got)
	}
	s.SourceAddresses = `1.2.3.4",command="x`
	if err := c.SaveSettings(actor, s); err == nil {
		t.Fatal("invalid source accepted")
	}
	s.SourceAddresses, s.ServiceUser = "", "Root!"
	if err := c.SaveSettings(actor, s); err == nil {
		t.Fatal("invalid user accepted")
	}
}
