package onboard

import (
	"os/exec"
	"strings"
	"testing"
)

const pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGVxZ2Nv7zN4b1Yb3Q2v3m5lX0lH6y8y1a2b3c4d5e6f catherium@test"

func TestAuthorizedKeyLine(t *testing.T) {
	l, err := AuthorizedKeyLine(Params{PublicKey: pub, Sources: []string{"192.168.1.5", "10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(l, `from="192.168.1.5,10.0.0.0/8",restrict,pty ssh-ed25519 AAAA`) || strings.Contains(l, "catherium@test") {
		t.Fatalf("line %q", l)
	}
	if _, err := AuthorizedKeyLine(Params{PublicKey: pub, Sources: []string{`1.2.3.4" ,command="sh`}}); err == nil {
		t.Fatal("option injection accepted")
	}
	if _, err := AuthorizedKeyLine(Params{PublicKey: "ssh-ed25519 AAAA' ; rm -rf /"}); err == nil {
		t.Fatal("bad key accepted")
	}
}

func TestSetupScriptSyntax(t *testing.T) {
	s, err := SetupScript(Params{SystemName: "pve-01; rm -rf /", User: "catherium", PublicKey: pub})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(s, "rm -rf") {
		t.Fatal("system name not sanitised")
	}
	// The script body (inside the heredoc) must be valid POSIX sh.
	body := s[strings.Index(s, "\n")+1 : strings.LastIndex(s, "CATHERIUM_SETUP")]
	for _, shell := range []string{"sh", "bash"} {
		cmd := exec.Command(shell, "-n")
		cmd.Stdin = strings.NewReader(body)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s -n: %v: %s", shell, err, out)
		}
	}
	if _, err := SetupScript(Params{User: "root; id", PublicKey: pub}); err == nil {
		t.Fatal("bad user accepted")
	}
}
