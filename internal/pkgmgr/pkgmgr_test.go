package pkgmgr

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	out := "Hit:1 http://archive.ubuntu.com noble InRelease\n@@version 1\n@@manager apt\n" +
		"@@pkg tar 1.35+dfsg-3ubuntu0.4 1.35+dfsg-3ubuntu0.5 1\n" +
		"@@pkg tzdata 2026e-0ubuntu0.24.04.1 2026f-0ubuntu0.24.04.1 0\n" +
		"@@pkg bad;name 1 2 0\n@@pkg tar 1 2 0\n@@pkg new-only - 1.0 0\n@@reboot 1\n"
	r, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if r.Manager != "apt" || r.Version != 1 || !r.Reboot || len(r.Packages) != 3 || r.Security() != 1 {
		t.Fatalf("%+v", r)
	}
	if r.Packages[0] != (Package{Name: "tar", Current: "1.35+dfsg-3ubuntu0.4", New: "1.35+dfsg-3ubuntu0.5", Security: true}) || r.Packages[2].Current != "" {
		t.Errorf("%+v", r.Packages)
	}
	if _, err := Parse("garbage"); err == nil {
		t.Error("garbage accepted")
	}
	if reboot, found := ParseReboot("x\n@@reboot 1\n"); !reboot || !found {
		t.Error("reboot line not found")
	}
}

func TestClassify(t *testing.T) {
	if Classify(0, "") != nil {
		t.Error("exit 0")
	}
	for _, s := range []string{"sudo: a password is required", "sudo: not found", "sh: 1: exec: /usr/local/sbin/catherium-pkg: not found"} {
		if !errors.Is(Classify(1, s), ErrNotEnabled) {
			t.Errorf("%q not classified as not enabled", s)
		}
	}
	if !errors.Is(Classify(3, "no supported package manager (apt, ...) found"), ErrUnsupported) {
		t.Error("unsupported")
	}
	if err := Classify(2, "E: Could not get lock"); err == nil || !strings.Contains(err.Error(), "Could not get lock") {
		t.Error(err)
	}
}

func TestSetupScript(t *testing.T) {
	s, err := SetupScript("catherium")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"$U ALL=(root) NOPASSWD: /usr/local/sbin/catherium-pkg check, /usr/local/sbin/catherium-pkg upgrade,", "U=catherium\n", "visudo -cf", "CATHERIUM_PKG_EOF", "VERSION="} {
		if !strings.Contains(s, want) {
			t.Errorf("setup script lacks %q", want)
		}
	}
	if _, err := SetupScript("root"); err == nil {
		t.Error("root accepted")
	}
	if _, err := SetupScript("a b"); err == nil {
		t.Error("bad user accepted")
	}
	if Version < 1 {
		t.Error("version")
	}
	if !strings.Contains(Command(ActionCheck), "sudo -n /usr/local/sbin/catherium-pkg check") {
		t.Error(Command(ActionCheck))
	}
}

// The wrapper must stay plain POSIX sh; shellcheck runs when installed.
func TestShellcheck(t *testing.T) {
	if _, err := exec.LookPath("shellcheck"); err != nil {
		t.Skip("shellcheck not installed")
	}
	if out, err := exec.Command("shellcheck", "-s", "sh", "catherium-pkg.sh").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	b, _ := os.ReadFile("catherium-pkg.sh")
	if out, err := exec.Command("sh", "-n", "-c", string(b)).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
