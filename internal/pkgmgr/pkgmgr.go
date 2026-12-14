// Package pkgmgr contains catherium-pkg, the small root-owned wrapper that
// lets Catherium's service user check for and install package updates
// through one narrow sudo rule, and parses its output.
package pkgmgr

import (
	_ "embed"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Script is the wrapper, installed as WrapperPath.
//
//go:embed catherium-pkg.sh
var Script string

// WrapperPath is where the enable command installs the wrapper.
const WrapperPath = "/usr/local/sbin/catherium-pkg"

// SudoersPath is the sudoers drop-in written by the enable command.
const SudoersPath = "/etc/sudoers.d/catherium"

// Version of the embedded wrapper; Catherium asks to re-run the enable
// command when a system runs an older one.
var Version = func() int {
	m := regexp.MustCompile(`(?m)^VERSION=(\d+)$`).FindStringSubmatch(Script)
	if m == nil {
		panic("catherium-pkg.sh has no VERSION")
	}
	var v int
	fmt.Sscan(m[1], &v)
	return v
}()

// Actions the wrapper accepts. Each one is listed in the sudoers rule.
const (
	ActionCheck           = "check"
	ActionUpgrade         = "upgrade"
	ActionUpgradeSecurity = "upgrade-security"
	ActionReboot          = "reboot"
	ActionVersion         = "version"
)

var actions = []string{ActionCheck, ActionUpgrade, ActionUpgradeSecurity, ActionReboot, ActionVersion}

// Command returns the shell command that runs the wrapper with action as
// root: through sudo for the service user, directly when logged in as root.
func Command(action string) string {
	return fmt.Sprintf(`if [ "$(id -u)" = 0 ]; then exec %[1]s %[2]s; else exec sudo -n %[1]s %[2]s; fi`, WrapperPath, action)
}

// Error messages of a missing or unusable wrapper, as shown in the UI.
var (
	ErrNotEnabled  = errors.New("update management is not enabled on this system: run the enable command shown on the Updates page")
	ErrUnsupported = errors.New("no supported package manager (apt, dnf, yum, zypper, apk) found")
)

// Classify turns the exit code and stderr of a wrapper run into a helpful
// error (nil when the code is 0).
func Classify(exit int, stderr string) error {
	switch {
	case exit == 0:
		return nil
	case exit == 3 && strings.Contains(stderr, "no supported package manager"):
		return ErrUnsupported
	case strings.Contains(stderr, "a password is required"), strings.Contains(stderr, "a terminal is required"),
		strings.Contains(stderr, "not allowed to execute"), strings.Contains(stderr, "is not in the sudoers"),
		strings.Contains(stderr, "sudo: not found"), strings.Contains(stderr, "sudo: command not found"),
		strings.Contains(stderr, WrapperPath+": not found"), strings.Contains(stderr, "No such file or directory") && strings.Contains(stderr, WrapperPath),
		exit == 127:
		return ErrNotEnabled
	}
	msg := strings.TrimSpace(stderr)
	if len(msg) > 500 {
		msg = "…" + msg[len(msg)-500:]
	}
	if msg == "" {
		msg = "no error output"
	}
	return fmt.Errorf("catherium-pkg failed (exit code %d): %s", exit, msg)
}

// Package is one available update.
type Package struct {
	Name     string `json:"name"`
	Current  string `json:"current,omitempty"`
	New      string `json:"new"`
	Security bool   `json:"security,omitempty"`
}

// Report is the parsed output of "catherium-pkg check".
type Report struct {
	Version  int // of the wrapper
	Manager  string
	Packages []Package
	Reboot   bool
}

// Security counts the security updates.
func (r Report) Security() int {
	n := 0
	for _, p := range r.Packages {
		if p.Security {
			n++
		}
	}
	return n
}

var fieldRe = regexp.MustCompile(`^[A-Za-z0-9_.:+~^@%-]{1,200}$`)

// Parse reads the "@@" lines of the wrapper's output and ignores the rest.
func Parse(out string) (Report, error) {
	var r Report
	seenManager := false
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "@@version":
			if len(f) == 2 {
				fmt.Sscan(f[1], &r.Version)
			}
		case "@@manager":
			if len(f) == 2 {
				r.Manager, seenManager = f[1], true
			}
		case "@@pkg":
			if len(f) != 5 || !fieldRe.MatchString(f[1]) || !fieldRe.MatchString(f[3]) || seen[f[1]] {
				continue
			}
			p := Package{Name: f[1], New: f[3], Security: f[4] == "1"}
			if f[2] != "-" && fieldRe.MatchString(f[2]) {
				p.Current = f[2]
			}
			seen[p.Name] = true
			r.Packages = append(r.Packages, p)
		case "@@reboot":
			r.Reboot = len(f) == 2 && f[1] == "1"
		}
	}
	if !seenManager {
		return r, errors.New("unexpected output from catherium-pkg (no @@manager line)")
	}
	return r, nil
}

// ParseReboot finds the "@@reboot" line in the output of an upgrade.
func ParseReboot(out string) (reboot, found bool) {
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "@@reboot" {
			reboot, found = f[1] == "1", true
		}
	}
	return
}

var userRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// SetupScript returns the copy-and-paste command that installs the wrapper
// and the sudoers rule for user. It is idempotent and checks the sudoers
// file with visudo before it activates it.
func SetupScript(user string) (string, error) {
	if !userRe.MatchString(user) {
		return "", errors.New("invalid service user name")
	}
	if user == "root" {
		return "", errors.New("the system is managed as root: no sudo rule is needed, install only the wrapper")
	}
	if strings.Contains(Script, "CATHERIUM_PKG_EOF") {
		return "", errors.New("wrapper contains the heredoc delimiter")
	}
	var rule []string
	for _, a := range actions {
		rule = append(rule, WrapperPath+" "+a)
	}
	var b strings.Builder
	fmt.Fprintf(&b, `sudo sh -eu <<'CATHERIUM_UPDATES'
# Catherium: enable update management for the user %[1]q.
# Installs %[2]s (root-owned, fixed actions only) and allows
# %[1]q to run exactly these actions as root, nothing else.
U=%[1]s
command -v sudo >/dev/null 2>&1 || { echo "sudo is not installed: install it first (apt install sudo / dnf install sudo / apk add sudo)." >&2; exit 1; }
id "$U" >/dev/null 2>&1 || { echo "User $U does not exist: run Catherium's setup command first." >&2; exit 1; }
mkdir -p /usr/local/sbin
T=$(mktemp /usr/local/sbin/.catherium-pkg.XXXXXX)
cat > "$T" <<'CATHERIUM_PKG_EOF'
%[3]sCATHERIUM_PKG_EOF
chown root:root "$T"
chmod 0755 "$T"
mv -f "$T" %[2]s
S=$(mktemp /etc/sudoers.d/.catherium.XXXXXX)
cat > "$S" <<CATHERIUM_SUDO_EOF
# Managed by Catherium: package updates only. Remove this file to revoke.
Defaults:$U !requiretty
$U ALL=(root) NOPASSWD: %[4]s
CATHERIUM_SUDO_EOF
chmod 0440 "$S"
if command -v visudo >/dev/null 2>&1 && ! visudo -cf "$S" >/dev/null; then rm -f "$S"; echo "visudo rejected the rule; nothing was changed." >&2; exit 1; fi
mv -f "$S" %[5]s
echo
echo "Update management is enabled for $U: $(%[2]s version)"
CATHERIUM_UPDATES
`, user, WrapperPath, Script, strings.Join(rule, ", "), SudoersPath)
	return b.String(), nil
}

// RootSetupScript installs only the wrapper, for systems managed as root.
func RootSetupScript() string {
	return fmt.Sprintf(`sh -eu <<'CATHERIUM_UPDATES'
mkdir -p /usr/local/sbin
T=$(mktemp /usr/local/sbin/.catherium-pkg.XXXXXX)
cat > "$T" <<'CATHERIUM_PKG_EOF'
%sCATHERIUM_PKG_EOF
chown root:root "$T"; chmod 0755 "$T"; mv -f "$T" %s
echo "catherium-pkg installed."
CATHERIUM_UPDATES
`, Script, WrapperPath)
}

// RemoveScript revokes update management.
func RemoveScript() string {
	return fmt.Sprintf("sudo rm -f %s %s", SudoersPath, WrapperPath)
}
