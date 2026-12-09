// Package onboard generates the copy-and-paste commands that prepare a
// managed system for Catherium: a dedicated service user that can only log
// in with Catherium's SSH key.
package onboard

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Params for the setup script.
type Params struct {
	SystemName string   // shown in a comment
	User       string   // service user, e.g. "catherium"
	PublicKey  string   // Catherium's key in authorized_keys format
	Sources    []string // optional from= restriction (IPs or CIDRs)
}

var (
	userRe   = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	keyRe    = regexp.MustCompile(`^(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|ssh-rsa) [A-Za-z0-9+/=]+$`)
	sourceRe = regexp.MustCompile(`^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$`)
	nameRe   = regexp.MustCompile(`[^A-Za-z0-9._-]`)
)

// AuthorizedKeyLine returns the restricted authorized_keys line:
// "restrict" turns off port, agent and X11 forwarding; "pty" allows the
// web terminal; from= limits the source address when configured.
func AuthorizedKeyLine(p Params) (string, error) {
	key := strings.Join(strings.Fields(p.PublicKey)[:min(2, len(strings.Fields(p.PublicKey)))], " ")
	if !keyRe.MatchString(key) {
		return "", errors.New("invalid public key")
	}
	opts := []string{"restrict", "pty"}
	if len(p.Sources) > 0 {
		for _, s := range p.Sources {
			if !sourceRe.MatchString(s) {
				return "", fmt.Errorf("invalid source address %q", s)
			}
		}
		opts = append([]string{fmt.Sprintf(`from="%s"`, strings.Join(p.Sources, ","))}, opts...)
	}
	return strings.Join(opts, ",") + " " + key + " catherium", nil
}

// SetupScript returns a shell command to paste into a root shell (or run
// with sudo) on the managed system. It is idempotent: running it again
// replaces the key and keeps the user.
func SetupScript(p Params) (string, error) {
	if !userRe.MatchString(p.User) {
		return "", errors.New("invalid service user name")
	}
	line, err := AuthorizedKeyLine(p)
	if err != nil {
		return "", err
	}
	name := nameRe.ReplaceAllString(p.SystemName, "")
	var b strings.Builder
	fmt.Fprintf(&b, `sudo sh -eu <<'CATHERIUM_SETUP'
# Catherium setup for %s
# Creates the user %q that can only log in with Catherium's SSH key.
# It grants no administrative (sudo) rights.
U=%s
KEY='%s'
if ! id "$U" >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --create-home --shell /bin/sh --comment "Catherium server manager" "$U"
  elif command -v adduser >/dev/null 2>&1; then
    adduser -D -s /bin/sh -g "Catherium server manager" "$U"
  else
    echo "Neither useradd nor adduser found: create the user $U manually." >&2; exit 1
  fi
fi
# No password login: '*' never matches a password but, unlike '!', does not lock
# the account for SSH key logins on systems without PAM (Alpine, BusyBox).
if command -v usermod >/dev/null 2>&1; then usermod -p '*' "$U"; else sed -i "s/^$U:[^:]*:/$U:*:/" /etc/shadow; fi
H=$(awk -F: -v u="$U" '$1 == u { print $6 }' /etc/passwd)
G=$(id -gn "$U")
[ -n "$H" ] && [ -d "$H" ] || { echo "Home directory of $U not found." >&2; exit 1; }
mkdir -p "$H/.ssh"
printf '%%s\n' "$KEY" > "$H/.ssh/authorized_keys"
chown -R "$U:$G" "$H/.ssh"
chmod 700 "$H/.ssh"
chmod 600 "$H/.ssh/authorized_keys"
if command -v restorecon >/dev/null 2>&1; then restorecon -R "$H/.ssh" || true; fi
echo
echo "Catherium user $U is ready."
echo "Compare these host key fingerprints with the one Catherium shows before you trust it:"
for k in /etc/ssh/ssh_host_*_key.pub; do if [ -f "$k" ]; then ssh-keygen -lf "$k" || true; fi; done
CATHERIUM_SETUP
`, name, p.User, p.User, line)
	return b.String(), nil
}

// RemoveScript removes the service user and its home directory.
func RemoveScript(user string) (string, error) {
	if !userRe.MatchString(user) {
		return "", errors.New("invalid service user name")
	}
	return fmt.Sprintf(`sudo sh -c 'if command -v userdel >/dev/null 2>&1; then userdel -r %[1]s; else deluser --remove-home %[1]s; fi'`, user), nil
}
