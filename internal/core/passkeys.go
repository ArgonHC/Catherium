package core

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ArgonHC/Catherium/internal/store"
	"github.com/ArgonHC/Catherium/internal/webauthn"
)

// Passkey is a WebAuthn credential of a user. A passkey replaces password
// and TOTP: the authenticator verifies the user (PIN or biometrics).
type Passkey struct {
	ID        []byte
	UserID    string
	Name      string
	PublicKey []byte
	Alg       int
	SignCount uint32
	AAGUID    string
	Backup    bool
	Created   time.Time
	LastUsed  time.Time
}

// IDString is the base64url credential ID used in URLs and by browsers.
func (p Passkey) IDString() string { return webauthn.B64.EncodeToString(p.ID) }

// Credential converts to the verifier's type.
func (p Passkey) Credential() webauthn.Credential {
	return webauthn.Credential{ID: p.ID, PublicKey: p.PublicKey, Alg: p.Alg, SignCount: p.SignCount, AAGUID: p.AAGUID, Backup: p.Backup}
}

// MaxPasskeys limits passkeys per user.
const MaxPasskeys = 20

const passkeyCols = `id, user_id, name, public_key, alg, sign_count, aaguid, backup, created, last_used`

func scanPasskey(row interface{ Scan(...any) error }) (Passkey, error) {
	var p Passkey
	var count, created, used int64
	err := row.Scan(&p.ID, &p.UserID, &p.Name, &p.PublicKey, &p.Alg, &count, &p.AAGUID, &p.Backup, &created, &used)
	if err != nil {
		return p, store.NotFound(err)
	}
	p.SignCount, p.Created, p.LastUsed = uint32(count), unixOrZero(created), unixOrZero(used)
	return p, nil
}

// Passkeys lists a user's passkeys.
func (c *Core) Passkeys(userID string) ([]Passkey, error) {
	rows, err := c.DB.Query(`SELECT `+passkeyCols+` FROM webauthn_credentials WHERE user_id = ? ORDER BY created`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		p, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Passkey returns a credential by its ID.
func (c *Core) Passkey(id []byte) (Passkey, error) {
	return scanPasskey(c.DB.QueryRow(`SELECT `+passkeyCols+` FROM webauthn_credentials WHERE id = ?`, id))
}

func cleanPasskeyName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Passkey"
	}
	if utf8.RuneCountInString(name) > 64 || strings.ContainsFunc(name, func(r rune) bool { return r < 32 || r == 127 }) {
		return "", errors.New("passkey names have at most 64 printable characters")
	}
	return name, nil
}

// AddPasskey stores a verified credential.
func (c *Core) AddPasskey(actor Actor, userID, name string, cred webauthn.Credential) (Passkey, error) {
	p := Passkey{ID: cred.ID, UserID: userID, PublicKey: cred.PublicKey, Alg: cred.Alg, SignCount: cred.SignCount,
		AAGUID: cred.AAGUID, Backup: cred.Backup, Created: time.Now()}
	err := func() error {
		var err error
		if p.Name, err = cleanPasskeyName(name); err != nil {
			return err
		}
		var n int
		c.DB.QueryRow(`SELECT count(*) FROM webauthn_credentials WHERE user_id = ?`, userID).Scan(&n)
		if n >= MaxPasskeys {
			return fmt.Errorf("at most %d passkeys per user", MaxPasskeys)
		}
		if _, err := c.Passkey(p.ID); err == nil {
			return errors.New("this passkey is already registered")
		}
		_, err = c.DB.Exec(`INSERT INTO webauthn_credentials(id, user_id, name, public_key, alg, sign_count, aaguid, backup, created) VALUES(?,?,?,?,?,?,?,?,?)`,
			p.ID, userID, p.Name, p.PublicKey, p.Alg, int64(p.SignCount), p.AAGUID, p.Backup, p.Created.Unix())
		return err
	}()
	c.Audit(actor, "passkey.add", p.Name, fmt.Sprintf("alg %d, synced %v", p.Alg, p.Backup), err)
	return p, err
}

// RenamePasskey changes the label of a user's passkey.
func (c *Core) RenamePasskey(actor Actor, userID string, id []byte, name string) error {
	name, err := cleanPasskeyName(name)
	if err == nil {
		var res interface{ RowsAffected() (int64, error) }
		res, err = c.DB.Exec(`UPDATE webauthn_credentials SET name = ? WHERE id = ? AND user_id = ?`, name, id, userID)
		if err == nil {
			if n, _ := res.RowsAffected(); n == 0 {
				err = store.ErrNotFound
			}
		}
	}
	c.Audit(actor, "passkey.rename", name, "", err)
	return err
}

// DeletePasskey removes a user's passkey.
func (c *Core) DeletePasskey(actor Actor, userID string, id []byte) error {
	p, err := c.Passkey(id)
	if err == nil && p.UserID != userID {
		err = store.ErrNotFound
	}
	if err == nil {
		_, err = c.DB.Exec(`DELETE FROM webauthn_credentials WHERE id = ?`, id)
	}
	c.Audit(actor, "passkey.delete", p.Name, "", err)
	return err
}

// PasskeyLogin verifies an assertion for a discoverable credential (or one
// of the given user's credentials when userID is set) and returns the user.
// It enforces the same account checks as the password login.
func (c *Core) PasskeyLogin(actor Actor, rp webauthn.RP, challenge, credID, userHandle []byte, userID string, clientData, authData, sig []byte) (User, error) {
	fail := func(name, detail string, err error) (User, error) {
		c.Audit(actor, "login.passkey", name, detail, err)
		return User{}, err
	}
	p, err := c.Passkey(credID)
	if err != nil {
		return fail("", "unknown passkey", errors.New("this passkey is not registered in Catherium (any more)"))
	}
	if userID != "" && p.UserID != userID {
		return fail("", "passkey of another user", errors.New("this passkey belongs to another account"))
	}
	if len(userHandle) > 0 && string(userHandle) != p.UserID {
		return fail("", "user handle mismatch", errors.New("invalid passkey response"))
	}
	u, err := c.User(p.UserID)
	if err != nil || u.Disabled {
		return fail(u.Username, "account disabled", ErrBadLogin)
	}
	if time.Now().Before(u.LockedUntil) {
		return fail(u.Username, "account locked", fmt.Errorf("too many failed attempts: try again after %s", u.LockedUntil.Local().Format("15:04")))
	}
	count, err := webauthn.VerifyAssertion(rp, challenge, p.Credential(), clientData, authData, sig)
	if err != nil {
		if errors.Is(err, webauthn.ErrCloned) {
			c.registerFailure(u)
		}
		return fail(u.Username, p.Name, err)
	}
	now := time.Now().Unix()
	if _, err := c.DB.Exec(`UPDATE webauthn_credentials SET sign_count = ?, last_used = ? WHERE id = ?`, int64(count), now, p.ID); err != nil {
		return fail(u.Username, p.Name, err)
	}
	c.DB.Exec(`UPDATE users SET failed_logins = 0, locked_until = 0, last_login = ? WHERE id = ?`, now, u.ID)
	c.Audit(actor, "login", u.Username, "passkey "+p.Name, nil)
	return u, nil
}
