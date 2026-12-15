package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/ArgonHC/Catherium/internal/auth"
	"github.com/ArgonHC/Catherium/internal/keystore"
	"github.com/ArgonHC/Catherium/internal/store"
)

// User is a person who signs in to Catherium. In 0.1 every user has full
// rights; roles follow in a later release.
type User struct {
	ID                 string
	Username           string
	passwordHash       string
	totpSecret         []byte
	TOTPEnabled        bool
	totpLastStep       int64
	recoveryHashes     []string
	MustChangePassword bool
	Disabled           bool
	FailedLogins       int
	LockedUntil        time.Time
	Created            time.Time
	LastLogin          time.Time
}

// RecoveryCodesLeft returns the number of unused recovery codes.
func (u User) RecoveryCodesLeft() int { return len(u.recoveryHashes) }

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$`)

// ValidateUsername checks the allowed characters and length.
func ValidateUsername(name string) error {
	if !usernameRe.MatchString(name) {
		return errors.New("usernames have 2–64 characters: letters, digits, '.', '_' and '-'")
	}
	return nil
}

const userCols = `id, username, password_hash, totp_secret, totp_enabled, totp_last_step, recovery_hashes, must_change_password, disabled, failed_logins, locked_until, created, last_login`

func scanUser(row interface{ Scan(...any) error }) (User, error) {
	var u User
	var rec string
	var locked, created, last int64
	err := row.Scan(&u.ID, &u.Username, &u.passwordHash, &u.totpSecret, &u.TOTPEnabled, &u.totpLastStep, &rec,
		&u.MustChangePassword, &u.Disabled, &u.FailedLogins, &locked, &created, &last)
	if err != nil {
		return u, store.NotFound(err)
	}
	json.Unmarshal([]byte(rec), &u.recoveryHashes)
	u.LockedUntil, u.Created = unixOrZero(locked), unixOrZero(created)
	u.LastLogin = unixOrZero(last)
	return u, nil
}

func unixOrZero(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.Unix(v, 0)
}

// User returns a user by id.
func (c *Core) User(id string) (User, error) {
	return scanUser(c.DB.QueryRow(`SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

// UserByName returns a user by username (case-insensitive).
func (c *Core) UserByName(name string) (User, error) {
	return scanUser(c.DB.QueryRow(`SELECT `+userCols+` FROM users WHERE username = ?`, name))
}

// Users lists all users.
func (c *Core) Users() ([]User, error) {
	rows, err := c.DB.Query(`SELECT ` + userCols + ` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CreateUser adds a user who must change the initial password and enrol
// TOTP at first login.
func (c *Core) CreateUser(actor Actor, username, password string) (User, error) {
	var u User
	err := func() error {
		if err := ValidateUsername(username); err != nil {
			return err
		}
		if err := auth.CheckPasswordPolicy(password, username); err != nil {
			return err
		}
		if _, err := c.UserByName(username); err == nil {
			return errors.New("a user with this name already exists")
		}
		h, err := auth.HashPassword(password)
		if err != nil {
			return err
		}
		u = User{ID: keystore.RandomID(), Username: username, MustChangePassword: true, Created: time.Now()}
		_, err = c.DB.Exec(`INSERT INTO users(id, username, password_hash, must_change_password, created) VALUES(?,?,?,1,?)`, u.ID, username, h, u.Created.Unix())
		return err
	}()
	c.Audit(actor, "user.create", username, "", err)
	return u, err
}

// Lockout policy: after maxFailures wrong passwords or codes the account is
// locked for lockDuration; the counter resets after a successful login.
const (
	maxFailures  = 8
	lockDuration = 15 * time.Minute
)

// ErrBadLogin is deliberately unspecific.
var ErrBadLogin = errors.New("wrong username or password")

// CheckPassword verifies the first factor. It returns the user on success.
func (c *Core) CheckPassword(actor Actor, username, password string) (User, error) {
	u, err := c.UserByName(username)
	if err != nil {
		auth.DummyVerify()
		c.Audit(actor, "login.password", username, "unknown user", ErrBadLogin)
		return User{}, ErrBadLogin
	}
	if u.Disabled {
		auth.DummyVerify()
		c.Audit(actor, "login.password", u.Username, "account disabled", ErrBadLogin)
		return User{}, ErrBadLogin
	}
	if time.Now().Before(u.LockedUntil) {
		auth.DummyVerify()
		c.Audit(actor, "login.password", u.Username, "account locked", ErrBadLogin)
		return User{}, fmt.Errorf("too many failed attempts: try again after %s", u.LockedUntil.Local().Format("15:04"))
	}
	ok, rehash := auth.VerifyPassword(u.passwordHash, password)
	if !ok {
		c.registerFailure(u)
		c.Audit(actor, "login.password", u.Username, "", ErrBadLogin)
		return User{}, ErrBadLogin
	}
	if rehash {
		if h, err := auth.HashPassword(password); err == nil {
			c.DB.Exec(`UPDATE users SET password_hash = ? WHERE id = ?`, h, u.ID)
		}
	}
	return u, nil
}

func (c *Core) registerFailure(u User) {
	n := u.FailedLogins + 1
	locked := int64(0)
	if n >= maxFailures {
		locked, n = time.Now().Add(lockDuration).Unix(), 0
	}
	c.DB.Exec(`UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?`, n, locked, u.ID)
}

// CheckSecondFactor verifies a TOTP code or a recovery code and completes
// the login.
func (c *Core) CheckSecondFactor(actor Actor, userID, code string) error {
	u, err := c.User(userID)
	if err != nil || u.Disabled || !u.TOTPEnabled {
		return ErrBadLogin
	}
	if time.Now().Before(u.LockedUntil) {
		return fmt.Errorf("too many failed attempts: try again after %s", u.LockedUntil.Local().Format("15:04"))
	}
	secret, err := c.OpenApp("totp", u.totpSecret, "totp|"+u.ID)
	if err != nil {
		return err
	}
	if step, ok := auth.VerifyTOTP(string(secret), code, time.Now(), u.totpLastStep); ok {
		_, err := c.DB.Exec(`UPDATE users SET totp_last_step = ?, failed_logins = 0, locked_until = 0, last_login = ? WHERE id = ?`, step, time.Now().Unix(), u.ID)
		c.Audit(actor, "login", u.Username, "TOTP", err)
		return err
	}
	h := auth.HashRecoveryCode(code)
	if i := slices.Index(u.recoveryHashes, h); i >= 0 && len(code) >= 12 {
		rest := slices.Delete(slices.Clone(u.recoveryHashes), i, i+1)
		b, _ := json.Marshal(rest)
		_, err := c.DB.Exec(`UPDATE users SET recovery_hashes = ?, failed_logins = 0, locked_until = 0, last_login = ? WHERE id = ?`, string(b), time.Now().Unix(), u.ID)
		c.Audit(actor, "login", u.Username, fmt.Sprintf("recovery code (%d left)", len(rest)), err)
		return err
	}
	c.registerFailure(u)
	c.Audit(actor, "login.mfa", u.Username, "", errors.New("wrong code"))
	return errors.New("wrong code")
}

// MarkLogin records a successful login without a second factor (only used
// while the user still has to enrol TOTP).
func (c *Core) MarkLogin(actor Actor, u User) {
	c.DB.Exec(`UPDATE users SET failed_logins = 0, locked_until = 0, last_login = ? WHERE id = ?`, time.Now().Unix(), u.ID)
	c.Audit(actor, "login", u.Username, "password only, TOTP enrolment pending", nil)
}

// EnableTOTP stores a verified TOTP secret and returns fresh recovery codes.
func (c *Core) EnableTOTP(actor Actor, userID, secret, code string) ([]string, error) {
	u, err := c.User(userID)
	if err != nil {
		return nil, err
	}
	step, ok := auth.VerifyTOTP(secret, code, time.Now(), 0)
	if !ok {
		return nil, errors.New("the code does not match: check the time on your phone and try again")
	}
	enc, err := c.SealApp("totp", []byte(secret), "totp|"+u.ID)
	if err != nil {
		return nil, err
	}
	codes, hashes := auth.NewRecoveryCodes(10)
	b, _ := json.Marshal(hashes)
	_, err = c.DB.Exec(`UPDATE users SET totp_secret = ?, totp_enabled = 1, totp_last_step = ?, recovery_hashes = ? WHERE id = ?`, enc, step, string(b), u.ID)
	c.Audit(actor, "user.totp.enable", u.Username, "", err)
	return codes, err
}

// RegenerateRecoveryCodes replaces all recovery codes of a user.
func (c *Core) RegenerateRecoveryCodes(actor Actor, userID string) ([]string, error) {
	u, err := c.User(userID)
	if err != nil {
		return nil, err
	}
	codes, hashes := auth.NewRecoveryCodes(10)
	b, _ := json.Marshal(hashes)
	_, err = c.DB.Exec(`UPDATE users SET recovery_hashes = ? WHERE id = ?`, string(b), u.ID)
	c.Audit(actor, "user.recovery-codes", u.Username, "", err)
	return codes, err
}

// ChangePassword sets a new password after checking the current one.
func (c *Core) ChangePassword(actor Actor, userID, current, newPassword string) error {
	u, err := c.User(userID)
	if err != nil {
		return err
	}
	if ok, _ := auth.VerifyPassword(u.passwordHash, current); !ok {
		c.Audit(actor, "user.password", u.Username, "", errors.New("wrong current password"))
		return errors.New("the current password is wrong")
	}
	if current == newPassword {
		return errors.New("the new password must differ from the current one")
	}
	if err := auth.CheckPasswordPolicy(newPassword, u.Username); err != nil {
		return err
	}
	h, err := auth.HashPassword(newPassword)
	if err != nil {
		return err
	}
	_, err = c.DB.Exec(`UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?`, h, u.ID)
	c.Audit(actor, "user.password", u.Username, "", err)
	return err
}

// VerifyPassword checks a user's password (step-up re-authentication).
func (c *Core) VerifyPassword(userID, password string) bool {
	u, err := c.User(userID)
	if err != nil {
		auth.DummyVerify()
		return false
	}
	ok, _ := auth.VerifyPassword(u.passwordHash, password)
	return ok
}

// ResetUser sets a new initial password, clears TOTP, passkeys and API
// tokens and unlocks the account; the user enrols again at the next login.
func (c *Core) ResetUser(actor Actor, userID, password string) error {
	u, err := c.User(userID)
	if err != nil {
		return err
	}
	if err := auth.CheckPasswordPolicy(password, u.Username); err != nil {
		return err
	}
	h, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	_, err = c.DB.Exec(`UPDATE users SET password_hash = ?, must_change_password = 1, totp_secret = NULL, totp_enabled = 0, totp_last_step = 0,
		recovery_hashes = '[]', failed_logins = 0, locked_until = 0 WHERE id = ?`, h, u.ID)
	if err == nil {
		_, err = c.DB.Exec(`DELETE FROM webauthn_credentials WHERE user_id = ?`, u.ID)
	}
	if err == nil {
		_, err = c.DB.Exec(`DELETE FROM api_tokens WHERE user_id = ?`, u.ID)
	}
	c.Audit(actor, "user.reset", u.Username, "password, TOTP, passkeys and API tokens reset", err)
	return err
}

// SetUserDisabled disables or enables a user. The last active user cannot be
// disabled.
func (c *Core) SetUserDisabled(actor Actor, userID string, disabled bool) error {
	u, err := c.User(userID)
	if err != nil {
		return err
	}
	if disabled {
		if err := c.ensureAnotherActive(u.ID); err != nil {
			return err
		}
	}
	_, err = c.DB.Exec(`UPDATE users SET disabled = ?, failed_logins = 0, locked_until = 0 WHERE id = ?`, disabled, u.ID)
	action := "user.enable"
	if disabled {
		action = "user.disable"
	}
	c.Audit(actor, action, u.Username, "", err)
	return err
}

// DeleteUser removes a user. The last active user cannot be deleted.
func (c *Core) DeleteUser(actor Actor, userID string) error {
	u, err := c.User(userID)
	if err != nil {
		return err
	}
	if err := c.ensureAnotherActive(u.ID); err != nil {
		return err
	}
	_, err = c.DB.Exec(`DELETE FROM users WHERE id = ?`, u.ID)
	c.Audit(actor, "user.delete", u.Username, "", err)
	return err
}

func (c *Core) ensureAnotherActive(exceptID string) error {
	var n int
	if err := c.DB.QueryRow(`SELECT COUNT(*) FROM users WHERE disabled = 0 AND id <> ?`, exceptID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return errors.New("this is the last active user: create another one first")
	}
	return nil
}
