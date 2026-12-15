package core

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ArgonHC/Catherium/internal/keystore"
	"github.com/ArgonHC/Catherium/internal/store"
)

// API token scopes.
const (
	ScopeRead   = "read"    // read systems, alerts, updates, jobs and runs
	ScopeRun    = "run"     // read, plus start saved jobs that need no step-up
	ScopeRunAll = "run-all" // read, plus start every saved job (commands, transfers, reboots)
)

// APIScopes lists the scopes with descriptions for the UI.
var APIScopes = []struct{ Name, Title string }{
	{ScopeRead, "Read only"},
	{ScopeRun, "Read and run update jobs"},
	{ScopeRunAll, "Read and run all saved jobs (commands, transfers, reboots)"},
}

// APIToken is a personal access token for the REST API. Only the SHA-256
// of the secret part is stored; the full token is shown once.
type APIToken struct {
	ID       string
	UserID   string
	Name     string
	Scope    string
	Created  time.Time
	Expires  time.Time // zero = never
	LastUsed time.Time
	LastIP   string
}

// Expired reports whether the token is past its expiry.
func (t APIToken) Expired() bool { return !t.Expires.IsZero() && time.Now().After(t.Expires) }

// Allows reports whether the token's scope covers want.
func (t APIToken) Allows(want string) bool {
	switch want {
	case ScopeRead:
		return true
	case ScopeRun:
		return t.Scope == ScopeRun || t.Scope == ScopeRunAll
	}
	return t.Scope == want
}

// MaxAPITokens limits tokens per user.
const MaxAPITokens = 25

const tokenPrefix = "cat_"

var errBadToken = errors.New("invalid or expired API token")

func hashSecret(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

const tokenCols = `id, user_id, name, scope, created, expires, last_used, last_ip`

func scanToken(row interface{ Scan(...any) error }) (APIToken, error) {
	var t APIToken
	var created, expires, used int64
	if err := row.Scan(&t.ID, &t.UserID, &t.Name, &t.Scope, &created, &expires, &used, &t.LastIP); err != nil {
		return t, store.NotFound(err)
	}
	t.Created, t.Expires, t.LastUsed = unixOrZero(created), unixOrZero(expires), unixOrZero(used)
	return t, nil
}

// APITokens lists a user's tokens.
func (c *Core) APITokens(userID string) ([]APIToken, error) {
	rows, err := c.DB.Query(`SELECT `+tokenCols+` FROM api_tokens WHERE user_id = ? ORDER BY created`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CreateAPIToken creates a token and returns it with the secret, which is
// not stored. validDays 0 means no expiry.
func (c *Core) CreateAPIToken(actor Actor, userID, name, scope string, validDays int) (APIToken, string, error) {
	t := APIToken{ID: keystore.RandomID(), UserID: userID, Name: strings.TrimSpace(name), Scope: scope, Created: time.Now()}
	var full string
	err := func() error {
		if t.Name == "" || utf8.RuneCountInString(t.Name) > 64 || strings.ContainsFunc(t.Name, func(r rune) bool { return r < 32 || r == 127 }) {
			return errors.New("give the token a name of 1–64 printable characters")
		}
		if scope != ScopeRead && scope != ScopeRun && scope != ScopeRunAll {
			return errors.New("unknown scope")
		}
		if validDays < 0 || validDays > 3650 {
			return errors.New("the validity is 0 (no expiry) to 3650 days")
		}
		if validDays > 0 {
			t.Expires = t.Created.Add(time.Duration(validDays) * 24 * time.Hour)
		}
		var n int
		c.DB.QueryRow(`SELECT count(*) FROM api_tokens WHERE user_id = ?`, userID).Scan(&n)
		if n >= MaxAPITokens {
			return fmt.Errorf("at most %d API tokens per user", MaxAPITokens)
		}
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		secret := base64.RawURLEncoding.EncodeToString(b)
		full = tokenPrefix + t.ID + "_" + secret
		exp := int64(0)
		if !t.Expires.IsZero() {
			exp = t.Expires.Unix()
		}
		_, err := c.DB.Exec(`INSERT INTO api_tokens(id, user_id, name, hash, scope, created, expires) VALUES(?,?,?,?,?,?,?)`,
			t.ID, userID, t.Name, hashSecret(secret), scope, t.Created.Unix(), exp)
		return err
	}()
	detail := "scope " + scope
	if !t.Expires.IsZero() {
		detail += ", expires " + t.Expires.Format("2006-01-02")
	}
	c.Audit(actor, "apitoken.create", t.Name, detail, err)
	return t, full, err
}

// DeleteAPIToken revokes a user's token.
func (c *Core) DeleteAPIToken(actor Actor, userID, id string) error {
	var name string
	err := c.DB.QueryRow(`SELECT name FROM api_tokens WHERE id = ? AND user_id = ?`, id, userID).Scan(&name)
	if err == nil {
		_, err = c.DB.Exec(`DELETE FROM api_tokens WHERE id = ?`, id)
	}
	c.Audit(actor, "apitoken.delete", name, "", store.NotFound(err))
	return store.NotFound(err)
}

// CheckAPIToken verifies a bearer token and returns the token and its user.
func (c *Core) CheckAPIToken(token, ip string) (APIToken, User, error) {
	rest, ok := strings.CutPrefix(token, tokenPrefix)
	id, secret, ok2 := strings.Cut(rest, "_")
	if !ok || !ok2 || len(id) > 64 || len(secret) > 128 {
		return APIToken{}, User{}, errBadToken
	}
	var hash []byte
	row := c.DB.QueryRow(`SELECT `+tokenCols+`, hash FROM api_tokens WHERE id = ?`, id)
	var t APIToken
	var created, expires, used int64
	err := row.Scan(&t.ID, &t.UserID, &t.Name, &t.Scope, &created, &expires, &used, &t.LastIP, &hash)
	if err != nil {
		hashSecret(secret) // similar timing for unknown IDs
		return APIToken{}, User{}, errBadToken
	}
	t.Created, t.Expires, t.LastUsed = unixOrZero(created), unixOrZero(expires), unixOrZero(used)
	if subtle.ConstantTimeCompare(hash, hashSecret(secret)) != 1 || t.Expired() {
		return APIToken{}, User{}, errBadToken
	}
	u, err := c.User(t.UserID)
	if err != nil || u.Disabled {
		return APIToken{}, User{}, errBadToken
	}
	if time.Since(t.LastUsed) > time.Minute || t.LastIP != ip {
		c.DB.Exec(`UPDATE api_tokens SET last_used = ?, last_ip = ? WHERE id = ?`, time.Now().Unix(), ip, t.ID)
	}
	return t, u, nil
}
