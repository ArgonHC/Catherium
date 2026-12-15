// Package auth provides password hashing (Argon2id), TOTP (RFC 6238),
// recovery codes, random tokens and rate limiting.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters for user passwords (OWASP: m=19 MiB, t=2, p=1 is the
// minimum; these are stronger and still well below a second on a small VM).
const (
	argonTime    = 3
	argonMemKiB  = 64 * 1024
	argonThreads = 2
	argonKeyLen  = 32
)

// hashSem caps concurrent password hashes so login floods cannot exhaust
// memory (each hash uses 64 MiB).
var hashSem = make(chan struct{}, 4)

// HashPassword returns a PHC string: $argon2id$v=19$m=65536,t=3,p=2$salt$hash.
func HashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hashSem <- struct{}{}
	h := argon2.IDKey([]byte(pw), salt, argonTime, argonMemKiB, argonThreads, argonKeyLen)
	<-hashSem
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemKiB, argonTime, argonThreads,
		enc.EncodeToString(salt), enc.EncodeToString(h)), nil
}

// VerifyPassword checks pw against a stored hash in constant time.
// needsRehash is true if the stored parameters are weaker than current ones.
func VerifyPassword(stored, pw string) (ok, needsRehash bool) {
	parts := strings.Split(stored, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return false, false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m < 19*1024 || t < 1 || p < 1 || m > 1<<20 || t > 20 {
		return false, false
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[4])
	want, err2 := enc.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) < 16 {
		return false, false
	}
	hashSem <- struct{}{}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want)))
	<-hashSem
	return subtle.ConstantTimeCompare(got, want) == 1, m < argonMemKiB || t < argonTime
}

var dummyHash = func() string {
	h, _ := HashPassword("catherium-dummy-password")
	return h
}()

// DummyVerify burns the same time as a real verification, so a login for an
// unknown user cannot be told apart by timing.
func DummyVerify() { VerifyPassword(dummyHash, "x") }

// CheckPasswordPolicy enforces length limits and rejects very common passwords.
func CheckPasswordPolicy(pw, username string) error {
	n := len([]rune(pw))
	if n < 12 {
		return errors.New("the password must have at least 12 characters")
	}
	if n > 256 {
		return errors.New("the password must have at most 256 characters")
	}
	l := strings.ToLower(pw)
	if username != "" && strings.Contains(l, strings.ToLower(username)) {
		return errors.New("the password must not contain the username")
	}
	for _, c := range commonPasswords {
		if l == c {
			return errors.New("this password is too common")
		}
	}
	return nil
}

var commonPasswords = []string{
	"password1234", "123456789012", "qwertyuiopas", "passwordpassword", "iloveyou1234",
	"administrator", "letmein12345", "welcome12345", "changeme1234", "password123!",
	"qwerty123456", "1q2w3e4r5t6y", "aaaaaaaaaaaa", "abcdefghijkl", "catherium123",
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a random 160-bit secret in base32.
func NewTOTPSecret() string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b32.EncodeToString(b)
}

// TOTPURI returns an otpauth:// URI for authenticator apps.
func TOTPURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{"secret": {secret}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// TOTPCode computes the 6-digit code for a time step.
func TOTPCode(secret string, step int64) (string, error) {
	key, err := b32.DecodeString(strings.ToUpper(strings.ReplaceAll(secret, " ", "")))
	if err != nil {
		return "", err
	}
	return hotp(key, uint64(step), 6), nil
}

func hotp(key []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := (uint32(sum[off])&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, v%mod)
}

// VerifyTOTP checks code for now ±1 step. Steps <= lastStep are rejected to
// stop replays. It returns the matched step.
func VerifyTOTP(secret, code string, now time.Time, lastStep int64) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != 6 {
		return 0, false
	}
	cur := now.Unix() / 30
	for _, s := range []int64{cur - 1, cur, cur + 1} {
		if s <= lastStep {
			continue
		}
		c, err := TOTPCode(secret, s)
		if err == nil && subtle.ConstantTimeCompare([]byte(c), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}

// NewRecoveryCodes returns n human-readable single-use codes and their hashes.
func NewRecoveryCodes(n int) (codes, hashes []string) {
	for range n {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			panic(err)
		}
		s := strings.ToLower(b32.EncodeToString(b))[:12]
		code := s[:4] + "-" + s[4:8] + "-" + s[8:12]
		codes = append(codes, code)
		hashes = append(hashes, HashRecoveryCode(code))
	}
	return
}

// HashRecoveryCode normalises and hashes a recovery code (codes carry 60 bits
// of entropy and are rate-limited, so a fast hash is sufficient).
func HashRecoveryCode(code string) string {
	c := strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(code))
	h := sha256.Sum256([]byte("catherium-recovery|" + c))
	return hex.EncodeToString(h[:])
}

// RandomToken returns n random bytes, base64url encoded.
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// TokenHash returns the SHA-256 hex of a token.
func TokenHash(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// Limiter is a fixed-window rate limiter keyed by string.
type Limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string]*window
}

type window struct {
	start time.Time
	n     int
}

// NewLimiter allows max events per window per key.
func NewLimiter(max int, w time.Duration) *Limiter {
	return &Limiter{max: max, window: w, hits: map[string]*window{}}
}

// Allow records an event and reports whether it is within the limit.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	w := l.hits[key]
	if w == nil || now.Sub(w.start) > l.window {
		if len(l.hits) > 100_000 {
			l.hits = map[string]*window{}
		}
		l.hits[key] = &window{start: now, n: 1}
		return true
	}
	w.n++
	return w.n <= l.max
}

// Blocked reports whether key is over the limit, without recording an event.
func (l *Limiter) Blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.hits[key]
	return w != nil && time.Since(w.start) <= l.window && w.n >= l.max
}

// Reset clears the counter for key.
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	delete(l.hits, key)
	l.mu.Unlock()
}

// GC removes expired windows.
func (l *Limiter) GC() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for k, w := range l.hits {
		if now.Sub(w.start) > l.window {
			delete(l.hits, k)
		}
	}
}
