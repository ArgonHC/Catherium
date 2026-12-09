package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPassword(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil || !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("hash %q %v", h, err)
	}
	if ok, rehash := VerifyPassword(h, "correct horse battery"); !ok || rehash {
		t.Fatal("correct password rejected")
	}
	if ok, _ := VerifyPassword(h, "wrong"); ok {
		t.Fatal("wrong password accepted")
	}
	for _, bad := range []string{"", "$argon2id$v=19$m=1,t=1,p=1$AAAA$AAAA", "$pbkdf2-sha256$i=1$a$b"} {
		if ok, _ := VerifyPassword(bad, "x"); ok {
			t.Fatalf("malformed hash %q accepted", bad)
		}
	}
}

func TestPasswordPolicy(t *testing.T) {
	if CheckPasswordPolicy("short", "") == nil || CheckPasswordPolicy("password1234", "") == nil || CheckPasswordPolicy("my-admin-password", "admin") == nil {
		t.Fatal("weak password accepted")
	}
	if err := CheckPasswordPolicy("a long and fine passphrase", "jan"); err != nil {
		t.Fatal(err)
	}
}

// RFC 6238 appendix B (SHA-1, 8 digits) truncated to 6 digits.
func TestTOTPVectors(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // "12345678901234567890"
	for _, v := range []struct {
		t    int64
		want string
	}{{59, "287082"}, {1111111109, "081804"}, {1234567890, "005924"}, {2000000000, "279037"}} {
		got, err := TOTPCode(secret, v.t/30)
		if err != nil || got != v.want {
			t.Errorf("t=%d: got %s want %s", v.t, got, v.want)
		}
	}
}

func TestTOTPReplay(t *testing.T) {
	s := NewTOTPSecret()
	now := time.Now()
	code, _ := TOTPCode(s, now.Unix()/30)
	step, ok := VerifyTOTP(s, code, now, 0)
	if !ok {
		t.Fatal("valid code rejected")
	}
	if _, ok := VerifyTOTP(s, code, now, step); ok {
		t.Fatal("replayed code accepted")
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, hashes := NewRecoveryCodes(10)
	if len(codes) != 10 || HashRecoveryCode(strings.ToUpper(codes[3])) != hashes[3] {
		t.Fatal("recovery code hash not normalised")
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(2, time.Minute)
	if !l.Allow("a") || !l.Allow("a") || l.Allow("a") || !l.Allow("b") {
		t.Fatal("limiter")
	}
}
