package auth

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/meshpanel/meshpanel/internal/db"
)

func TestPasswordRoundTrip(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("hash format %q", h)
	}
	if !VerifyPassword(h, "correct horse battery") || VerifyPassword(h, "wrong") {
		t.Fatal("verify mismatch")
	}
	if _, err := HashPassword("short"); err != ErrPasswordTooShort {
		t.Fatalf("short password: %v", err)
	}
}

func TestTOTPWindow(t *testing.T) {
	secret, uri := NewTOTPSecret("Acme", "ravi")
	if !strings.HasPrefix(uri, "otpauth://totp/Acme:ravi?") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("uri %q", uri)
	}
	now := time.Unix(1_800_000_000, 0)
	code := totpAt(secret, now)
	if !validateTOTPAt(secret, code, now) || !validateTOTPAt(secret, code, now.Add(30*time.Second)) {
		t.Fatal("code rejected within window")
	}
	if validateTOTPAt(secret, code, now.Add(90*time.Second)) {
		t.Fatal("code accepted outside window")
	}
	// RFC 6238 test vector (SHA1, secret "12345678901234567890").
	if got := totpAt("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time.Unix(59, 0)); got != "287082" {
		t.Fatalf("rfc vector = %s", got)
	}
}

func TestBackupCodeSingleUse(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := context.Background()
	a, _ := d.CreateAccount(ctx, db.Account{Username: "ravi", Role: "member"})
	codes, err := NewBackupCodes(ctx, d, a.ID)
	if err != nil || len(codes) != 10 {
		t.Fatalf("codes %v %v", codes, err)
	}
	if !UseBackupCode(ctx, d, a.ID, codes[3]) {
		t.Fatal("valid code rejected")
	}
	if UseBackupCode(ctx, d, a.ID, codes[3]) {
		t.Fatal("code reused")
	}
}

func TestLimiterBackoff(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimiter()
	l.now = func() time.Time { return now }
	for i := 0; i < 5; i++ {
		if ok, _ := l.Allow("ip:1"); !ok {
			t.Fatalf("blocked after %d failures", i)
		}
		l.Fail("ip:1")
	}
	if ok, _ := l.Allow("ip:1"); !ok {
		t.Fatal("5 failures should still be allowed once more")
	}
	l.Fail("ip:1")
	ok, retry := l.Allow("ip:1")
	if ok || retry != 2*time.Second {
		t.Fatalf("after 6 failures ok=%v retry=%v", ok, retry)
	}
	now = now.Add(3 * time.Second)
	if ok, _ := l.Allow("ip:1"); !ok {
		t.Fatal("still blocked after backoff")
	}
	l.Reset("ip:1")
	if ok, _ := l.Allow("ip:1"); !ok {
		t.Fatal("reset failed")
	}
}

func TestSessionIdleExpiry(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := context.Background()
	a, _ := d.CreateAccount(ctx, db.Account{Username: "ravi", Role: "member"})
	now := time.Unix(2_000_000_000, 0)
	s := NewSessions(d)
	s.now = func() time.Time { return now }
	tok, err := s.Create(ctx, a.ID, "1.2.3.4", "ua", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, acc, err := s.Lookup(ctx, tok); err != nil || acc.Username != "ravi" {
		t.Fatalf("lookup: %v", err)
	}
	now = now.Add(6 * 24 * time.Hour)
	if _, _, err := s.Lookup(ctx, tok); err != nil {
		t.Fatalf("active session expired: %v", err)
	}
	now = now.Add(7*24*time.Hour + time.Minute)
	if _, _, err := s.Lookup(ctx, tok); err != ErrNoSession {
		t.Fatalf("idle session alive: %v", err)
	}
}

func TestSessionAbsoluteExpiry(t *testing.T) {
	d, _ := db.Open(filepath.Join(t.TempDir(), "t.db"))
	defer d.Close()
	ctx := context.Background()
	a, _ := d.CreateAccount(ctx, db.Account{Username: "ravi", Role: "member"})
	now := time.Unix(2_000_000_000, 0)
	s := NewSessions(d)
	s.now = func() time.Time { return now }
	tok, _ := s.Create(ctx, a.ID, "", "", true)
	for i := 0; i < 7; i++ { // 35 days, never idle more than 5
		now = now.Add(5 * 24 * time.Hour)
		if _, _, err := s.Lookup(ctx, tok); err != nil {
			if i < 6 {
				t.Fatalf("day %d: %v", (i+1)*5, err)
			}
			return
		}
	}
	if _, _, err := s.Lookup(ctx, tok); err != ErrNoSession {
		t.Fatalf("session older than 30 days alive: %v", err)
	}
}

func TestTOTPStepReported(t *testing.T) {
	secret, _ := NewTOTPSecret("Acme", "ravi")
	now := time.Unix(1_800_000_000, 0)
	step, ok := ValidateTOTPStep(secret, totpAt(secret, now), now)
	if !ok || step != now.Unix()/30 {
		t.Fatalf("step %d ok %v", step, ok)
	}
	prev, ok := ValidateTOTPStep(secret, totpAt(secret, now.Add(-30*time.Second)), now)
	if !ok || prev != step-1 {
		t.Fatalf("previous-step code: %d %v", prev, ok)
	}
}

func TestSecretSealing(t *testing.T) {
	SetSecretKey("0123456789abcdef0123456789abcdef")
	defer SetSecretKey("")
	sealed := SealSecret("JBSWY3DPEHPK3PXP")
	if sealed == "JBSWY3DPEHPK3PXP" || !strings.HasPrefix(sealed, "enc1:") {
		t.Fatalf("not sealed: %q", sealed)
	}
	if got := openSecret(sealed); got != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("round trip %q", got)
	}
	if got := openSecret("JBSWY3DPEHPK3PXP"); got != "JBSWY3DPEHPK3PXP" {
		t.Fatal("legacy plaintext secrets must still work")
	}
	code := totpAt("JBSWY3DPEHPK3PXP", time.Now())
	if !ValidateTOTP(sealed, code) {
		t.Fatal("ValidateTOTP must accept sealed secrets")
	}
	SetSecretKey("another-secret-another-secret-xx")
	if openSecret(sealed) != "" {
		t.Fatal("wrong key must not decrypt")
	}
}

func TestLimiterAcquireCountsInFlight(t *testing.T) {
	l := NewLimiterWith(2, time.Minute)
	got := 0
	for i := 0; i < 10; i++ { // ten parallel attempts, none finished yet
		if ok, _ := l.Acquire("k"); ok {
			got++
		}
	}
	if got != 2 {
		t.Fatalf("%d attempts in flight, want 2", got)
	}
	l.Release("k", true)
	l.Release("k", true)
	if ok, _ := l.Acquire("k"); !ok {
		t.Fatal("past the free attempts, one at a time should still be allowed")
	}
	if ok, _ := l.Acquire("k"); ok {
		t.Fatal("a second parallel attempt past the free ones was allowed")
	}
}

// TestBackupCodesResistOfflineGuessing verifies new backup codes carry 16
// characters from the 31-letter alphabet (about 79 bits), so a copied database
// of their hashes cannot be searched, and that they are all different.
func TestBackupCodesResistOfflineGuessing(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := context.Background()
	a, _ := d.CreateAccount(ctx, db.Account{Username: "ravi", Role: "member"})
	codes, err := NewBackupCodes(ctx, d, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	shape := regexp.MustCompile(`^[a-hjkmnp-z2-9]{4}(-[a-hjkmnp-z2-9]{4}){3}$`)
	seen := map[string]bool{}
	for _, c := range codes {
		if !shape.MatchString(c) {
			t.Fatalf("backup code %q is not four groups of four", c)
		}
		if seen[c] {
			t.Fatalf("backup code %q issued twice", c)
		}
		seen[c] = true
	}
}

// TestOlderBackupCodesStillWork verifies a 10-character code issued before the
// format grew is still accepted until the person regenerates their codes.
func TestOlderBackupCodesStillWork(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := context.Background()
	a, _ := d.CreateAccount(ctx, db.Account{Username: "ravi", Role: "member"})
	if err := d.ReplaceBackupCodes(ctx, a.ID, []string{HashToken("abcdefghjk")}); err != nil {
		t.Fatal(err)
	}
	if !UseBackupCode(ctx, d, a.ID, "ABCDE-FGHJK") {
		t.Fatal("older backup code rejected")
	}
}

// sessionsAt returns a session store on a fresh database whose clock the test
// moves through the returned pointer.
func sessionsAt(t *testing.T) (*db.DB, *Sessions, *time.Time) {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	now := time.Unix(2_000_000_000, 0)
	s := NewSessions(d)
	s.now = func() time.Time { return now }
	return d, s, &now
}

// TestAdminSessionsExpireSooner verifies a forgotten session of someone who
// manages accounts dies after a day idle, while a member's lasts the week.
func TestAdminSessionsExpireSooner(t *testing.T) {
	d, s, now := sessionsAt(t)
	ctx := context.Background()
	boss, _ := d.CreateAccount(ctx, db.Account{Username: "boss", Role: "owner"})
	ravi, _ := d.CreateAccount(ctx, db.Account{Username: "ravi", Role: "member"})
	bossTok, _ := s.Create(ctx, boss.ID, "", "", true)
	raviTok, _ := s.Create(ctx, ravi.ID, "", "", true)
	*now = now.Add(23 * time.Hour)
	if _, _, err := s.Lookup(ctx, bossTok); err != nil {
		t.Fatalf("owner session idle for 23h: %v", err)
	}
	*now = now.Add(25 * time.Hour)
	if _, _, err := s.Lookup(ctx, bossTok); err != ErrNoSession {
		t.Fatalf("owner session idle for 25h is still valid: %v", err)
	}
	if _, _, err := s.Lookup(ctx, raviTok); err != nil {
		t.Fatalf("member session idle for 2 days: %v", err)
	}
}

// TestAdminSessionAbsoluteLimit verifies an owner signs in again after 7 days
// even when the session never went idle.
func TestAdminSessionAbsoluteLimit(t *testing.T) {
	d, s, now := sessionsAt(t)
	ctx := context.Background()
	boss, _ := d.CreateAccount(ctx, db.Account{Username: "boss", Role: "owner"})
	tok, _ := s.Create(ctx, boss.ID, "", "", true)
	for hours := 12; hours <= 6*24+12; hours += 12 {
		*now = now.Add(12 * time.Hour)
		if _, _, err := s.Lookup(ctx, tok); err != nil {
			t.Fatalf("owner session at %dh: %v", hours, err)
		}
	}
	*now = now.Add(13 * time.Hour) // 7 days and 1 hour after sign-in
	if _, _, err := s.Lookup(ctx, tok); err != ErrNoSession {
		t.Fatalf("owner session older than 7 days is still valid: %v", err)
	}
}

// TestCheckFollowsRevocation verifies Check, which long-lived connections use
// to learn they must close, stops vouching for a session once it is revoked,
// past its lifetime, or its account is disabled.
func TestCheckFollowsRevocation(t *testing.T) {
	d, s, now := sessionsAt(t)
	ctx := context.Background()
	ravi, _ := d.CreateAccount(ctx, db.Account{Username: "ravi", Role: "member"})
	open := func() string {
		tok, err := s.Create(ctx, ravi.ID, "", "", true)
		if err != nil {
			t.Fatal(err)
		}
		return HashToken(tok)
	}

	id := open()
	if acc, err := s.Check(ctx, id); err != nil || acc.Username != "ravi" {
		t.Fatalf("check of a live session: %v", err)
	}
	if err := s.Revoke(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Check(ctx, id); err != ErrNoSession {
		t.Fatalf("check of a revoked session: %v", err)
	}

	id = open()
	if err := d.SetDisabled(ctx, ravi.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Check(ctx, id); err != ErrNoSession {
		t.Fatalf("check for a disabled account: %v", err)
	}
	if err := d.SetDisabled(ctx, ravi.ID, false); err != nil {
		t.Fatal(err)
	}

	id = open()
	*now = now.Add(SessionAbsolute + time.Hour)
	if _, err := s.Check(ctx, id); err != ErrNoSession {
		t.Fatalf("check of a session past its lifetime: %v", err)
	}
}
