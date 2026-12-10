package web

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meshpanel/meshpanel/internal/auth"
	"github.com/meshpanel/meshpanel/internal/db"
)

var enrollSecretRe = regexp.MustCompile(`<code>([A-Z2-7]{32})</code>`)

// pendingTOTPSetting returns the staged replacement authenticator for an account.
func pendingTOTPSetting(h *harness, a *db.Account) string {
	return h.d.GetSetting(context.Background(), "pending_totp."+strconv.FormatInt(a.ID, 10))
}

// sessionClient returns a client holding a fresh full session for the account.
func sessionClient(h *harness, a *db.Account) *client {
	h.t.Helper()
	tok, err := h.s.Sessions.Create(context.Background(), a.ID, "", "", true)
	if err != nil {
		h.t.Fatal(err)
	}
	c := h.client()
	u, _ := url.Parse(h.srv.URL)
	c.c.Jar.SetCookies(u, []*http.Cookie{{Name: auth.CookieName, Value: tok, Path: "/"}})
	return c
}

// TestMoveTwoFactorNeedsPasswordAndCode verifies a signed-in session alone cannot replace the authenticator.
func TestMoveTwoFactorNeedsPasswordAndCode(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	anna, _ := h.account("anna", "member", "anna")
	codes, err := auth.NewBackupCodes(ctx, h.d, anna.ID)
	if err != nil {
		t.Fatal(err)
	}
	c := sessionClient(h, anna)

	code, body, _ := c.get("/admin/2fa/enroll?reset=1")
	if code == http.StatusOK || enrollSecretRe.MatchString(body) || pendingTOTPSetting(h, anna) != "" {
		t.Fatalf("a session alone started a two-factor move: %d", code)
	}
	c.post("/admin/account", "/admin/account/move2fa", url.Values{"current": {"wrong password here"}, "code": {codes[0]}})
	if pendingTOTPSetting(h, anna) != "" {
		t.Fatal("wrong password staged a new authenticator")
	}
	c.post("/admin/account", "/admin/account/move2fa", url.Values{"current": {testPassword}, "code": {"000000"}})
	if pendingTOTPSetting(h, anna) != "" {
		t.Fatal("wrong code staged a new authenticator")
	}
	code, _, hdr := c.post("/admin/account", "/admin/account/move2fa", url.Values{"current": {testPassword}, "code": {codes[0]}})
	if code != http.StatusSeeOther || !strings.Contains(hdr.Get("Location"), "/2fa/enroll?reset=1") {
		t.Fatalf("confirmed move: %d %q", code, hdr.Get("Location"))
	}
	code, body, _ = c.get("/admin/2fa/enroll?reset=1")
	m := enrollSecretRe.FindStringSubmatch(body)
	if code != http.StatusOK || m == nil {
		t.Fatalf("enrollment page after confirming: %d", code)
	}
	newSecret := m[1]
	code, _, _ = c.post("/admin/2fa/enroll?reset=1", "/admin/2fa/enroll", url.Values{"code": {auth.TOTPCode(newSecret, time.Now())}})
	if code != http.StatusOK {
		t.Fatalf("finishing the move: %d", code)
	}
	got, _ := h.d.GetAccount(ctx, anna.ID)
	if auth.OpenSecret(got.TOTPSecret) != newSecret || !got.TOTPEnabled {
		t.Fatal("the new authenticator was not saved")
	}
}

// TestPendingTwoFactorMoveBelongsToItsSession verifies another session cannot finish a staged move.
func TestPendingTwoFactorMoveBelongsToItsSession(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	anna, _ := h.account("anna", "member", "anna")
	codes, err := auth.NewBackupCodes(ctx, h.d, anna.ID)
	if err != nil {
		t.Fatal(err)
	}
	owner := sessionClient(h, anna)
	owner.post("/admin/account", "/admin/account/move2fa", url.Values{"current": {testPassword}, "code": {codes[0]}})
	if pendingTOTPSetting(h, anna) == "" {
		t.Fatal("move was not staged")
	}
	other := sessionClient(h, anna)
	code, body, _ := other.get("/admin/2fa/enroll?reset=1")
	if code == http.StatusOK || enrollSecretRe.MatchString(body) {
		t.Fatal("another session can read the staged authenticator secret")
	}
}

// TestAdminCannotResetOwnCredentialsFromPeople verifies People cannot bypass the current-password check.
func TestAdminCannotResetOwnCredentialsFromPeople(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	adm, _ := h.account("adm", "admin", "")
	c := sessionClient(h, adm)
	path := "/admin/people/" + itoa(adm.ID)
	c.post(path, path+"/password", url.Values{"password": {"attacker chosen password"}})
	got, _ := h.d.GetAccount(ctx, adm.ID)
	if auth.VerifyPassword(got.PasswordHash, "attacker chosen password") {
		t.Fatal("own password replaced without the current one")
	}
	c = sessionClient(h, adm)
	c.post(path, path+"/reset2fa", nil)
	if got, _ = h.d.GetAccount(ctx, adm.ID); !got.TOTPEnabled {
		t.Fatal("own two-factor removed without re-authentication")
	}
}

// TestPeoplePageOffersCredentialResetsForOthersOnly verifies an admin's own
// page under People points to My account instead of offering resets the
// server refuses, while another person's page keeps them.
func TestPeoplePageOffersCredentialResetsForOthersOnly(t *testing.T) {
	h := newHarness(t)
	adm, _ := h.account("adm", "admin", "")
	ravi, _ := h.account("ravi", "member", "ravi")
	c := sessionClient(h, adm)
	for _, tc := range []struct {
		who    *db.Account
		offers bool
	}{{adm, false}, {ravi, true}} {
		path := "/admin/people/" + itoa(tc.who.ID)
		_, body, _ := c.get(path)
		got := strings.Contains(body, `action="`+path+`/password"`) && strings.Contains(body, `action="`+path+`/reset2fa"`)
		if got != tc.offers {
			t.Errorf("page of %s offers password and two-factor resets = %v, want %v", tc.who.Username, got, tc.offers)
		}
	}
	_, body, _ := c.get("/admin/people/" + itoa(adm.ID))
	if !regexp.MustCompile(`(?s)<section[^>]*id="security".*?href="/admin/account".*?</section>`).MatchString(body) {
		t.Error("the security card of the admin's own page does not point to My account")
	}
}

// TestAccountPasswordChangeIsThrottled verifies guessing the current password backs off.
func TestAccountPasswordChangeIsThrottled(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	anna, _ := h.account("anna", "member", "anna")
	c := sessionClient(h, anna)
	const next = "a brand new password"
	for i := 0; i < 6; i++ {
		c.post("/admin/account", "/admin/account/password", url.Values{"current": {"guess number " + itoa(int64(i))}, "password": {next}, "confirm": {next}})
	}
	c.post("/admin/account", "/admin/account/password", url.Values{"current": {testPassword}, "password": {next}, "confirm": {next}})
	got, _ := h.d.GetAccount(ctx, anna.ID)
	if auth.VerifyPassword(got.PasswordHash, next) {
		t.Fatal("password change accepted during backoff after repeated wrong guesses")
	}
}

// TestBackupCodeRegenerationIsThrottled verifies guessing the current code backs off.
func TestBackupCodeRegenerationIsThrottled(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	anna, secret := h.account("anna", "member", "anna")
	c := sessionClient(h, anna)
	for i := 0; i < 6; i++ {
		c.post("/admin/account", "/admin/account/codes", url.Values{"code": {"000000"}})
	}
	c.post("/admin/account", "/admin/account/codes", url.Values{"code": {auth.TOTPCode(secret, time.Now())}})
	if n := h.d.RemainingBackupCodes(ctx, anna.ID); n != 0 {
		t.Fatalf("backup codes issued during backoff: %d", n)
	}
}

// fakeTelegram records link requests made by the web layer.
type fakeTelegram struct{ links int }

// LinkURL counts a link request and returns a fixed deep link.
func (f *fakeTelegram) LinkURL(context.Context, int64) (string, error) {
	f.links++
	return "https://t.me/test_bot?start=token", nil
}

// BotName returns a fixed bot name.
func (f *fakeTelegram) BotName(context.Context) (string, error) { return "test_bot", nil }

// SetGroupChat ignores group changes.
func (f *fakeTelegram) SetGroupChat(int64) {}

// TestTelegramLinkNeedsPassword verifies a session alone cannot attach a Telegram approver.
func TestTelegramLinkNeedsPassword(t *testing.T) {
	h := newHarness(t)
	tg := &fakeTelegram{}
	h.s.TG = tg
	anna, _ := h.account("anna", "admin", "anna")
	c := sessionClient(h, anna)
	_, page, _ := c.get("/admin/alerts")
	form := regexp.MustCompile(`(?s)<form[^>]*action="/admin/alerts/telegram/link".*?</form>`).FindString(page)
	if !regexp.MustCompile(`<input[^>]*type="password"[^>]*name="current"`).MatchString(form) {
		t.Fatalf("the link form does not ask for the password: %q", form)
	}
	c.post("/admin/alerts", "/admin/alerts/telegram/link", nil)
	c.post("/admin/alerts", "/admin/alerts/telegram/link", url.Values{"current": {"not the password"}})
	if tg.links != 0 {
		t.Fatal("Telegram link created without the account password")
	}
	c.post("/admin/alerts", "/admin/alerts/telegram/link", url.Values{"current": {testPassword}})
	if tg.links != 1 {
		t.Fatalf("Telegram link with the password: %d", tg.links)
	}
}

// TestOwnPasswordChangeUnlinksTelegram verifies a password change also revokes the Telegram approver.
func TestOwnPasswordChangeUnlinksTelegram(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	anna, _ := h.account("anna", "admin", "anna")
	if err := h.d.LinkChat(ctx, anna.ID, 4242, "@anna"); err != nil {
		t.Fatal(err)
	}
	c := sessionClient(h, anna)
	const next = "a brand new password"
	c.post("/admin/account", "/admin/account/password", url.Values{"current": {testPassword}, "password": {next}, "confirm": {next}})
	got, _ := h.d.GetAccount(ctx, anna.ID)
	if !auth.VerifyPassword(got.PasswordHash, next) {
		t.Fatal("password was not changed")
	}
	if _, err := h.d.LinkForAccount(ctx, anna.ID); err == nil {
		t.Fatal("Telegram link survived a password change")
	}
}

// TestBackupCodeFitsTheSignInField verifies the two-factor sign-in form
// accepts a backup code as issued: the browser enforces the field's length and
// pattern before the server ever sees the code.
func TestBackupCodeFitsTheSignInField(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	anna, _ := h.account("anna", "admin", "")
	codes, err := auth.NewBackupCodes(ctx, h.d, anna.ID)
	if err != nil {
		t.Fatal(err)
	}
	c := h.client()
	if code, _, _ := c.post("/admin/login", "/admin/login", url.Values{"username": {"anna"}, "password": {testPassword}}); code != http.StatusSeeOther {
		t.Fatalf("password step: %d", code)
	}
	_, body, _ := c.get("/admin/login/2fa")
	field := regexp.MustCompile(`<input[^>]*name="code"[^>]*>`).FindString(body)
	limit, _ := strconv.Atoi(regexp.MustCompile(`maxlength="(\d+)"`).FindStringSubmatch(field)[1])
	pattern := regexp.MustCompile(`pattern="([^"]+)"`).FindStringSubmatch(field)[1]
	if len(codes[0]) > limit || !regexp.MustCompile("^(?:"+pattern+")$").MatchString(codes[0]) {
		t.Fatalf("backup code %q does not fit the field %s", codes[0], field)
	}
	if code, _, _ := c.post("/admin/login/2fa", "/admin/login/2fa", url.Values{"code": {codes[0]}}); code != http.StatusSeeOther {
		t.Fatalf("sign-in with a backup code: %d", code)
	}
}
