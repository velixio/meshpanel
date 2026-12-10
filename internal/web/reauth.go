package web

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/meshpanel/meshpanel/internal/auth"
	"github.com/meshpanel/meshpanel/internal/perm"
)

// reauthNeed selects which of the caller's own credentials a sensitive change
// checks again.
type reauthNeed int

const (
	// needPassword reads the current password from the "current" form field.
	needPassword reauthNeed = 1 << iota
	// needTOTP reads a current authenticator code from the "code" form field.
	needTOTP
	// needCode is needTOTP that also accepts an unused backup code.
	needCode
)

// pendingTOTPTTL is how long a confirmed authenticator move stays open.
const pendingTOTPTTL = 10 * time.Minute

// reauth checks the caller's own credentials again before a sensitive account
// change. A signed-in session is not enough for those: a borrowed or stolen
// session must not become permanent control of the account. Attempts share
// sign-in's backoff so the session cannot be used to guess the credentials.
func (s *Server) reauth(r *http.Request, need reauthNeed) error {
	id := who(r)
	key := "reauth:" + id.Account.Username
	if ok, wait := s.Limiter.Acquire(key); !ok {
		return fmt.Errorf("too many attempts; try again in %s", max(wait.Round(time.Second), time.Second))
	}
	err := s.checkOwnCredentials(r, need)
	if n := s.Limiter.Release(key, err != nil); n == 5 {
		s.securityAlert(fmt.Sprintf("5 failed credential checks for %q from %s while signed in", id.Account.Username, clientIP(r)))
	}
	if err == nil {
		s.Limiter.Reset(key)
	}
	return err
}

// checkOwnCredentials verifies the password first, so a wrong password never
// consumes a one-time code.
func (s *Server) checkOwnCredentials(r *http.Request, need reauthNeed) error {
	ctx := r.Context()
	acc := who(r).Account
	if need&needPassword != 0 && !auth.VerifyPassword(acc.PasswordHash, r.PostFormValue("current")) {
		return errors.New("your current password is wrong")
	}
	if need&(needTOTP|needCode) == 0 {
		return nil
	}
	code := strings.TrimSpace(r.PostFormValue("code"))
	step, ok := auth.ValidateTOTPStep(acc.TOTPSecret, code, time.Now())
	if ok {
		ok, _ = s.DB.UseTOTPStep(ctx, acc.ID, step)
	}
	if !ok && need&needCode != 0 && len(code) > 6 {
		ok = auth.UseBackupCode(ctx, s.DB, acc.ID, code)
	}
	if ok {
		return nil
	}
	if need&needCode != 0 {
		return errors.New("enter the current code from your authenticator app, or an unused backup code (each works once)")
	}
	return errors.New("enter the current code from your authenticator app (each code works once)")
}

// pendingTOTPKey names the setting that holds an account's staged authenticator.
func pendingTOTPKey(accountID int64) string {
	return "pending_totp." + strconv.FormatInt(accountID, 10)
}

// stagePendingTOTP creates the replacement authenticator secret for a move the
// caller has just confirmed with their credentials. It is tied to the
// confirming session and expires, so no other or later session can read the
// secret or finish the move.
func (s *Server) stagePendingTOTP(ctx context.Context, id *identity) error {
	secret, _ := auth.NewTOTPSecret(s.brand(ctx).Name, id.Account.Username)
	value := fmt.Sprintf("%d|%s|%s", time.Now().Add(pendingTOTPTTL).Unix(), id.Session.ID, auth.SealSecret(secret))
	return s.DB.SetSetting(ctx, pendingTOTPKey(id.Account.ID), value)
}

// pendingTOTP returns the sealed secret this session staged, or "" when there
// is none, it expired, or another session staged it.
func (s *Server) pendingTOTP(ctx context.Context, id *identity) string {
	parts := strings.SplitN(s.DB.GetSetting(ctx, pendingTOTPKey(id.Account.ID)), "|", 3)
	if len(parts) != 3 {
		return ""
	}
	expires, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Now().Unix() >= expires || subtle.ConstantTimeCompare([]byte(parts[1]), []byte(id.Session.ID)) != 1 {
		return ""
	}
	return parts[2]
}

// defaultAccessRecheck bounds how long an open terminal or event stream
// outlives the revocation of its session or permissions.
const defaultAccessRecheck = 15 * time.Second

// watchAccess ends a long-lived connection when the access it was opened with
// is gone. A terminal or event stream is authorized once, at the handshake;
// without this, signing a person out, disabling them or changing their role
// would leave it running. Until ctx ends, it periodically confirms that the
// session still exists, the account is enabled and allowed still accepts the
// account's current permissions, and calls stop the first time that fails.
func (s *Server) watchAccess(ctx context.Context, id *identity, stop func(), allowed func(*identity) bool) {
	every := s.accessRecheck
	if every <= 0 {
		every = defaultAccessRecheck
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		acc, err := s.Sessions.Check(ctx, id.Session.ID)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			stop()
			return
		}
		caps := perm.Effective(acc.Role, perm.Cap(acc.ExtraCaps))
		if !allowed(&identity{Session: id.Session, Account: acc, Caps: caps, Scope: perm.ScopeFor(caps, acc.HSUser)}) {
			stop()
			return
		}
	}
}
