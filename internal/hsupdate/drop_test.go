package hsupdate

import (
	"context"
	"errors"
	"os"
	"os/user"
	"slices"
	"strings"
	"testing"
)

// knownAccounts is a lookup that knows one account, headscale (uid 991, gid 990).
func knownAccounts(name string) (*user.User, error) {
	if name == "headscale" {
		return &user.User{Username: name, Uid: "991", Gid: "990", HomeDir: "/var/lib/headscale"}, nil
	}
	return nil, user.UnknownUserError(name)
}

// TestRootSwitchesToTheServiceAccount verifies the root helper runs the
// Headscale binary with the service account's identity and none of root's
// groups: a downloaded release must not execute as root.
func TestRootSwitchesToTheServiceAccount(t *testing.T) {
	who, err := identityFor("headscale", 0, knownAccounts)
	if err != nil || who == nil {
		t.Fatalf("identity for the service account: %+v, %v", who, err)
	}
	if who.cred.Uid != 991 || who.cred.Gid != 990 || !slices.Equal(who.cred.Groups, []uint32{990}) || who.cred.NoSetGroups {
		t.Fatalf("credential = %+v, want uid 991, gid 990, groups [990]", who.cred)
	}
	if who.home != "/var/lib/headscale" {
		t.Fatalf("home = %q", who.home)
	}
}

// TestRootNeverFallsBackToRoot verifies an account that cannot be resolved is
// an error, not a silent run as root.
func TestRootNeverFallsBackToRoot(t *testing.T) {
	if who, err := identityFor("ghost", 0, knownAccounts); err == nil {
		t.Fatalf("unknown account resolved to %+v", who)
	}
}

// TestServiceRunningAsRootKeepsRoot verifies no switch is attempted when the
// service itself runs as root: the helper then holds no more than the service.
func TestServiceRunningAsRootKeepsRoot(t *testing.T) {
	for _, name := range []string{"", "root"} {
		if who, err := identityFor(name, 0, knownAccounts); err != nil || who != nil {
			t.Fatalf("service account %q: %+v, %v", name, who, err)
		}
	}
}

// TestUnprivilegedCallerKeepsItsIdentity verifies a caller that is not root,
// which cannot switch accounts, runs the binary as itself.
func TestUnprivilegedCallerKeepsItsIdentity(t *testing.T) {
	if who, err := identityFor("headscale", 1000, knownAccounts); err != nil || who != nil {
		t.Fatalf("unprivileged caller: %+v, %v", who, err)
	}
}

// TestServiceAccountComesFromTheUnit verifies the account is the unit's own
// User= setting as systemd reports it.
func TestServiceAccountComesFromTheUnit(t *testing.T) {
	var asked []string
	show := func(_ context.Context, name string, args ...string) ([]byte, error) {
		asked = append(asked, name+" "+strings.Join(args, " "))
		return []byte("headscale\n"), nil
	}
	got, err := serviceAccount(context.Background(), show, "headscale.service")
	if err != nil || got != "headscale" {
		t.Fatalf("service account = %q, %v", got, err)
	}
	if want := []string{"/usr/bin/systemctl show --property=User --value -- headscale.service"}; !slices.Equal(asked, want) {
		t.Fatalf("asked systemd %q, want %q", asked, want)
	}
	failing := func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("no systemd") }
	if _, err := serviceAccount(context.Background(), failing, "headscale.service"); err == nil {
		t.Fatal("a failed systemd query was treated as an answer")
	}
	if _, err := serviceAccount(context.Background(), show, "--now"); err == nil {
		t.Fatal("an invalid unit name was passed to systemctl")
	}
}

// TestRootRunsCommandsAsTheAccount verifies the switch for real. It needs
// root, so it is skipped in ordinary runs; run the compiled test binary under
// sudo to exercise it.
func TestRootRunsCommandsAsTheAccount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to switch accounts")
	}
	nobody, err := user.Lookup("nobody")
	if err != nil {
		t.Fatal(err)
	}
	for flag, want := range map[string]string{"-u": nobody.Uid, "-G": nobody.Gid} {
		out, err := outputAs("nobody")(context.Background(), "/usr/bin/id", flag)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.TrimSpace(string(out)); got != want {
			t.Errorf("id %s as nobody = %q, want %q", flag, got, want)
		}
	}
}
