package hsupdate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
)

// runIdentity is the account a command is switched to before it runs.
type runIdentity struct {
	cred *syscall.Credential
	name string
	home string
}

// identityFor decides which account the Headscale binary runs as. The helper
// is root, and the binary is a downloaded release: it gets the identity of the
// Headscale service and nothing more. It returns nil when no switch applies:
// the caller is not root and cannot switch, or the service itself runs as
// root. An account that cannot be resolved is an error, never a run as root.
func identityFor(account string, euid int, lookup func(string) (*user.User, error)) (*runIdentity, error) {
	if euid != 0 || account == "" || account == "root" {
		return nil, nil
	}
	u, err := lookup(account)
	if err != nil {
		return nil, fmt.Errorf("refusing to run Headscale as root: %w", err)
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("refusing to run Headscale as root: account %s has uid %q", account, u.Uid)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("refusing to run Headscale as root: account %s has gid %q", account, u.Gid)
	}
	if uid == 0 {
		return nil, nil
	}
	return &runIdentity{
		cred: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{uint32(gid)}},
		name: u.Username, home: u.HomeDir,
	}, nil
}

// apply makes cmd run as the identity, away from root's home and directory.
func (r *runIdentity) apply(cmd *exec.Cmd) {
	if r == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: r.cred}
	cmd.Dir = "/"
	cmd.Env = append(os.Environ(), "HOME="+r.home, "USER="+r.name, "LOGNAME="+r.name)
}

// serviceAccount asks systemd which account the unit runs as. An empty answer
// means root: the unit sets no User=, or systemd does not know the unit.
func serviceAccount(ctx context.Context, show Output, service string) (string, error) {
	if !ValidServiceName(service) {
		return "", errors.New("headscale.service must be a systemd .service unit name")
	}
	out, err := show(ctx, "/usr/bin/systemctl", "show", "--property=User", "--value", "--", service)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// outputAs returns a runner for a fixed executable that switches to account
// first when the caller is root. It returns standard output only, so log lines
// on standard error cannot be mistaken for the result.
func outputAs(account string) func(context.Context, string, ...string) ([]byte, error) {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		who, err := identityFor(account, os.Geteuid(), user.Lookup)
		if err != nil {
			return nil, err
		}
		var stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Stderr = &stderr
		who.apply(cmd)
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(stderr.String()))
		}
		return out, nil
	}
}
