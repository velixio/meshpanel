package hsupdate

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var unitRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]*\.service$`)

// ValidServiceName reports whether name is a plain systemd service unit name.
func ValidServiceName(name string) bool { return unitRE.MatchString(name) }

// ServiceState is what systemd reports about the Headscale service. Reading it
// needs no privileges.
type ServiceState struct {
	Installed bool   // systemd knows the unit
	Active    string // active, inactive, failed, activating, …
	Sub       string // running, dead, auto-restart, …
	Enabled   string // enabled, disabled, static, …
	Since     time.Time
	Restarts  int
	PID       int
}

// Running reports whether the service's main process is up.
func (s ServiceState) Running() bool { return s.Active == "active" }

// Output runs a command and returns its standard output; ReadService takes it
// as a parameter so tests need no systemd.
type Output func(ctx context.Context, name string, args ...string) ([]byte, error)

// SystemctlShow runs systemctl with a fixed executable path.
func SystemctlShow(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name != "/usr/bin/systemctl" {
		return nil, errors.New("only systemctl may be run")
	}
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return nil, fmt.Errorf("systemctl show: %w", err)
	}
	return out, nil
}

// ReadService asks systemd for the unit's state. A unit systemd does not know
// is reported as not installed rather than as an error.
func ReadService(ctx context.Context, run Output, service string) (ServiceState, error) {
	var s ServiceState
	if !ValidServiceName(service) {
		return s, errors.New("headscale.service must be a systemd .service unit name")
	}
	out, err := run(ctx, "/usr/bin/systemctl", "show", "--timestamp=unix",
		"--property=LoadState,ActiveState,SubState,UnitFileState,ActiveEnterTimestamp,NRestarts,MainPID", "--", service)
	if err != nil {
		return s, err
	}
	props := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			props[k] = v
		}
	}
	if props["LoadState"] == "" {
		return s, errors.New("systemctl show returned no LoadState")
	}
	s.Installed = props["LoadState"] != "not-found"
	s.Active, s.Sub, s.Enabled = props["ActiveState"], props["SubState"], props["UnitFileState"]
	s.Restarts, _ = strconv.Atoi(props["NRestarts"])
	s.PID, _ = strconv.Atoi(props["MainPID"])
	if ts, ok := strings.CutPrefix(props["ActiveEnterTimestamp"], "@"); ok {
		if sec, err := strconv.ParseInt(ts, 10, 64); err == nil && sec > 0 {
			s.Since = time.Unix(sec, 0)
		}
	}
	return s, nil
}
