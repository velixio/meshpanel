package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/meshpanel/meshpanel/internal/db"
)

// dialWS opens a WebSocket to path with the client's cookies.
func dialWS(t *testing.T, c *client, path string) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, strings.Replace(c.h.srv.URL, "http", "ws", 1)+path, &websocket.DialOptions{HTTPClient: c.c})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.CloseNow() })
	return ws
}

// closedWithin reports whether the server ends the connection within d.
func closedWithin(ws *websocket.Conn, d time.Duration) bool {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	for {
		if _, _, err := ws.Read(ctx); err != nil {
			return ctx.Err() == nil
		}
	}
}

// openTerminal signs ravi in, opens browser SSH to their machine and waits for
// the shell's greeting.
func openTerminal(t *testing.T, h *harness) (*db.Account, *websocket.Conn) {
	t.Helper()
	withSSH(h)
	h.s.accessRecheck = 20 * time.Millisecond
	ravi, secret := h.account("ravi", "member", "ravi")
	c := h.client()
	c.login("ravi", secret)
	ws := dialWS(t, c, "/admin/machines/1/ssh/ws?user=deploy&c=100&r=30")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var got strings.Builder
	for !strings.Contains(got.String(), "welcome") {
		typ, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if typ == websocket.MessageBinary {
			got.Write(b)
		}
	}
	return ravi, ws
}

// TestBrowserSSHStaysOpenWhileAllowed verifies the periodic access check does
// not disturb a terminal whose owner is still signed in and allowed.
func TestBrowserSSHStaysOpenWhileAllowed(t *testing.T) {
	h := newHarness(t)
	_, ws := openTerminal(t, h)
	if closedWithin(ws, 200*time.Millisecond) {
		t.Fatal("terminal closed although nothing was revoked")
	}
}

// TestRevokedSessionClosesBrowserSSH verifies signing a person out everywhere
// also ends the root shell they already have open.
func TestRevokedSessionClosesBrowserSSH(t *testing.T) {
	h := newHarness(t)
	ravi, ws := openTerminal(t, h)
	if err := h.d.DeleteSessionsFor(context.Background(), ravi.ID, ""); err != nil {
		t.Fatal(err)
	}
	if !closedWithin(ws, 3*time.Second) {
		t.Fatal("terminal stayed open after its session was revoked")
	}
}

// TestDisabledAccountClosesBrowserSSH verifies disabling an account ends its
// open terminal.
func TestDisabledAccountClosesBrowserSSH(t *testing.T) {
	h := newHarness(t)
	ravi, ws := openTerminal(t, h)
	if err := h.d.SetDisabled(context.Background(), ravi.ID, true); err != nil {
		t.Fatal(err)
	}
	if !closedWithin(ws, 3*time.Second) {
		t.Fatal("terminal stayed open after its account was disabled")
	}
}

// TestLostRoleClosesBrowserSSH verifies taking browser SSH away from a person
// ends the terminal they already have open.
func TestLostRoleClosesBrowserSSH(t *testing.T) {
	h := newHarness(t)
	ravi, ws := openTerminal(t, h)
	if err := h.d.SetRole(context.Background(), ravi.ID, "viewer"); err != nil {
		t.Fatal(err)
	}
	if !closedWithin(ws, 3*time.Second) {
		t.Fatal("terminal stayed open after its owner lost browser SSH")
	}
}

// TestRevokedSessionClosesLiveUpdates verifies the dashboard's event stream
// stops for a session that was revoked.
func TestRevokedSessionClosesLiveUpdates(t *testing.T) {
	h := newHarness(t)
	h.s.accessRecheck = 20 * time.Millisecond
	anna, secret := h.account("anna", "admin", "")
	c := h.client()
	c.login("anna", secret)
	ws := dialWS(t, c, "/admin/ws")
	if err := h.d.DeleteSessionsFor(context.Background(), anna.ID, ""); err != nil {
		t.Fatal(err)
	}
	if !closedWithin(ws, 3*time.Second) {
		t.Fatal("event stream stayed open after its session was revoked")
	}
}

// TestLiveUpdatesStayOpenWhileAllowed verifies the periodic access check does
// not disturb the event stream of a session that is still valid.
func TestLiveUpdatesStayOpenWhileAllowed(t *testing.T) {
	h := newHarness(t)
	h.s.accessRecheck = 20 * time.Millisecond
	_, secret := h.account("anna", "admin", "")
	c := h.client()
	c.login("anna", secret)
	if closedWithin(dialWS(t, c, "/admin/ws"), 200*time.Millisecond) {
		t.Fatal("event stream closed although nothing was revoked")
	}
}
