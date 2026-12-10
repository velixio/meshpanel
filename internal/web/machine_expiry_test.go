package web

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestMemberCannotTurnOffKeyExpiry verifies a member cannot make their own
// device stay signed in forever: key expiry is the company's re-approval
// control, so only people who administer machines may switch it off. A member
// may still switch it back on.
func TestMemberCannotTurnOffKeyExpiry(t *testing.T) {
	h := newHarness(t)
	expires := time.Now().Add(24 * time.Hour)
	h.s.Poller.(*fakePoller).nodes[0].Expiry = &expires
	_, secret := h.account("ravi", "member", "ravi")
	c := h.client()
	c.login("ravi", secret)

	_, body, _ := c.get("/admin/machines/1")
	if strings.Contains(body, "Turn off key expiry") {
		t.Error("a member is offered the control that turns key expiry off")
	}
	if code, _, _ := c.post("/admin/machines/1", "/admin/machines/1/expiry", url.Values{"expiry": {"off"}}); code != http.StatusForbidden {
		t.Errorf("member turning key expiry off: status %d, want 403", code)
	}
	c.post("/admin/machines/1", "/admin/machines/1/expiry", url.Values{"expiry": {"on"}})
	if want := []string{"1 off=false"}; !slices.Equal(h.hs.expiryOff, want) {
		t.Fatalf("key expiry changes by a member = %v, want %v", h.hs.expiryOff, want)
	}
}

// TestAdminCanTurnOffKeyExpiry verifies machine administrators keep the control.
func TestAdminCanTurnOffKeyExpiry(t *testing.T) {
	h := newHarness(t)
	expires := time.Now().Add(24 * time.Hour)
	h.s.Poller.(*fakePoller).nodes[0].Expiry = &expires
	_, secret := h.account("anna", "admin", "")
	c := h.client()
	c.login("anna", secret)
	if _, body, _ := c.get("/admin/machines/1"); !strings.Contains(body, "Turn off key expiry") {
		t.Error("an admin is not offered the control that turns key expiry off")
	}
	c.post("/admin/machines/1", "/admin/machines/1/expiry", url.Values{"expiry": {"off"}})
	if want := []string{"1 off=true"}; !slices.Equal(h.hs.expiryOff, want) {
		t.Fatalf("key expiry changes by an admin = %v, want %v", h.hs.expiryOff, want)
	}
}
