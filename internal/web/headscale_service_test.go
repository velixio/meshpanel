package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/meshpanel/meshpanel/internal/hsupdate"
	"github.com/meshpanel/meshpanel/internal/update"
)

// TestHeadscaleServiceRestartOwnerOnly checks the status card and owner-only restart.
func TestHeadscaleServiceRestartOwnerOnly(t *testing.T) {
	h := newHarness(t)
	h.s.HeadscaleService = func(context.Context) (hsupdate.ServiceState, error) {
		return hsupdate.ServiceState{Installed: true, Active: "active", Sub: "running", Enabled: "enabled", Restarts: 2}, nil
	}
	var restarts atomic.Int32
	h.s.RestartHeadscale = func(context.Context) error { restarts.Add(1); return nil }
	_, ownerSecret := h.account("boss", "owner", "")
	_, adminSecret := h.account("adm", "admin", "")
	a := h.client()
	a.login("adm", adminSecret)
	_, body, _ := a.get("/admin/settings")
	if !strings.Contains(body, "Headscale service") || strings.Contains(body, "Restart Headscale") {
		t.Fatal("admin should see status without restart")
	}
	if code, _, _ := a.post("/admin/settings", "/admin/settings/headscale_restart", nil); code != http.StatusForbidden || restarts.Load() != 0 {
		t.Fatalf("admin restart: %d", code)
	}
	o := h.client()
	o.login("boss", ownerSecret)
	_, body, _ = o.get("/admin/settings")
	if !strings.Contains(body, "Restart Headscale") || !strings.Contains(body, "hx-confirm=\"Restart Headscale?") {
		t.Fatal("owner restart missing")
	}
	o.post("/admin/settings", "/admin/settings/headscale_restart", nil)
	if restarts.Load() != 1 {
		t.Fatal("did not restart")
	}
}

// TestHeadscaleFreshInstall checks that install is offered only where Headscale
// is missing, needs the confirmed release, and restarts the panel afterwards.
func TestHeadscaleFreshInstall(t *testing.T) {
	h := newHarness(t)
	h.s.Poller.(*fakePoller).down = true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"tag_name": "v0.29.8", "html_url": "https://github.com/juanfont/headscale/releases/tag/v0.29.8"})
	}))
	defer srv.Close()
	u := update.NewHeadscale("")
	u.API = srv.URL
	u.AllowURL = func(p *url.URL) bool { return p.Host == srv.Listener.Addr().String() }
	h.s.HeadscaleUpdater = u
	installed := false
	h.s.HeadscaleService = func(context.Context) (hsupdate.ServiceState, error) {
		return hsupdate.ServiceState{Installed: installed}, nil
	}
	var got []string
	h.s.InstallFreshHeadscale = func(_ context.Context, tag string, s hsupdate.Settings) (string, error) {
		got = append(got, tag, s.ServerURL, s.BaseDomain)
		installed = true
		return "Headscale v0.29.8: installed", nil
	}
	restarted := make(chan struct{}, 1)
	h.s.RestartPanel = func() { restarted <- struct{}{} }
	_, ownerSecret := h.account("boss", "owner", "")
	_, adminSecret := h.account("adm", "admin", "")
	a := h.client()
	a.login("adm", adminSecret)
	form := url.Values{"tag": {"v0.29.8"}, "server_url": {"https://hs.example.com"}, "base_domain": {"tailnet.internal"}}
	if code, _, _ := a.post("/admin/settings", "/admin/settings/headscale_install", form); code != http.StatusForbidden {
		t.Fatalf("admin install: %d", code)
	}
	o := h.client()
	o.login("boss", ownerSecret)
	_, body, _ := o.get("/admin/settings")
	if !strings.Contains(body, "Check latest Headscale release") {
		t.Fatal("check button missing")
	}
	o.post("/admin/settings", "/admin/settings/headscale_install_check", nil)
	_, body, _ = o.get("/admin/settings")
	if !strings.Contains(body, "Install Headscale v0.29.8") || !strings.Contains(body, `name="server_url"`) {
		t.Fatal("install form missing")
	}
	bad := url.Values{"tag": {"v0.29.7"}, "server_url": {"https://hs.example.com"}, "base_domain": {"tailnet.internal"}}
	o.post("/admin/settings", "/admin/settings/headscale_install", bad)
	bad = url.Values{"tag": {"v0.29.8"}, "server_url": {"http://hs.example.com"}, "base_domain": {"tailnet.internal"}}
	o.post("/admin/settings", "/admin/settings/headscale_install", bad)
	if len(got) != 0 {
		t.Fatal("installed with a stale tag or invalid URL")
	}
	o.post("/admin/settings", "/admin/settings/headscale_install", form)
	if strings.Join(got, " ") != "v0.29.8 https://hs.example.com tailnet.internal" {
		t.Fatalf("install args: %v", got)
	}
	<-restarted
	o.post("/admin/settings", "/admin/settings/headscale_install", form)
	if len(got) != 3 {
		t.Fatal("installed twice")
	}
	_, body, _ = o.get("/admin/settings")
	if strings.Contains(body, "Install Headscale v0.29.8") {
		t.Fatal("install offered while installed")
	}
}
