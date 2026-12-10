package web

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/meshpanel/meshpanel/internal/hsupdate"
	"github.com/meshpanel/meshpanel/internal/perm"
)

// serviceView is the Settings → Headscale service card.
type serviceView struct {
	Known      bool // systemd answered
	Unit       string
	State      hsupdate.ServiceState
	Err        string
	CanRestart bool
	// Install is shown to owners only when systemd does not know the unit.
	CanInstall bool
	InstallOn  bool
	Latest     string
	InstallWhy string
	ServerURL  string
	BaseDomain string
}

// headscaleServiceView reads the unit state and decides which actions apply.
func (s *Server) headscaleServiceView(ctx context.Context) serviceView {
	v := serviceView{Unit: s.Cfg.Headscale.Service, CanRestart: s.RestartHeadscale != nil, InstallOn: s.InstallFreshHeadscale != nil, ServerURL: s.Cfg.Server.PublicURL, BaseDomain: "tailnet.internal"}
	if s.HeadscaleService == nil {
		return v
	}
	sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	st, err := s.HeadscaleService(sctx)
	if err != nil {
		v.Err = friendly(err)
		return v
	}
	v.Known, v.State = true, st
	v.CanInstall = !st.Installed && !s.Poller.Healthy()
	if v.CanInstall && s.HeadscaleUpdater != nil {
		if rel, _ := s.HeadscaleUpdater.Cached(); rel != nil {
			v.Latest = rel.Tag
			if _, err := hsupdate.CheckFreshVersion(rel.Tag); err != nil {
				v.InstallWhy = err.Error()
			}
		}
	}
	return v
}

// headscaleRestartPost restarts Headscale for owners and waits for health.
func (s *Server) headscaleRestartPost(w http.ResponseWriter, r *http.Request, here string) {
	if !s.need(w, r, perm.Owner) {
		return
	}
	if s.RestartHeadscale == nil {
		s.failed(w, r, here, errors.New("restarting needs headscale.restart_command in meshpanel's config"))
		return
	}
	// Finish the restart even if the browser goes away.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Minute)
	defer cancel()
	if err := s.RestartHeadscale(ctx); err != nil {
		s.audit(r, "headscale.restart_failed", s.Cfg.Headscale.Service, nil, friendly(err))
		s.failed(w, r, here, err)
		return
	}
	s.audit(r, "headscale.restart", s.Cfg.Headscale.Service, nil, "healthy")
	s.Poller.Refresh()
	s.ok(w, r, here, "Headscale restarted and is healthy.")
}

// headscaleInstallPost installs Headscale for owners where none exists. The
// release must be the one the owner saw, and the root helper checks it again.
func (s *Server) headscaleInstallPost(w http.ResponseWriter, r *http.Request, here string) {
	if !s.need(w, r, perm.Owner) {
		return
	}
	if s.InstallFreshHeadscale == nil || s.HeadscaleUpdater == nil {
		s.failed(w, r, here, errors.New("Headscale installation is not enabled; set headscale.install_enabled and install the helper first"))
		return
	}
	settings, err := hsupdate.Settings{ServerURL: r.PostFormValue("server_url"), BaseDomain: r.PostFormValue("base_domain")}.Normalize()
	if err != nil {
		s.failed(w, r, here, err)
		return
	}
	if s.HeadscaleService != nil {
		st, err := s.HeadscaleService(r.Context())
		if err != nil {
			s.failed(w, r, here, err)
			return
		}
		if st.Installed {
			s.failed(w, r, here, errors.New("Headscale is already installed"))
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Minute)
	defer cancel()
	rel, err := s.HeadscaleUpdater.Latest(ctx, true)
	if err != nil {
		s.failed(w, r, here, err)
		return
	}
	if r.PostFormValue("tag") != rel.Tag {
		s.failed(w, r, here, errors.New("latest Headscale release changed ("+rel.Tag+"); check again before installing"))
		return
	}
	if _, err := hsupdate.CheckFreshVersion(rel.Tag); err != nil {
		s.failed(w, r, here, err)
		return
	}
	msg, err := s.InstallFreshHeadscale(ctx, rel.Tag, settings)
	if err != nil {
		s.audit(r, "headscale.install_failed", rel.Tag, nil, friendly(err))
		s.failed(w, r, here, err)
		return
	}
	s.audit(r, "headscale.install", rel.Tag, nil, settings.ServerURL)
	if s.RestartPanel != nil {
		msg += " Meshpanel is restarting to connect; reload this page in a few seconds."
		go func() {
			time.Sleep(1500 * time.Millisecond) // let this response reach the browser
			s.RestartPanel()
		}()
	}
	s.ok(w, r, here, msg)
}

// headscaleInstallCheckPost fetches the latest release so owners can confirm
// the exact version before a fresh installation.
func (s *Server) headscaleInstallCheckPost(w http.ResponseWriter, r *http.Request, here string) {
	if !s.need(w, r, perm.Owner) {
		return
	}
	if s.HeadscaleUpdater == nil {
		s.failed(w, r, here, errors.New("Headscale release checking is unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	rel, err := s.HeadscaleUpdater.Latest(ctx, true)
	if err != nil {
		s.failed(w, r, here, err)
		return
	}
	s.ok(w, r, here, "Latest stable Headscale release: "+rel.Tag)
}
