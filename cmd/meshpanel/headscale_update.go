package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/meshpanel/meshpanel/internal/hsupdate"
	"github.com/meshpanel/meshpanel/internal/update"
)

// runHeadscale dispatches the privileged Headscale helpers that Settings also
// uses: a fresh installation and a verified patch upgrade.
func runHeadscale(args []string) error {
	if len(args) > 0 && args[0] == "install" {
		return runHeadscaleInstall(args[1:])
	}
	if len(args) == 0 || args[0] != "update" {
		return errors.New("usage: meshpanel headscale update [--check] [-c /etc/meshpanel/headscale-update.yaml]\n       meshpanel headscale install --server-url https://headscale.example.com [--base-domain tailnet.internal] [-c …]")
	}
	fs := flag.NewFlagSet("headscale update", flag.ContinueOnError)
	path := fs.String("c", hsupdate.ConfigPath, "root-owned Headscale update configuration (not the panel config)")
	check := fs.Bool("check", false, "check the latest release without installing")
	fromUI := fs.Bool("from-ui", false, "read the exact confirmed release tag from standard input")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments to headscale update")
	}
	if *fromUI && (*path != hsupdate.ConfigPath || *check) {
		return errors.New("UI helper requires the default update configuration")
	}
	if !*check && os.Geteuid() != 0 {
		return errors.New("Headscale installation requires root; run with sudo")
	}
	var want string
	if *fromUI {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 65))
		if err != nil {
			return err
		}
		want = strings.TrimSpace(string(b))
		if len(b) > 64 {
			return errors.New("invalid release tag")
		}
		if _, ok := update.ParseVersion(want); !ok {
			return errors.New("invalid release tag")
		}
	}
	cfg, err := hsupdate.Load(*path)
	if err != nil {
		return err
	}
	signalCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	ctx, cancel := context.WithTimeout(signalCtx, 10*time.Minute)
	defer cancel()
	if *check {
		current, err := hsupdate.Current(ctx, cfg)
		if err != nil {
			return err
		}
		rel, err := update.NewHeadscaleFrom(cfg.Repo, current).Latest(ctx, true)
		if err != nil {
			return err
		}
		fmt.Printf("Headscale installed: %s; latest: %s\n", current, rel.Tag)
		if reason := update.HeadscaleUpgradeReason(current, rel.Tag); reason != "" {
			fmt.Println(reason)
		}
		return nil
	}
	msg, err := hsupdate.Upgrade(ctx, cfg, want)
	if err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}

// runHeadscaleInstall installs the latest supported Headscale release where
// none exists. With --from-ui it reads the confirmed release tag, server URL
// and MagicDNS domain from standard input, one per line, and accepts only the
// default helper configuration, matching the fixed sudoers entry.
func runHeadscaleInstall(args []string) error {
	fs := flag.NewFlagSet("headscale install", flag.ContinueOnError)
	path := fs.String("c", hsupdate.ConfigPath, "root-owned Headscale helper configuration (not the panel config)")
	serverURL := fs.String("server-url", "", "public https URL clients use to reach Headscale")
	baseDomain := fs.String("base-domain", "tailnet.internal", "MagicDNS domain for device names")
	fromUI := fs.Bool("from-ui", false, "read tag, server URL and MagicDNS domain from standard input")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments to headscale install")
	}
	if os.Geteuid() != 0 {
		return errors.New("Headscale installation requires root; run with sudo")
	}
	var want string
	settings := hsupdate.Settings{ServerURL: *serverURL, BaseDomain: *baseDomain}
	if *fromUI {
		if *path != hsupdate.ConfigPath || *serverURL != "" {
			return errors.New("UI helper requires the default configuration and reads its values from standard input")
		}
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 1025))
		if err != nil {
			return err
		}
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(b) > 1024 || len(lines) != 3 {
			return errors.New("expected release tag, server URL and MagicDNS domain on standard input")
		}
		want = strings.TrimSpace(lines[0])
		if _, ok := update.ParseVersion(want); !ok {
			return errors.New("invalid release tag")
		}
		settings = hsupdate.Settings{ServerURL: strings.TrimSpace(lines[1]), BaseDomain: strings.TrimSpace(lines[2])}
	}
	if _, err := settings.Normalize(); err != nil {
		return err
	}
	cfg, err := hsupdate.Load(*path)
	if err != nil {
		return err
	}
	signalCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	ctx, cancel := context.WithTimeout(signalCtx, 10*time.Minute)
	defer cancel()
	msg, err := hsupdate.Fresh(ctx, cfg, want, settings)
	if err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}
