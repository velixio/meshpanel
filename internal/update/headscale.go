package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// HeadscaleRepo is the official Headscale repository on GitHub, the default
// source for installs and updates.
const HeadscaleRepo = "juanfont/headscale"

var repoRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// ValidRepo reports whether repo is a plain GitHub owner/name.
func ValidRepo(repo string) bool {
	return repoRE.MatchString(repo) && !strings.Contains(repo, "..")
}

// NewHeadscale checks official Headscale releases. Its downloads use upstream
// checksums over HTTPS, not Meshpanel's release signing key.
func NewHeadscale(current string) *Updater { return NewHeadscaleFrom("", current) }

// NewHeadscaleFrom checks releases of another GitHub repository that publishes
// Headscale-compatible assets; empty means HeadscaleRepo. Downloads still come
// only from GitHub over HTTPS.
func NewHeadscaleFrom(repo, current string) *Updater {
	if repo == "" {
		repo = HeadscaleRepo
	}
	return New(repo, "", current)
}

// HeadscaleUpgradeReason limits automatic installs to patch updates. Minor
// upgrades can require configuration changes and must be performed manually.
func HeadscaleUpgradeReason(current, target string) string {
	a, ok := ParseVersion(current)
	b, valid := ParseVersion(target)
	if !ok || !valid {
		return "The current and target versions must be stable releases."
	}
	if !Newer(target, current) {
		return "No newer release is available."
	}
	if a[0] != b[0] || a[1] != b[1] {
		return "This release changes the major or minor version. Follow Headscale's manual upgrade instructions."
	}
	return ""
}

// DownloadHeadscale downloads and verifies the exact release into a private
// temporary directory. Callers must remove that directory after use.
func (u *Updater) DownloadHeadscale(ctx context.Context, rel *Release, dir string) (string, error) {
	if reason := HeadscaleUpgradeReason(u.Current, rel.Tag); reason != "" {
		return "", errors.New(reason)
	}
	return u.DownloadHeadscaleRelease(ctx, rel, dir)
}

// DownloadHeadscaleRelease downloads the release binary for this architecture
// and verifies it against the release's checksums.txt, without the patch-only
// upgrade rule. A fresh installation uses it directly; DownloadHeadscale adds
// the upgrade rule for existing installations.
func (u *Updater) DownloadHeadscaleRelease(ctx context.Context, rel *Release, dir string) (string, error) {
	if runtime.GOOS != "linux" {
		return "", errors.New("Headscale binary downloads require Linux")
	}
	name := fmt.Sprintf("headscale_%s_linux_%s", rel.Version, runtime.GOARCH)
	binURL, ok := rel.assets[name]
	sumsURL, sumsOK := rel.assets["checksums.txt"]
	if !ok || !sumsOK {
		return "", errors.New("the release has no binary/checksum for this architecture")
	}
	sums, err := u.get(ctx, sumsURL, maxSmall, "")
	if err != nil {
		return "", err
	}
	want, ok := checksumFor(sums, name)
	if !ok {
		return "", errors.New("Headscale binary is missing from checksums.txt")
	}
	resp, err := u.do(ctx, binURL, "")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	path := filepath.Join(dir, "headscale")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxBinary+1))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	if n > maxBinary || hex.EncodeToString(h.Sum(nil)) != want {
		return "", errors.New("Headscale download failed checksum verification")
	}
	return path, nil
}

// HeadscaleExampleConfig fetches config-example.yaml from the release's own
// source tag, so a fresh configuration matches that release's schema. It is
// read from GitHub over HTTPS like the release metadata.
func (u *Updater) HeadscaleExampleConfig(ctx context.Context, rel *Release) ([]byte, error) {
	if _, ok := ParseVersion(rel.Tag); !ok {
		return nil, errors.New("the release tag is not a stable version")
	}
	return u.get(ctx, u.Raw+"/"+u.Repo+"/"+rel.Tag+"/config-example.yaml", maxSmall, "")
}
