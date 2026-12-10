package hsupdate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/meshpanel/meshpanel/internal/update"
	"gopkg.in/yaml.v3"
)

// exampleConfig is a trimmed release config-example.yaml with the keys the
// installer sets, plus a comment that must survive rendering.
const exampleConfig = `---
# The url clients will connect to.
server_url: http://127.0.0.1:8080
listen_addr: 127.0.0.1:8080
noise:
  private_key_path: /var/lib/headscale/noise_private.key
derp:
  server:
    enabled: false
    private_key_path: /var/lib/headscale/derp_server_private.key
database:
  type: sqlite
  sqlite:
    path: /var/lib/headscale/db.sqlite
tls_letsencrypt_cache_dir: /var/lib/headscale/cache
dns:
  magic_dns: true
  base_domain: example.com
unix_socket: /var/run/headscale/headscale.sock
unix_socket_permission: "0770"
`

// TestSettingsNormalize checks the server URL and MagicDNS domain rules.
func TestSettingsNormalize(t *testing.T) {
	good, err := Settings{ServerURL: " https://HS.Example.com/ ", BaseDomain: "Tailnet.Internal."}.Normalize()
	if err != nil || good.ServerURL != "https://hs.example.com" || good.BaseDomain != "tailnet.internal" {
		t.Fatalf("normalize: %+v %v", good, err)
	}
	for _, s := range []Settings{
		{"http://hs.example.com", "tailnet.internal"},
		{"https://hs.example.com/path", "tailnet.internal"},
		{"https://user@hs.example.com", "tailnet.internal"},
		{"https://hs.example.com?x=1", "tailnet.internal"},
		{"https://hs.example.com", "example.com"},
		{"https://hs.example.com", "hs.example.com"},
		{"https://hs.example.com", "bad domain"},
		{"https://hs.example.com", "x\nserver_url: evil"},
	} {
		if _, err := s.Normalize(); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
}

// TestCheckFreshVersion checks which releases can be installed and which need an API key.
func TestCheckFreshVersion(t *testing.T) {
	if key, err := CheckFreshVersion("v0.29.8"); err != nil || !key {
		t.Fatalf("0.29: %v %v", key, err)
	}
	if key, err := CheckFreshVersion("v0.30.1"); err != nil || key {
		t.Fatalf("0.30: %v %v", key, err)
	}
	for _, v := range []string{"v0.28.0", "v0.30.0-beta.1", "main"} {
		if _, err := CheckFreshVersion(v); err == nil {
			t.Errorf("accepted %s", v)
		}
	}
}

// testConfig returns a helper configuration rooted in a temporary directory.
func testConfig(t *testing.T) (Config, string) {
	dir := t.TempDir()
	for _, p := range []string{"bin", "etc", "lib", "units", "keys"} {
		if err := os.Mkdir(filepath.Join(dir, p), 0755); err != nil {
			t.Fatal(err)
		}
	}
	return Config{
		Binary: filepath.Join(dir, "bin", "headscale"), ConfigDir: filepath.Join(dir, "etc", "headscale"),
		DataDir: filepath.Join(dir, "lib", "headscale"), BackupDir: filepath.Join(dir, "backups"),
		Service: "headscale.service", HealthURL: "http://127.0.0.1:8080/health",
	}, dir
}

// TestRenderConfig checks every installer-owned key and comment preservation.
func TestRenderConfig(t *testing.T) {
	c, _ := testConfig(t)
	out, err := RenderConfig([]byte(exampleConfig), c, Settings{ServerURL: "https://hs.example.com", BaseDomain: "tailnet.internal"})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		ServerURL  string `yaml:"server_url"`
		ListenAddr string `yaml:"listen_addr"`
		Noise      struct {
			Key string `yaml:"private_key_path"`
		} `yaml:"noise"`
		Database struct {
			SQLite struct {
				Path string `yaml:"path"`
			} `yaml:"sqlite"`
		} `yaml:"database"`
		DNS struct {
			BaseDomain string `yaml:"base_domain"`
		} `yaml:"dns"`
		Perm string `yaml:"unix_socket_permission"`
	}
	if err := yaml.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got.ServerURL != "https://hs.example.com" || got.ListenAddr != "127.0.0.1:8080" || got.DNS.BaseDomain != "tailnet.internal" ||
		got.Database.SQLite.Path != filepath.Join(c.DataDir, "db.sqlite") || got.Noise.Key != filepath.Join(c.DataDir, "noise_private.key") || got.Perm != "0770" {
		t.Fatalf("rendered: %+v", got)
	}
	if !strings.Contains(string(out), "# The url clients will connect to.") {
		t.Fatal("comment lost")
	}
	if _, err := RenderConfig([]byte(strings.Replace(exampleConfig, "unix_socket_permission", "socket_mode", 1)), c, Settings{ServerURL: "https://hs.example.com", BaseDomain: "tailnet.internal"}); err == nil {
		t.Fatal("rendered a configuration with a missing key")
	}
}

// fakeSystem records fixed commands and performs the file effects of install.
type fakeSystem struct {
	calls   []string
	fail    string // command prefix to fail
	unitSet bool   // systemctl cat succeeds
	noUser  bool
}

// run imitates the helper's fixed commands without privileges.
func (f *fakeSystem) run(_ context.Context, name string, args ...string) error {
	call := strings.Join(append([]string{filepath.Base(name)}, args...), " ")
	f.calls = append(f.calls, call)
	if f.fail != "" && strings.HasPrefix(call, f.fail) {
		return errors.New("failed: " + call)
	}
	switch {
	case strings.HasPrefix(call, "systemctl cat") && !f.unitSet:
		return errors.New("no such unit")
	case call == "getent passwd headscale" && f.noUser:
		return errors.New("no user")
	case filepath.Base(name) == "install":
		b, err := os.ReadFile(args[2])
		if err != nil {
			return err
		}
		return os.WriteFile(args[3], b, 0755)
	}
	return nil
}

// TestFreshInstall checks a successful installation, its files and the API key.
func TestFreshInstall(t *testing.T) {
	c, dir := testConfig(t)
	bin := filepath.Join(dir, "download")
	os.WriteFile(bin, []byte("new"), 0700)
	fs := &fakeSystem{noUser: true}
	f := FreshInstaller{Config: c, Run: fs.run, UnitDir: filepath.Join(dir, "units"), KeyPath: filepath.Join(dir, "keys", "key"),
		Healthy: func(context.Context) error { return nil },
		Output: func(_ context.Context, name string, args ...string) ([]byte, error) {
			return []byte("hskey-api-abcdefghijklmnopqrstuvwxyz\n"), nil
		}}
	msg, err := f.Install(context.Background(), bin, []byte("server_url: x\n"), true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "API key") {
		t.Fatal(msg)
	}
	if b, _ := os.ReadFile(c.Binary); string(b) != "new" {
		t.Fatal("binary not installed")
	}
	if b, _ := os.ReadFile(filepath.Join(c.ConfigDir, "config.yaml")); string(b) != "server_url: x\n" {
		t.Fatal("config not written")
	}
	unit, _ := os.ReadFile(filepath.Join(dir, "units", "headscale.service"))
	if !strings.Contains(string(unit), "ExecStart="+c.Binary+" serve -c "+filepath.Join(c.ConfigDir, "config.yaml")) {
		t.Fatalf("unit: %s", unit)
	}
	if b, _ := os.ReadFile(f.KeyPath); string(b) != "hskey-api-abcdefghijklmnopqrstuvwxyz\n" {
		t.Fatal("key not saved")
	}
	joined := strings.Join(fs.calls, "\n")
	for _, want := range []string{"useradd --system --user-group", "chown -h root:meshpanel", "systemctl daemon-reload", "systemctl enable --now -- headscale.service"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
}

// TestFreshInstallRefusesExisting checks that nothing existing is overwritten.
func TestFreshInstallRefusesExisting(t *testing.T) {
	for _, existing := range []string{"binary", "config", "data", "unit", "systemd"} {
		t.Run(existing, func(t *testing.T) {
			c, dir := testConfig(t)
			fs := &fakeSystem{}
			switch existing {
			case "binary":
				os.WriteFile(c.Binary, []byte("old"), 0755)
			case "config":
				os.MkdirAll(c.ConfigDir, 0755)
				os.WriteFile(filepath.Join(c.ConfigDir, "config.yaml"), []byte("keep"), 0640)
			case "data":
				os.MkdirAll(c.DataDir, 0750)
				os.WriteFile(filepath.Join(c.DataDir, "db.sqlite"), []byte("keep"), 0640)
			case "unit":
				os.WriteFile(filepath.Join(dir, "units", "headscale.service"), []byte("keep"), 0644)
			case "systemd":
				fs.unitSet = true
			}
			f := FreshInstaller{Config: c, Run: fs.run, UnitDir: filepath.Join(dir, "units"), KeyPath: filepath.Join(dir, "keys", "key"), Healthy: func(context.Context) error { return nil }}
			if _, err := f.Install(context.Background(), filepath.Join(dir, "nothing"), []byte("x"), false); err == nil {
				t.Fatal("installed over an existing installation")
			}
			for _, call := range fs.calls {
				if strings.HasPrefix(call, "systemctl enable") || strings.HasPrefix(call, "useradd") {
					t.Fatalf("ran %q", call)
				}
			}
		})
	}
}

// TestFreshInstallCleanup checks rollback before the first start and file retention after it.
func TestFreshInstallCleanup(t *testing.T) {
	c, dir := testConfig(t)
	bin := filepath.Join(dir, "download")
	os.WriteFile(bin, []byte("new"), 0700)
	fs := &fakeSystem{fail: "systemctl daemon-reload"}
	f := FreshInstaller{Config: c, Run: fs.run, UnitDir: filepath.Join(dir, "units"), KeyPath: filepath.Join(dir, "keys", "key"), Healthy: func(context.Context) error { return nil }}
	if _, err := f.Install(context.Background(), bin, []byte("x"), false); err == nil {
		t.Fatal("expected failure")
	}
	for _, p := range []string{c.Binary, c.ConfigDir, c.DataDir, filepath.Join(dir, "units", "headscale.service")} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s left behind before first start", p)
		}
	}

	c, dir = testConfig(t)
	os.WriteFile(bin, []byte("new"), 0700)
	fs = &fakeSystem{}
	f = FreshInstaller{Config: c, Run: fs.run, UnitDir: filepath.Join(dir, "units"), KeyPath: filepath.Join(dir, "keys", "key"), Healthy: func(context.Context) error { return errors.New("down") }}
	if _, err := f.Install(context.Background(), bin, []byte("x"), false); err == nil || !strings.Contains(err.Error(), "journalctl") {
		t.Fatalf("health failure: %v", err)
	}
	if _, err := os.Stat(c.Binary); err != nil {
		t.Fatal("files removed after Headscale started")
	}
}

// TestReadService checks parsing of systemctl show, including unknown units.
func TestReadService(t *testing.T) {
	out := "MainPID=42\nNRestarts=3\nLoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nActiveEnterTimestamp=@1796798829\n"
	run := func(_ context.Context, name string, args ...string) ([]byte, error) { return []byte(out), nil }
	s, err := ReadService(context.Background(), run, "headscale.service")
	if err != nil || !s.Installed || !s.Running() || s.Restarts != 3 || s.PID != 42 || s.Since.Unix() != 1796798829 || s.Enabled != "enabled" {
		t.Fatalf("%+v %v", s, err)
	}
	out = "LoadState=not-found\nActiveState=inactive\nSubState=dead\n"
	if s, err = ReadService(context.Background(), run, "headscale.service"); err != nil || s.Installed {
		t.Fatalf("not-found: %+v %v", s, err)
	}
	if _, err = ReadService(context.Background(), run, "../x.service"); err == nil {
		t.Fatal("accepted unsafe unit name")
	}
}

// TestReleaseRepo checks the official default and the override's validation.
func TestReleaseRepo(t *testing.T) {
	if u := update.NewHeadscaleFrom("", ""); u.Repo != "juanfont/headscale" {
		t.Fatalf("default repo %q", u.Repo)
	}
	c, _ := testConfig(t)
	c.Repo = "example/headscale-fork"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"juanfont", "a/b/c", "../x", "a/..", "https://github.com/a/b", "a/b c"} {
		c.Repo = bad
		if err := c.Validate(); err == nil {
			t.Errorf("accepted repo %q", bad)
		}
	}
}

// TestFreshChecksAnExistingConfigDir verifies a configuration directory that
// is already there must be root-controlled like every other place root writes
// into: whoever owns it could otherwise redirect root's writes.
func TestFreshChecksAnExistingConfigDir(t *testing.T) {
	c, _ := testConfig(t)
	if slices.Contains(freshWritePaths(c), c.ConfigDir) {
		t.Fatal("a configuration directory that does not exist yet was listed for checking")
	}
	if err := os.Mkdir(c.ConfigDir, 0755); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(freshWritePaths(c), c.ConfigDir) {
		t.Fatalf("existing configuration directory is not checked: %v", freshWritePaths(c))
	}
}

// TestWriteNewNeverChangesOwnershipThroughALink verifies ownership is changed
// on the name itself: if the temporary file were swapped for a link, root must
// not hand the link's target to the service group.
func TestWriteNewNeverChangesOwnershipThroughALink(t *testing.T) {
	dir := t.TempDir()
	var chown []string
	run := func(_ context.Context, name string, args ...string) error {
		chown = append(chown, filepath.Base(name)+" "+strings.Join(args[:len(args)-1], " "))
		return nil
	}
	path := filepath.Join(dir, "config.yaml")
	if err := writeNew(context.Background(), run, path, []byte("x\n"), 0640, "root:headscale"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"chown -h root:headscale --"}; !slices.Equal(chown, want) {
		t.Fatalf("ownership commands = %q, want %q", chown, want)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0640 {
		t.Fatalf("written file: %v, %v", st, err)
	}
}
