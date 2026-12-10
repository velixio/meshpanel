package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestLoadDefaults verifies the built-in defaults, including a listener that
// is reachable from this machine only.
func TestLoadDefaults(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.Listen != "127.0.0.1:8030" || c.Server.BasePath != "/admin" {
		t.Fatalf("server defaults: %+v", c.Server)
	}
	if c.Headscale.Socket != "/var/run/headscale/headscale.sock" || c.Headscale.HTTPURL != "http://127.0.0.1:8080" {
		t.Fatalf("headscale defaults: %+v", c.Headscale)
	}
	if c.Headscale.PollInterval != 5*time.Second {
		t.Fatalf("poll interval = %v", c.Headscale.PollInterval)
	}
	if c.Headscale.RestartCommand != "sudo systemctl restart headscale" || c.Headscale.ReloadCommand != "sudo systemctl reload headscale" {
		t.Fatalf("commands: %+v", c.Headscale)
	}
	if c.Agent.Enabled || c.Agent.HSUser != "meshpanel" || c.WebSSH.Enabled || c.WebSSH.MaxSessions != 10 || c.WebSSH.MaxPerUser != 3 {
		t.Fatalf("phase 7 defaults: %+v %+v", c.Agent, c.WebSSH)
	}
	if c.DB.Path != "/var/lib/meshpanel/meshpanel.db" || !c.Server.CookieSecure {
		t.Fatalf("db/cookie defaults: %+v %+v", c.DB, c.Server)
	}
}

func TestLoadFile(t *testing.T) {
	p := writeFile(t, "c.yaml", "server:\n  listen: \":7000\"\nheadscale:\n  poll_interval: 10s\ntelegram:\n  token: abc\n")
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.Listen != ":7000" || c.Headscale.PollInterval != 10*time.Second || c.Telegram.Token != "abc" {
		t.Fatalf("got %+v", c)
	}
	if c.Server.BasePath != "/admin" {
		t.Fatal("defaults must survive partial file")
	}
}

func TestEnvOverride(t *testing.T) {
	t.Setenv("MESHPANEL_SERVER_LISTEN", ":9000")
	t.Setenv("MESHPANEL_SERVER_COOKIE_SECURE", "false")
	t.Setenv("MESHPANEL_HEADSCALE_POLL_INTERVAL", "3s")
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.Listen != ":9000" || c.Server.CookieSecure || c.Headscale.PollInterval != 3*time.Second {
		t.Fatalf("got %+v %+v", c.Server, c.Headscale)
	}
}

func TestSecretPath(t *testing.T) {
	sp := writeFile(t, "secret", "  0123456789abcdef0123456789abcdef\n")
	p := writeFile(t, "c.yaml", "server:\n  session_secret_path: "+sp+"\n")
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.SessionSecret != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("secret = %q", c.Server.SessionSecret)
	}
}

func TestValidateWeakSecret(t *testing.T) {
	c, _ := Load("")
	c.Server.SessionSecret = "short"
	if c.Validate() == nil {
		t.Fatal("short secret accepted")
	}
	c.Server.SessionSecret = ExampleSecret
	if c.Validate() == nil {
		t.Fatal("example secret accepted")
	}
	c.Server.SessionSecret = "0123456789abcdef0123456789abcdef"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestAPIKeyFromFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "key")
	os.WriteFile(p, []byte("hskey-api-xyz\n"), 0o600)
	cfg := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(cfg, []byte("headscale:\n  api_key_path: "+p+"\n"), 0o600)
	c, err := Load(cfg)
	if err != nil || c.Headscale.APIKey != "hskey-api-xyz" {
		t.Fatalf("%+v %v", c.Headscale.APIKey, err)
	}
	t.Setenv("MESHPANEL_HEADSCALE_API_KEY", "from-env")
	c, _ = Load("")
	if c.Headscale.APIKey != "from-env" {
		t.Fatalf("env: %q", c.Headscale.APIKey)
	}
}

// TestInstalledAPIKeyFallback checks that the installer's key file is used only
// when no key is configured.
func TestInstalledAPIKeyFallback(t *testing.T) {
	old := InstalledAPIKeyPath
	t.Cleanup(func() { InstalledAPIKeyPath = old })
	InstalledAPIKeyPath = writeFile(t, "key", "hskey-api-installed\n")
	c, err := Load("")
	if err != nil || c.Headscale.APIKey != "hskey-api-installed" {
		t.Fatalf("fallback: %q %v", c.Headscale.APIKey, err)
	}
	c, err = Load(writeFile(t, "c.yaml", "headscale:\n  api_key: configured\n"))
	if err != nil || c.Headscale.APIKey != "configured" {
		t.Fatalf("configured key overridden: %q %v", c.Headscale.APIKey, err)
	}
	if Default().Headscale.Repo != "juanfont/headscale" {
		t.Fatal("default release repository is not the official one")
	}
	bad := Default()
	bad.Headscale.Repo = "../x"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "headscale.repo") {
		t.Fatalf("accepted bad repo: %v", err)
	}
	if err := Default().Validate(); err == nil || !strings.Contains(err.Error(), "session_secret") || strings.Contains(err.Error(), "headscale.service") || strings.Contains(err.Error(), "headscale.repo") {
		t.Fatalf("default service rejected: %v", err)
	}
}
