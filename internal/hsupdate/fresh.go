package hsupdate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/meshpanel/meshpanel/internal/hs"
	"github.com/meshpanel/meshpanel/internal/update"
	"gopkg.in/yaml.v3"
)

const (
	// APIKeyPath is where a fresh installation of the 0.29 line stores the API
	// key Meshpanel uses. The panel reads it when no key is configured.
	APIKeyPath = "/etc/meshpanel/headscale-api-key"
	// SocketPath is the unix socket written into a fresh configuration. It
	// matches Meshpanel's default headscale.socket.
	SocketPath = "/var/run/headscale/headscale.sock"
	// DefaultUnitDir holds the systemd unit a fresh installation writes.
	DefaultUnitDir = "/etc/systemd/system"
	// serviceUser owns Headscale's data. Meshpanel's unit already joins its
	// group for socket access.
	serviceUser = "headscale"
	// DefaultPanelGroup may read the generated API key.
	DefaultPanelGroup = "meshpanel"
)

// Settings are the values an owner chooses for a fresh installation. Every
// path and command comes from the root-owned helper configuration instead.
type Settings struct {
	ServerURL  string
	BaseDomain string
}

var (
	domainRE   = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
	safePathRE = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	groupRE    = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	apiKeyRE   = regexp.MustCompile(`^[A-Za-z0-9._-]{16,256}$`)
)

// Normalize validates the owner's choices and returns them in canonical form:
// an https origin without path, and a lower-case MagicDNS domain that is not
// the server's own domain or one of its parents, as Headscale requires.
func (s Settings) Normalize() (Settings, error) {
	raw := strings.TrimSpace(s.ServerURL)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return s, errors.New("server URL must be an https address with no path, such as https://headscale.example.com")
	}
	host := strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return s, errors.New("server URL has an invalid port")
		}
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s.BaseDomain), "."))
	if len(domain) > 253 || !domainRE.MatchString(domain) {
		return s, errors.New("MagicDNS domain must be a domain name such as tailnet.internal")
	}
	if host == domain || strings.HasSuffix(host, "."+domain) {
		return s, errors.New("MagicDNS domain must differ from the server's domain and its parent domains")
	}
	return Settings{ServerURL: "https://" + strings.ToLower(u.Host), BaseDomain: domain}, nil
}

// CheckFreshVersion reports whether Meshpanel can manage the given release
// after installing it, and whether that release needs an API key (the 0.29
// line has no HTTP API on its unix socket).
func CheckFreshVersion(tag string) (needsKey bool, err error) {
	v, ok := update.ParseVersion(tag)
	if !ok {
		return false, errors.New("the latest Headscale release is not a stable version")
	}
	if v[0] == 0 && v[1] == 29 {
		return true, nil
	}
	if err := hs.CheckSupported(tag); err != nil {
		return false, err
	}
	return false, nil
}

// validateFresh adds the checks a fresh installation needs on top of
// Validate: paths become systemd unit lines, so they must be plain.
func (c Config) validateFresh() error {
	if err := c.Validate(); err != nil {
		return err
	}
	for _, p := range []string{c.Binary, c.ConfigDir, c.DataDir} {
		if !safePathRE.MatchString(p) || filepath.Clean(p) != p {
			return fmt.Errorf("%q must be a clean absolute path of letters, digits, '.', '_', '-' and '/'", p)
		}
	}
	if !groupRE.MatchString(c.panelGroup()) {
		return errors.New("panel_group must be a plain group name")
	}
	return nil
}

// panelGroup returns the group allowed to read the generated API key.
func (c Config) panelGroup() string {
	if c.PanelGroup == "" {
		return DefaultPanelGroup
	}
	return c.PanelGroup
}

// listenAddr is Headscale's HTTP listener, taken from the helper's health URL
// so the health check and the generated configuration always agree.
func (c Config) listenAddr() string {
	u, _ := url.Parse(c.HealthURL)
	return u.Host
}

// dbPath is the SQLite database a fresh configuration uses.
func (c Config) dbPath() string { return filepath.Join(c.DataDir, "db.sqlite") }

// RenderConfig turns a release's config-example.yaml into this server's
// configuration, keeping the example's comments. Every key it sets must
// already exist in the example: a missing key means the schema changed, and
// guessing would produce a configuration Headscale might misread.
func RenderConfig(example []byte, c Config, s Settings) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(example, &doc); err != nil {
		return nil, fmt.Errorf("parsing the release's example configuration: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("the release's example configuration is not a YAML mapping")
	}
	root := doc.Content[0]
	set := []struct {
		path   string
		value  string
		quoted bool
	}{
		{"server_url", s.ServerURL, false},
		{"listen_addr", c.listenAddr(), false},
		{"noise.private_key_path", filepath.Join(c.DataDir, "noise_private.key"), false},
		{"derp.server.private_key_path", filepath.Join(c.DataDir, "derp_server_private.key"), false},
		{"database.type", "sqlite", false},
		{"database.sqlite.path", c.dbPath(), false},
		{"tls_letsencrypt_cache_dir", filepath.Join(c.DataDir, "cache"), false},
		{"dns.base_domain", s.BaseDomain, false},
		{"unix_socket", SocketPath, false},
		{"unix_socket_permission", "0770", true},
	}
	for _, kv := range set {
		if err := setExisting(root, strings.Split(kv.path, "."), kv.value, kv.quoted); err != nil {
			return nil, err
		}
	}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// setExisting replaces the scalar at path, refusing to create keys.
func setExisting(m *yaml.Node, path []string, value string, quoted bool) error {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != path[0] {
			continue
		}
		v := m.Content[i+1]
		if len(path) > 1 {
			if v.Kind != yaml.MappingNode {
				break
			}
			return setExisting(v, path[1:], value, quoted)
		}
		if v.Kind != yaml.ScalarNode {
			break
		}
		v.Tag, v.Value, v.Style = "!!str", value, 0
		if quoted {
			v.Style = yaml.DoubleQuotedStyle
		}
		return nil
	}
	return fmt.Errorf("the release's example configuration has no %q setting; install this version manually", strings.Join(path, "."))
}

// UnitFile is the systemd service a fresh installation writes. RuntimeDirectory
// creates the socket directory; ExecReload lets Meshpanel reload the policy.
func UnitFile(c Config) string {
	return `# Written by meshpanel's Headscale installer.
[Unit]
Description=headscale coordination server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=` + serviceUser + `
Group=` + serviceUser + `
ExecStart=` + c.Binary + ` serve -c ` + filepath.Join(c.ConfigDir, "config.yaml") + `
ExecReload=/usr/bin/kill -HUP $MAINPID
Restart=always
RestartSec=5
WorkingDirectory=` + c.DataDir + `
RuntimeDirectory=headscale
RuntimeDirectoryMode=0750
UMask=0027
# Headscale listens on unprivileged local ports behind the reverse proxy, so it
# needs no capabilities. Binding a port below 1024 directly needs
# AmbientCapabilities=CAP_NET_BIND_SERVICE in a drop-in.
CapabilityBoundingSet=
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=` + c.DataDir + `
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RemoveIPC=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources

[Install]
WantedBy=multi-user.target
`
}

// FreshInstaller installs Headscale where none exists. Run, Output and
// Healthy are injectable so tests exercise every step without root.
type FreshInstaller struct {
	Config  Config
	Run     func(context.Context, string, ...string) error
	Output  func(context.Context, string, ...string) ([]byte, error)
	Healthy func(context.Context) error
	UnitDir string // default DefaultUnitDir
	KeyPath string // default APIKeyPath
}

// absent fails unless path does not exist at all, symlinks included.
func absent(path, what string) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s already exists at %s; Meshpanel installs Headscale only where none is installed", what, path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// emptyOrAbsentDir accepts a missing directory or an existing empty one.
func emptyOrAbsentDir(path string) (exists bool, err error) {
	st, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !st.IsDir() {
		return false, fmt.Errorf("%s exists and is not a directory", path)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return false, err
	}
	if len(entries) != 0 {
		return false, fmt.Errorf("%s already contains files; Meshpanel installs Headscale only into an empty data directory", path)
	}
	return true, nil
}

// writeNew writes data to a temporary file beside path and renames it into
// place, so a partly written file is never visible under the final name. Mode
// and ownership are set without following links.
func writeNew(ctx context.Context, run func(context.Context, string, ...string) error, path string, data []byte, mode os.FileMode, owner string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".meshpanel-install-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, err = f.Write(data)
	if err == nil {
		// On the open file, so the mode lands on what was just written even
		// if the name is replaced meanwhile.
		err = f.Chmod(mode)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && owner != "" {
		// -h: never follow a link planted under the temporary name.
		err = run(ctx, "/usr/bin/chown", "-h", owner, "--", tmp)
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	return err
}

// Install performs the installation: it checks that nothing is in the way,
// creates the service account if needed, writes the binary, configuration
// and unit, then enables and starts Headscale and waits until it is healthy.
// Anything created before Headscale first starts is removed again on failure;
// after that, files are kept for diagnosis because the database may exist.
// With createKey it also creates the API key Meshpanel needs for the 0.29 line.
func (f FreshInstaller) Install(ctx context.Context, binary string, configYAML []byte, createKey bool) (msg string, err error) {
	c := f.Config
	if err = c.validateFresh(); err != nil {
		return "", err
	}
	run, out := f.Run, f.Output
	if run == nil {
		run = command
	}
	if out == nil {
		// The only command this runs is the freshly installed Headscale
		// binary, which gets the service account's identity, not root's.
		out = outputAs(serviceUser)
	}
	unitDir, keyPath := f.UnitDir, f.KeyPath
	if unitDir == "" {
		unitDir = DefaultUnitDir
	}
	if keyPath == "" {
		keyPath = APIKeyPath
	}
	if err = os.MkdirAll(c.BackupDir, 0700); err != nil {
		return "", err
	}
	lock, err := os.OpenFile(filepath.Join(c.BackupDir, "update.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return "", errors.New("a Headscale installation or update is already running")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)

	cfgPath := filepath.Join(c.ConfigDir, "config.yaml")
	unitPath := filepath.Join(unitDir, c.Service)
	for _, p := range []struct{ path, what string }{{c.Binary, "A Headscale binary"}, {cfgPath, "A Headscale configuration"}, {unitPath, "A systemd unit"}} {
		if err = absent(p.path, p.what); err != nil {
			return "", err
		}
	}
	if run(ctx, "/usr/bin/systemctl", "cat", "--", c.Service) == nil {
		return "", fmt.Errorf("systemd already knows %s; Meshpanel installs Headscale only where none is installed", c.Service)
	}
	dataExists, err := emptyOrAbsentDir(c.DataDir)
	if err != nil {
		return "", err
	}
	configDirExists := true
	if _, statErr := os.Lstat(c.ConfigDir); errors.Is(statErr, fs.ErrNotExist) {
		configDirExists = false
	} else if statErr != nil {
		return "", statErr
	}

	if run(ctx, "/usr/bin/getent", "passwd", serviceUser) != nil {
		if err = run(ctx, "/usr/sbin/useradd", "--system", "--user-group", "--home-dir", c.DataDir, "--no-create-home", "--shell", "/usr/sbin/nologin", serviceUser); err != nil {
			return "", fmt.Errorf("creating the %s service account: %w", serviceUser, err)
		}
	}
	if err = run(ctx, "/usr/bin/getent", "group", serviceUser); err != nil {
		return "", fmt.Errorf("the %s group is missing: %w", serviceUser, err)
	}

	// Undo, newest first, everything created before Headscale first starts.
	var created []string
	started := false
	defer func() {
		if err == nil || started {
			return
		}
		for i := len(created) - 1; i >= 0; i-- {
			_ = os.Remove(created[i])
		}
		if len(created) > 0 {
			_ = run(context.WithoutCancel(ctx), "/usr/bin/systemctl", "daemon-reload")
		}
	}()

	if !configDirExists {
		if err = os.Mkdir(c.ConfigDir, 0755); err != nil {
			return "", err
		}
		created = append(created, c.ConfigDir)
	}
	if !dataExists {
		if err = os.Mkdir(c.DataDir, 0750); err != nil {
			return "", err
		}
		created = append(created, c.DataDir)
	} else if err = os.Chmod(c.DataDir, 0750); err != nil {
		return "", err
	}
	if err = run(ctx, "/usr/bin/chown", serviceUser+":"+serviceUser, "--", c.DataDir); err != nil {
		return "", err
	}
	if err = writeNew(ctx, run, cfgPath, configYAML, 0640, "root:"+serviceUser); err != nil {
		return "", fmt.Errorf("writing %s: %w", cfgPath, err)
	}
	created = append(created, cfgPath)
	tmp, err := os.CreateTemp(filepath.Dir(c.Binary), ".headscale-install-")
	if err != nil {
		return "", err
	}
	tmp.Close()
	defer os.Remove(tmp.Name())
	if err = run(ctx, "/usr/bin/install", "-m", "0755", binary, tmp.Name()); err != nil {
		return "", err
	}
	if err = os.Rename(tmp.Name(), c.Binary); err != nil {
		return "", err
	}
	created = append(created, c.Binary)
	if err = writeNew(ctx, run, unitPath, []byte(UnitFile(c)), 0644, ""); err != nil {
		return "", fmt.Errorf("writing %s: %w", unitPath, err)
	}
	created = append(created, unitPath)
	if err = run(ctx, "/usr/bin/systemctl", "daemon-reload"); err != nil {
		return "", err
	}
	started = true
	if err = run(ctx, "/usr/bin/systemctl", "enable", "--now", "--", c.Service); err != nil {
		return "", fmt.Errorf("Headscale was installed but could not be started; check journalctl -u %s: %w", c.Service, err)
	}
	health := f.Healthy
	if health == nil {
		health = func(ctx context.Context) error { return waitHealthy(ctx, c.HealthURL) }
	}
	if err = health(ctx); err != nil {
		return "", fmt.Errorf("Headscale was installed and started but is not healthy; check journalctl -u %s: %w", c.Service, err)
	}
	if !createKey {
		return "Headscale installed and healthy.", nil
	}
	b, err := out(ctx, c.Binary, "apikeys", "create", "--expiration", "999d", "-c", cfgPath)
	if err != nil {
		return "", fmt.Errorf("Headscale is running, but creating Meshpanel's API key failed: %w", err)
	}
	key := lastLine(b)
	if !apiKeyRE.MatchString(key) {
		return "", errors.New("Headscale is running, but its API key output was not recognized")
	}
	if err = writeNew(ctx, run, keyPath, []byte(key+"\n"), 0640, "root:"+c.panelGroup()); err != nil {
		return "", fmt.Errorf("Headscale is running, but saving Meshpanel's API key to %s failed: %w", keyPath, err)
	}
	return "Headscale installed and healthy. Meshpanel's API key was saved to " + keyPath + ".", nil
}

// lastLine returns the last non-empty line of command output.
func lastLine(b []byte) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// freshWritePaths lists the directories a fresh installation writes into as
// root. The configuration directory is included when it already exists: its
// owner could otherwise swap the files root is writing there.
func freshWritePaths(c Config) []string {
	paths := []string{filepath.Dir(c.BackupDir), filepath.Dir(c.Binary), filepath.Dir(c.ConfigDir), filepath.Dir(c.DataDir), DefaultUnitDir, filepath.Dir(APIKeyPath)}
	if _, err := os.Lstat(c.ConfigDir); err == nil {
		paths = append(paths, c.ConfigDir)
	}
	return paths
}

// Fresh downloads the latest release, verifies it, renders its configuration
// and installs it. want, when set, is the release the owner confirmed; a
// different latest release is refused so nothing unconfirmed is installed.
func Fresh(ctx context.Context, c Config, want string, s Settings) (string, error) {
	if err := c.validateFresh(); err != nil {
		return "", err
	}
	s, err := s.Normalize()
	if err != nil {
		return "", err
	}
	// Every directory root writes into must be root-controlled up to "/".
	for _, p := range freshWritePaths(c) {
		if err := trustedPath(p); err != nil {
			return "", err
		}
	}
	u := update.NewHeadscaleFrom(c.Repo, "")
	rel, err := u.Latest(ctx, true)
	if err != nil {
		return "", err
	}
	if want != "" && want != rel.Tag {
		return "", errors.New("latest Headscale release changed; check again and confirm the new version")
	}
	needsKey, err := CheckFreshVersion(rel.Tag)
	if err != nil {
		return "", err
	}
	example, err := u.HeadscaleExampleConfig(ctx, rel)
	if err != nil {
		return "", fmt.Errorf("downloading the release's example configuration: %w", err)
	}
	rendered, err := RenderConfig(example, c, s)
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", "meshpanel-headscale-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	path, err := u.DownloadHeadscaleRelease(ctx, rel, dir)
	if err != nil {
		return "", err
	}
	msg, err := (FreshInstaller{Config: c}).Install(ctx, path, rendered, needsKey)
	if err != nil {
		return "", fmt.Errorf("Headscale %s installation failed: %w", rel.Tag, err)
	}
	return fmt.Sprintf("Headscale %s: %s", rel.Tag, msg), nil
}
