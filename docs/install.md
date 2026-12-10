# Installing meshpanel

This guide assumes headscale (0.29.x or newer) runs on the same machine as a
systemd service, with its config at `/etc/headscale/config.yaml`. If it is not
installed yet, install meshpanel first and then follow
[Installing Headscale from meshpanel](#3c-optional-install-headscale-from-meshpanel).

**headscale 0.29.x** has no HTTP API on its socket, so meshpanel uses its REST
API with a key. Create one and put it in meshpanel's config:

```sh
sudo headscale apikeys create --expiration 999d     # prints the key once
sudo install -m 0640 -g meshpanel /dev/stdin /etc/meshpanel/headscale_api_key   # paste, then Ctrl-D
# config.yaml:  headscale: { api_key_path: /etc/meshpanel/headscale_api_key }
```

headscale 0.30 and `main` need no key; the socket setup below is enough.

## 1. Binary and user

Packages (`.deb` / `.rpm`) from the releases page do all of this. By hand:

```sh
sudo install -m 0755 meshpanel /usr/bin/meshpanel
sudo useradd --system --home-dir /var/lib/meshpanel --shell /usr/sbin/nologin meshpanel
# meshpanel.service has SupplementaryGroups=headscale; systemd refuses to start
# it if the group is missing. Without headscale installed yet, create it first:
getent group headscale >/dev/null || sudo useradd --system --user-group --home-dir /var/lib/headscale --no-create-home --shell /usr/sbin/nologin headscale
sudo usermod -a -G headscale meshpanel          # socket access
sudo install -d -o meshpanel -g meshpanel -m 0750 /var/lib/meshpanel
sudo install -d -m 0755 /etc/meshpanel
sudo install -m 0640 -g meshpanel deploy/config.example.yaml /etc/meshpanel/config.yaml
sudo install -m 0644 deploy/meshpanel.service /etc/systemd/system/meshpanel.service
```

headscale's socket must be group-accessible. In headscale's config:

```yaml
unix_socket: /var/run/headscale/headscale.sock
unix_socket_permission: "0770"
```

## 2. Configure

In `/etc/meshpanel/config.yaml`:

- `server.session_secret`: optional; generated on first start if unset. To choose one: `openssl rand -hex 32`.
- `server.public_url`: headscale's `server_url`, for example `https://headscale.example.com`.
- `server.trusted_proxies`: your reverse proxy's address. The default is localhost.
- `headscale.http_url`: headscale's `listen_addr`. meshpanel reads `/version` there.

## 3. Optional: DNS and policy editing

```sh
sudo chgrp meshpanel /etc/headscale/config.yaml && sudo chmod g+w /etc/headscale/config.yaml
```

Then let meshpanel restart headscale. Choose one of these:

**sudo** (the default commands in the example config):

```sh
sudo install -m 0440 deploy/sudoers /etc/sudoers.d/meshpanel && sudo visudo -c
```

The service must allow `CAP_SETUID CAP_SETGID CAP_AUDIT_WRITE` in its
`CapabilityBoundingSet` and use `NoNewPrivileges=no` for sudo to work. These
settings are included in the supplied service file. For older installed units,
see [the upgrade override below](#sudo-capability-errors).

**polkit** (lets you set `NoNewPrivileges=yes` only if Headscale UI updates and
all other sudo integrations are disabled). Create
`/etc/polkit-1/rules.d/50-meshpanel.rules`:

```js
polkit.addRule(function(action, subject) {
  if (action.id == "org.freedesktop.systemd1.manage-units" &&
      action.lookup("unit") == "headscale.service" &&
      subject.user == "meshpanel" &&
      (action.lookup("verb") == "restart" || action.lookup("verb") == "reload")) {
    return polkit.Result.YES;
  }
});
```

Then set `restart_command: "systemctl restart headscale"` and
`reload_command: "systemctl reload headscale"`.

With polkit in place and no sudo rule installed for meshpanel, take away the
service's ability to gain privileges at all. Run `sudo systemctl edit meshpanel`
and add:

```ini
[Service]
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictSUIDSGID=yes
```

Then `sudo systemctl restart meshpanel`. Installing or updating Headscale from
Settings needs sudo and stops working with this drop-in; use
`sudo meshpanel headscale update` on the server instead.

Before every change meshpanel saves a backup next to the file
(`config.yaml.meshpanel-<time>.bak`, last 10 kept). It runs
`headscale configtest` when the binary is available, and restores the backup
if headscale doesn't come back healthy within 45 seconds.

## 3b. Optional: device info and browser SSH

Set `agent.enabled: true` and/or `web_ssh.enabled: true`.

- Both connect to headscale at `headscale.http_url`, its local listener. No proxy change is needed.
- State is kept in `/var/lib/meshpanel/tailnet/`.
- The agent registers once as headscale user `meshpanel` and keeps that identity across restarts.
- With a restrictive policy, allow the agent to see devices:

```json
{"action": "accept", "src": ["meshpanel@"], "dst": ["*:*"], "proto": "icmp"}
```

- **Browser SSH sessions** run as the signed-in person's headscale user. Each one creates a single-use ephemeral key and deletes its node when it closes.
- **Tailscale SSH:** for it to accept them, the policy needs an `ssh` rule for that person (for example `"src": ["ravi@"], "dst": ["tag:server"], "users": ["root"]`).
- **Regular sshd:** if the machine runs a normal SSH server on port 22 instead, the terminal prompts for the password.

## 3c. Optional: install Headscale from meshpanel

For a server without Headscale. Needs the helper files from `deploy/` in a
source checkout or the release tarball (`meshpanel_<version>_linux_<arch>.tar.gz`);
deb/rpm packages ship them in `/usr/share/doc/meshpanel/`, and the bare binary
does not include them. Set `helper_files` accordingly:

```sh
helper_files=/usr/share/doc/meshpanel     # deb/rpm; use `deploy` for a checkout or tarball
sudo install -d -o root -g root -m 0755 /etc/meshpanel     # bare binary: not created for you
sudo install -o root -g root -m 0600 "$helper_files/headscale-update.example.yaml" /etc/meshpanel/headscale-update.yaml
sudo editor /etc/meshpanel/headscale-update.yaml
sudo meshpanel headscale install --server-url https://headscale.example.com
sudo systemctl restart meshpanel     # CLI only; a UI install restarts it for you
```

The `headscale` user and group must exist (step 1 creates them; the installer
reuses them). `health_url`'s host and port become Headscale's `listen_addr` and
must match `headscale.http_url` in meshpanel's config (default
`http://127.0.0.1:8080`). `panel_group` (default `meshpanel`) owns the API key
file `/etc/meshpanel/headscale-api-key` (mode 0640) written for the 0.29 line;
meshpanel reads it when `headscale.api_key` and `api_key_path` are unset, so the
manual key step at the top is not needed. Your domain, HTTPS and proxy
(step 4) remain your job.

For the Settings button, also install the install line from
`$helper_files/headscale-update.sudoers` (validate with `visudo`) and set
`headscale.install_enabled: true`. The sudo capability notes under
[Sudo capability errors](#sudo-capability-errors) apply. Settings also shows the
Headscale service status (`headscale.service`) and an owner-only **Restart
Headscale** button using `headscale.restart_command` (step 3).

## 4. Proxy and start

Route `/register/*`, `/auth/*` and `/admin/*` to `127.0.0.1:8030`; see
`deploy/Caddyfile` and `deploy/nginx.conf`. Then:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now meshpanel
sudo -u meshpanel meshpanel doctor -c /etc/meshpanel/config.yaml
```

Open `https://headscale.example.com/admin/setup` to create the owner account,
or run `sudo -u meshpanel meshpanel setup -u yourname`.

## Trying it on a LAN without HTTPS

Set `server.cookie_secure: false` and `server.listen: "0.0.0.0:8030"`, then
open `http://<server-ip>:8030/admin/`. Phones still need headscale's URL to
route `/register/*` to meshpanel, so for a real phone test put a proxy in
front.

## Backups

```sh
sudo -u meshpanel meshpanel backup /var/lib/meshpanel/backup-$(date +%F).db
```

A backup is a full copy of the database: password hashes, encrypted two-factor
secrets and session records. It is written readable by its owner only, and the
command refuses to write over an existing file. Keep copies you move elsewhere
just as private.

Databases created by meshpanel 0.1.8 or earlier, and backups made with it, may
be readable by other local users who can reach the directory. meshpanel never
changes permissions on existing files; check and tighten them yourself:

```sh
sudo ls -l /var/lib/meshpanel/
sudo chmod 600 /var/lib/meshpanel/meshpanel.db* /var/lib/meshpanel/backup-*.db
```

`meshpanel.db*` includes the `-wal` and `-shm` files SQLite keeps beside the
database.

## Sudo capability errors

If a UI operation reports `sudo: unable to change to root gid: Operation not
permitted` with `sudoers_audit`, the older unit's empty capability bounding set
prevents sudo from switching identity. A sudoers rule alone cannot grant those
kernel capabilities. Install a drop-in for the **meshpanel** service:

```sh
sudo systemctl edit meshpanel
```

Add:

```ini
[Service]
CapabilityBoundingSet=
CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_AUDIT_WRITE
NoNewPrivileges=no
```

Then apply it:

```sh
sudo systemctl daemon-reload
sudo systemctl restart meshpanel
sudo systemctl show meshpanel -p CapabilityBoundingSet -p NoNewPrivileges
```

Keep `ProtectSystem=strict` and the other sandbox settings enabled. The fixed
sudoers rules still restrict permitted commands. Headscale binary installation
runs in a separate root systemd job; the panel itself remains unprivileged.
