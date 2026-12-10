#!/bin/sh
# Creates the meshpanel system user (and the headscale group if missing) and
# gives it access to headscale's socket.
set -e
if ! getent passwd meshpanel >/dev/null; then
    useradd --system --home-dir /var/lib/meshpanel --shell /usr/sbin/nologin meshpanel
fi
# meshpanel.service has SupplementaryGroups=headscale, and systemd refuses to
# start it when that group is missing, so create the account on servers where
# headscale is not installed yet. A later headscale install reuses it.
if ! getent passwd headscale >/dev/null && ! getent group headscale >/dev/null; then
    useradd --system --user-group --home-dir /var/lib/headscale --no-create-home --shell /usr/sbin/nologin headscale
fi
if getent group headscale >/dev/null; then
    usermod -a -G headscale meshpanel
fi
install -d -o meshpanel -g meshpanel -m 0750 /var/lib/meshpanel
chown root:meshpanel /etc/meshpanel/config.yaml 2>/dev/null || true
if command -v systemctl >/dev/null; then
    systemctl daemon-reload || true
fi
echo "meshpanel installed. Edit /etc/meshpanel/config.yaml (set server.public_url), then: systemctl enable --now meshpanel"
