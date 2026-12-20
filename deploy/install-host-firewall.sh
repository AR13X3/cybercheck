#!/usr/bin/env bash
# Install the LookalikeLog host firewall as a root-owned copy plus a systemd timer (boot + every 15 min).
#   sudo ./deploy/install-host-firewall.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
cd "$(dirname "$0")/.."
install -o root -g root -m 0755 scripts/host-firewall.sh /usr/local/sbin/lookalikelog-host-firewall
install -o root -g root -m 0644 deploy/systemd/lookalikelog-host-firewall.service deploy/systemd/lookalikelog-host-firewall.timer /etc/systemd/system/
# The project used to be called CyberCheck: stop and remove the units installed under that name.
if [ -e /etc/systemd/system/cybercheck-host-firewall.timer ]; then
    systemctl disable --now cybercheck-host-firewall.timer cybercheck-host-firewall.service || true
    rm -f /etc/systemd/system/cybercheck-host-firewall.service /etc/systemd/system/cybercheck-host-firewall.timer \
          /usr/local/sbin/cybercheck-host-firewall
fi
systemctl daemon-reload
systemctl enable --now lookalikelog-host-firewall.timer
systemctl start lookalikelog-host-firewall.service
systemctl --no-pager --lines=0 status lookalikelog-host-firewall.timer | head -3
iptables -S INPUT | grep ccvpn0
echo "Installed. The rules are re-applied at boot and every 15 minutes."
