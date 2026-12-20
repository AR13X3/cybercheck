#!/usr/bin/env bash
# Install the weekly fetcher isolation test as a systemd USER timer for the current user (who must be able
# to run docker). Fills in this checkout's path, so the repo can live anywhere.
#   ./deploy/install-verify-sandbox.sh            # as your normal user, NOT with sudo
# For the timer to run while you are logged out:  sudo loginctl enable-linger "$USER"
set -eu
[ "$(id -u)" != 0 ] || { echo "run as your normal user (a user unit), not root" >&2; exit 1; }
cd "$(dirname "$0")/.."
DIR="$(pwd -P)"
case "$DIR" in
    *[[:space:]]*) echo "the checkout path contains whitespace; systemd needs it quoted, move the repo" >&2; exit 1 ;;
esac
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$UNIT_DIR"
sed "s|@LOOKALIKELOG_DIR@|$DIR|g" deploy/systemd/lookalikelog-verify-sandbox.service > "$UNIT_DIR/lookalikelog-verify-sandbox.service"
install -m 0644 deploy/systemd/lookalikelog-verify-sandbox.timer "$UNIT_DIR/"
# The project used to be called CyberCheck: stop and remove the units installed under that name.
if [ -e "$UNIT_DIR/cybercheck-verify-sandbox.timer" ]; then
    systemctl --user disable --now cybercheck-verify-sandbox.timer || true
    rm -f "$UNIT_DIR/cybercheck-verify-sandbox.service" "$UNIT_DIR/cybercheck-verify-sandbox.timer"
fi
systemctl --user daemon-reload
systemctl --user enable --now lookalikelog-verify-sandbox.timer
systemctl --user --no-pager list-timers lookalikelog-verify-sandbox.timer | head -3
echo "Installed for $DIR. Run it now with: systemctl --user start lookalikelog-verify-sandbox.service"
