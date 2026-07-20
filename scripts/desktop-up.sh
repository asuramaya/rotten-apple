#!/usr/bin/env bash
# desktop-up: bring the 1:1 desktop back from inside the guest, in one
# command. Exists because dom0 is RAM-rooted — a reboot reverts it to the
# ESP image, dropping every live-pushed binary — and because the desktop
# bring-up is otherwise hand witchcraft (detach/attach/presenter/gdm).
#
# This script is INTERIM: the cockpit desktop primitive (graph thread
# 4f2a1f7c) makes it obsolete by doing all of this at guest create.
#
# Run from anywhere inside the guest:  scripts/desktop-up.sh
set -euo pipefail

DOM0=root@10.42.0.1
SSHOPTS=(-o ConnectTimeout=5 -o StrictHostKeyChecking=no)
GUEST_NAME=user-desktop

cd "$(dirname "$0")/.."
BIN=target/release/rotten-apple
[ -x "$BIN" ] || { echo "!! $BIN missing — cargo build --release first"; exit 1; }

dom0() { ssh "${SSHOPTS[@]}" "$DOM0" "$@"; }

# ---- 1. dom0 runs the binary this tree built --------------------------------
local_sha=$(sha256sum "$BIN" | cut -d' ' -f1)
remote_sha=$(dom0 'sha256sum /usr/local/bin/rotten-apple 2>/dev/null | cut -d" " -f1' || true)
if [ "$local_sha" != "$remote_sha" ]; then
    echo "==> pushing $BIN to dom0 (RAM only — bake it with a bare-metal lift)"
    dom0 'cat > /usr/local/bin/rotten-apple.new &&
          chmod +x /usr/local/bin/rotten-apple.new &&
          mv /usr/local/bin/rotten-apple.new /usr/local/bin/rotten-apple' < "$BIN"
fi

domid=$(dom0 "xl list | awk '\$1==\"$GUEST_NAME\" {print \$2}'")
[ -n "$domid" ] || { echo "!! guest $GUEST_NAME not running in dom0"; exit 1; }

# ---- 2. presenter already serving? just re-take the panel -------------------
if dom0 'pgrep -f "[b]in/rotten-apple presenter" >/dev/null'; then
    echo "==> presenter alive — re-taking the panel (SIGUSR1)"
    dom0 'pkill -USR1 -f "[b]in/rotten-apple presenter"'
    echo "==> done. Super+Shift+Esc releases it again."
    exit 0
fi

# ---- 3. fresh bring-up: device cycle + presenter + compositor ---------------
# Derive the connector mode from dom0's real panel (derive-from-host, never
# hardcode): largest integer-divisor mode within xen_drm_front's hard
# 4095x2047 mode cap.
read -r W H < <(dom0 'cat /sys/class/graphics/fb0/virtual_size' | tr ',' ' ')
while [ "$W" -gt 4095 ] || [ "$H" -gt 2047 ]; do W=$((W / 2)); H=$((H / 2)); done
echo "==> connector mode ${W}x${H} (panel-derived)"

# A pre-existing device carries dbufs from a dead presenter's lifetime —
# unmappable by a new one. Cycle it. libxl griping rc -9 with no backend
# process to answer it is expected; the removal still lands.
if dom0 "xenstore-ls /local/domain/$domid/device/vdispl >/dev/null 2>&1"; then
    echo "==> cycling stale vdispl device"
    dom0 "xl vdispl-detach $GUEST_NAME 0 >/dev/null 2>&1 || true
          sleep 1
          xenstore-rm /local/domain/0/backend/vdispl/$domid 2>/dev/null || true"
fi
dom0 "xl vdispl-attach $GUEST_NAME connectors='0:${W}x${H}' >/dev/null 2>&1 || true"

echo "==> starting presenter"
dom0 "mv /var/lib/rotten-apple/log/presenter.log \
         /var/lib/rotten-apple/log/presenter-\$(date +%H%M%S).log 2>/dev/null || true
      setsid /usr/local/bin/rotten-apple presenter $domid \
          >> /var/lib/rotten-apple/log/presenter.log 2>&1 < /dev/null &
      sleep 4
      grep -q CONNECTED /var/lib/rotten-apple/log/presenter.log && echo '    handshake CONNECTED'"

# The compositor must be born under the presenter so every dbuf is
# mappable. If a session is live, restarting gdm kills it — refuse unless
# the operator says so.
if loginctl list-sessions --no-legend 2>/dev/null | grep -qE 'seat0.*(wayland|x11)|greeter' \
   && systemctl is-active --quiet gdm3; then
    active_user=$(loginctl list-sessions --no-legend | awk '$3!="gdm-greeter" && $3!="" {print $3; exit}')
    if [ -n "${active_user:-}" ] && [ "${1:-}" != "--restart-session" ]; then
        echo "!! a session for '$active_user' is live. The fresh presenter needs the"
        echo "!! compositor reborn under it. Re-run with --restart-session to log it out,"
        echo "!! or log out manually and the greeter will appear on the panel."
        exit 1
    fi
fi
echo "==> restarting gdm3 under the presenter"
printf '%s\n' "${SUDO_PASS:-}" | sudo -S systemctl restart gdm3 2>/dev/null \
    || sudo systemctl restart gdm3
echo "==> done — the greeter lands on the panel as soon as GNOME paints."
echo "    Super+Shift+Esc returns to the console; re-run this script to re-take."
