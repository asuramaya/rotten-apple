#!/usr/bin/env bash
# Read dom0's forensics from bare Ubuntu, after a ThinDom0 boot.
#
# ThinDom0 runs entirely from RAM and owns no partition, so everything it
# learns would die with the reboot. Its persistent home is an ext4 image on
# the ESP (\rotten-apple\state.img — see thin_dom0_esp_state, ruling
# f37f1318). This mounts it and prints what the last boot had to say.
#
# No USB, no SD card, nothing to plug in: the logs are on the internal disk,
# in the one filesystem no guest owns.
#
#   sudo scripts/read_dom0_state.sh            # print the logs
#   sudo scripts/read_dom0_state.sh --keep     # ...and leave it mounted
set -uo pipefail

IMG=${RA_STATE_IMG:-/boot/efi/rotten-apple/state.img}
MNT=${RA_STATE_MNT:-/mnt/ra-state}
KEEP=0
[[ ${1:-} == --keep ]] && KEEP=1

if [[ $EUID -ne 0 ]]; then
    echo "needs root (it loop-mounts the ESP's state image): sudo $0" >&2
    exit 1
fi
if [[ ! -f $IMG ]]; then
    echo "no state image at $IMG" >&2
    echo "  dom0 has no home on this machine — has the lift run?" >&2
    exit 1
fi

mkdir -p "$MNT"
if ! mountpoint -q "$MNT"; then
    mount -o loop "$IMG" "$MNT" || { echo "could not mount $IMG" >&2; exit 1; }
fi
cleanup() { (( KEEP )) || { umount "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }; }
trap cleanup EXIT

section() { printf '\n\033[1m=== %s ===\033[0m\n' "$1"; }

# The guest-create report first: it is the reason this script exists. libxl
# explains a rejected domain create through its logger and nowhere else, and
# a bare `rc=-6` cost us three boots of guessing before we made it speak.
shopt -s nullglob
reports=("$MNT"/log/guest-create-*.log)
if (( ${#reports[@]} )); then
    for r in "${reports[@]}"; do
        section "GUEST CREATE FAILURE — $(basename "$r")"
        cat "$r"
    done
else
    section "GUEST CREATE"
    echo "no guest-create report — either the guest started, or cockpit never tried."
fi

section "COCKPIT STDERR (libxl xtl log, panics)"
if [[ -s $MNT/log/cockpit-stderr.log ]]; then
    cat "$MNT/log/cockpit-stderr.log"
else
    echo "(empty)"
fi

section "INIT — most recent boot"
latest=$(ls -t "$MNT"/log/init-*.log 2>/dev/null | head -1)
if [[ -n $latest ]]; then
    echo "# $latest"
    grep -E '^\[init\]' "$latest" || cat "$latest"
else
    echo "(no init log)"
fi

section "ALL LOGS ON THE STATE VOLUME"
ls -la "$MNT"/log/

(( KEEP )) && echo -e "\nstill mounted at $MNT (--keep)"
exit 0
