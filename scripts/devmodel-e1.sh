#!/usr/bin/env bash
# Run E1 — does Xen route a PVH guest's port I/O to an ioreq server? —
# against the LIVE machine, with no reboot and no seal.
#
# WHY THIS EXISTS: devmodel is a userspace process. It has no reason to live
# in the dom0 initramfs during development, so a change does NOT cost a
# rebuild + seal + reboot (ruling 8803f8af). This pushes a freshly built
# binary into the RUNNING dom0 over the ssh channel `seal` already uses,
# starts it, generates real conf1 traffic from in here, and brings the log
# back. Seconds per iteration.
#
# WHERE TO RUN IT: inside the guest — i.e. your normal Ubuntu desktop, while
# the machine is booted into ThinDom0. That is the same place `seal` runs
# from, for the same reason: dom0 is reachable at 10.42.0.1 and we are not.
#
#   scripts/devmodel-e1.sh              # build, push, run, poke, report
#   scripts/devmodel-e1.sh --no-build   # reuse the last build
#   scripts/devmodel-e1.sh --stop       # stop the probe, leave the log
#
# SUDO: needed ONLY for the /dev/port poke (it is root-owned in the guest).
# The push half goes over YOUR ssh key and must NOT be run under sudo —
# sudo's $HOME=/root cannot reach your agent. So this script asks for sudo
# for one command and one command only, deliberately.
set -uo pipefail

DOM0=${RA_DOM0_HOST:-10.42.0.1}
RA_KEY=${RA_DOM0_KEY:-$HOME/.ssh/ra_latitude}
# dom0's host key REGENERATES every boot (RAM-rooted, no persistent identity),
# so checking or pinning it is actively wrong rather than merely inconvenient.
#
# IdentityAgent=none + IdentitiesOnly + an explicit -i are NOT optional and
# NOT cosmetic: on this desktop SSH_AUTH_SOCK points at gnome-keyring's gcr
# agent, which throws a GRAPHICAL KEY PROMPT ONTO THE OPERATOR'S SCREEN the
# moment ssh consults it. A background script must never do that. Bypass the
# agent entirely and name the key.
SSH_OPTS=(
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o ConnectTimeout=5
    -o IdentityAgent=none
    -o IdentitiesOnly=yes
    -i "$RA_KEY"
    -o BatchMode=yes
)
REMOTE_DIR=/var/lib/rotten-apple
REMOTE_BIN=$REMOTE_DIR/devmodel-probe
REMOTE_LOG=$REMOTE_DIR/log/devmodel.log
BIN=target/release/rotten-apple-devmodel-probe

BUILD=1
case "${1:-}" in
    --no-build) BUILD=0 ;;
    --stop)
        ssh "${SSH_OPTS[@]}" "root@$DOM0" 'pkill -f devmodel-probe' \
            && echo "probe stopped; log kept at $REMOTE_LOG"
        exit $?
        ;;
    "") ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
esac

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
die() { printf '\033[31m%s\033[0m\n' "$*" >&2; exit 1; }

# ---- preflight: are we actually in the guest, under ThinDom0? -------------
say "preflight"
ssh "${SSH_OPTS[@]}" "root@$DOM0" true 2>/dev/null \
    || die "cannot reach dom0 at $DOM0.
Are you booted into ThinDom0? This script runs INSIDE the guest (your
normal desktop) and talks to dom0, the same way \`seal\` does. On bare-metal
Ubuntu there is no dom0 to talk to and nothing here will work."
echo "  dom0 reachable at $DOM0"

# The guest we probe is US. Ask dom0 which domid that is rather than
# assuming 1 — a rebooted or second guest will not be.
mapfile -t DOMS < <(ssh "${SSH_OPTS[@]}" "root@$DOM0" 'xl list' 2>/dev/null | awk 'NR>1 && $2!=0 {print $2" "$1}')
[[ ${#DOMS[@]} -gt 0 ]] || die "dom0 reports no running guest — nothing to probe."
if [[ ${#DOMS[@]} -gt 1 ]]; then
    echo "  more than one guest is running:"
    printf '    domid %s  (%s)\n' "${DOMS[@]}"
    die "refusing to guess which one is you. Set RA_DOMID=<domid> and re-run."
fi
DOMID=${RA_DOMID:-${DOMS[0]%% *}}
echo "  probing domid $DOMID (${DOMS[0]#* })"

# ---- build + push ---------------------------------------------------------
if [[ $BUILD -eq 1 ]]; then
    say "build"
    cargo build --release -p rotten-apple-devmodel || die "build failed"
fi
[[ -x $BIN ]] || die "no binary at $BIN — drop --no-build"

say "push"
ssh "${SSH_OPTS[@]}" "root@$DOM0" "mkdir -p $REMOTE_DIR/log" || die "mkdir on dom0 failed"
ssh "${SSH_OPTS[@]}" "root@$DOM0" 'pkill -f devmodel-probe' 2>/dev/null
# NOT scp: dom0 runs dropbear, which ships no /usr/lib/sftp-server, and
# OpenSSH 9+ speaks SFTP by default — `scp` dies with "Connection closed".
# Piping through `cat` needs nothing on the far side but a shell. (Verified
# the hard way, 2026-07-22.)
ssh "${SSH_OPTS[@]}" "root@$DOM0" "cat > $REMOTE_BIN" < "$BIN" || die "push failed"
ssh "${SSH_OPTS[@]}" "root@$DOM0" "chmod +x $REMOTE_BIN" || die "chmod failed"
echo "  $(stat -c%s "$BIN") bytes -> $DOM0:$REMOTE_BIN"

# ---- start the probe ------------------------------------------------------
say "start"
ssh "${SSH_OPTS[@]}" "root@$DOM0" \
    "nohup $REMOTE_BIN --domid $DOMID >>$REMOTE_DIR/log/devmodel-stdout.log 2>&1 &" \
    || die "failed to start the probe"
sleep 2
ssh "${SSH_OPTS[@]}" "root@$DOM0" 'pgrep -f devmodel-probe >/dev/null' \
    || { echo "--- probe stdout ---";
         ssh "${SSH_OPTS[@]}" "root@$DOM0" "tail -20 $REMOTE_DIR/log/devmodel-stdout.log";
         die "probe exited during setup — the step it names IS the finding."; }
echo "  running"

# ---- generate real conf1 traffic FROM THE GUEST ---------------------------
# This is the whole trick (msg 1168): we do not have to win the race against
# the guest's boot-time PCI probe. Linux decides "no bus" once and never
# re-probes, but userspace can emit the same PIO instructions on demand
# through /dev/port. A ring-3 `dd` traps exactly as the kernel's outl would.
say "poke — needs sudo for /dev/port only"
sudo bash -c '
    # CONFIG_ADDRESS for 0000:00:00.0 register 0x00: enable|bus|dev|fn|reg
    printf "\x00\x00\x00\x80" | dd of=/dev/port bs=1 seek=$((0xCF8)) count=4 conv=notrunc 2>/dev/null
    dd if=/dev/port bs=1 skip=$((0xCFC)) count=4 2>/dev/null | xxd -p
' || echo "  (poke failed — /dev/port may be unavailable; the probe log is still worth reading)"

sleep 1

# ---- report ---------------------------------------------------------------
say "devmodel.log"
ssh "${SSH_OPTS[@]}" "root@$DOM0" "cat $REMOTE_LOG" 2>/dev/null \
    || echo "  (no log yet at $REMOTE_LOG)"

cat <<'EOF'

HOW TO READ THIS
  Port I/O arriving at all  -> Xen DOES route a PVH guest's port I/O to an
                               ioreq server. That is E1 answered, and the
                               whole device-model design stands.
  NOTHING arriving, but every setup step above succeeded
                            -> Xen accepts the registration and does not
                               route for PVH. Do NOT work around this; it
                               goes back to Ra and the operator, because a
                               hypervisor patch is not a decision to take
                               quietly.

  Silence specifically on the CONFIG_DATA ports (0xCFC-0xCFF) is NOT a
  failure. Xen retypes those into IOREQ_TYPE_PCI_CONFIG keyed on SBDF
  (ruling 30a46fe1), so they only arrive for devices registered via
  map_pcidev_to_ioreq_server. An empty PCI rangeset is exactly right for a
  bus with no registered devices.

  Leave it running and iterate: edit, then re-run this script. No reboot.
  scripts/devmodel-e1.sh --stop  when you are done.
EOF
