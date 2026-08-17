#!/usr/bin/env bash
# T2 — drive a REAL Linux `virtio_input.ko` and REAL udev against our device
# model, with no Xen, no reboot and no root.
#
# DONE IS DEFINED AS: `udevadm info` inside the guest reporting
# ID_INPUT_TOUCHPAD=1 for the device we present. Nothing else counts.
#
# ── THREE ARMS, AND THE ORDER MATTERS ────────────────────────────────────
#
#   --arm smoke    QEMU's built-in `virtio-tablet-pci`. No backend of ours
#                  involved at all. Proves the HARNESS: kernel boots, the
#                  initramfs is well-formed, virtio_input.ko binds, udevd
#                  runs, input_id classifies. If this fails, nothing you
#                  learn from the other two arms means anything.
#
#   --arm oracle   QEMU's own `virtio-input-host-pci,evdev=NODE` forwarding
#                  a uinput replica of the measured fixture. This is the
#                  CONTROL: a known-good device model presenting the same
#                  device. If oracle says TOUCHPAD and ours does not, the
#                  difference is in our DEVICE_CFG and nowhere else.
#
#   --arm ours     `vhost-user-input-pci` talking to our own backend over a
#                  unix socket. The actual experiment.
#
# The point of running oracle and ours against the SAME initramfs, the SAME
# kernel and the SAME udev is that exactly one variable separates them:
# who answers the config window. A harness that changed the guest between
# arms would prove nothing (ruling `786583c7`'s lesson, one level up).
#
# ── WHAT THIS SCRIPT WILL NOT DO ─────────────────────────────────────────
#
# It never runs sudo, never touches /boot, never opens the operator's real
# touchpad, and never writes outside its own workdir and cache. Two things
# on this machine genuinely need a privilege we do not take, and both are
# reported as preconditions with the exact one-line fix rather than being
# silently worked around:
#
#   1. /boot/vmlinuz-* is mode 0600 root. We do NOT sudo-copy it; we fetch
#      the identical kernel with `apt-get download`, which needs no root
#      and has the side benefit of being reproducible on a machine that is
#      not this one (thread `ce43a783`'s bar).
#   2. /dev/input/event* is root:input with no ACL, and QEMU runs as you.
#      Only the `oracle` arm needs it. See --arm oracle's message.
#
set -uo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
CACHE=${RA_T2_CACHE:-$REPO/target/t2-cache}
ARM=ours
KEEP=0
TIMEOUT=${RA_T2_TIMEOUT:-120}
KVER=$(uname -r)
BACKEND=${RA_T2_BACKEND:-$REPO/target/debug/rotten-apple-devmodel-t2}
EVDEV_NODE=${RA_T2_EVDEV:-}
BUILD=1

usage() {
    sed -n '2,45p' "${BASH_SOURCE[0]}" | sed 's/^# \?//'
    cat <<'EOF'

usage: scripts/devmodel-vhost-input.sh [options]
  --arm smoke|oracle|ours   which experiment (default: ours)
  --evdev NODE              oracle arm: forward this node instead of
                            starting a uinput replica of the fixture
  --backend PATH            ours arm: the vhost-user backend binary
  --no-build                do not cargo build first
  --timeout SEC             guest boot budget (default 120)
  --keep                    leave the workdir for inspection
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arm) ARM=${2:?}; shift 2 ;;
        --evdev) EVDEV_NODE=${2:?}; shift 2 ;;
        --backend) BACKEND=${2:?}; shift 2 ;;
        --timeout) TIMEOUT=${2:?}; shift 2 ;;
        --no-build) BUILD=0; shift ;;
        --keep) KEEP=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done
case "$ARM" in smoke|oracle|ours) ;; *) echo "--arm must be smoke|oracle|ours" >&2; exit 2 ;; esac

say() { printf '\033[1m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m==> %s\033[0m\n' "$*" >&2; exit 2; }

need() { command -v "$1" >/dev/null || die "missing required tool: $1"; }
need qemu-system-x86_64
need cpio
need busybox
need udevadm

# ── 1. the guest kernel ───────────────────────────────────────────────────
# Must be the SAME build as the modules we ship in the initramfs, or
# virtio_input.ko will not load and the whole run reports a harness fault
# dressed as a device-model fault.
mkdir -p "$CACHE"
VMLINUZ=$CACHE/vmlinuz-$KVER
if [[ ! -s $VMLINUZ ]]; then
    if [[ -r /boot/vmlinuz-$KVER ]]; then
        cp "/boot/vmlinuz-$KVER" "$VMLINUZ"
    else
        say "fetching kernel $KVER (no root needed; /boot/vmlinuz-$KVER is 0600)"
        deb_dir=$(mktemp -d)
        ( cd "$deb_dir" && apt-get download "linux-image-unsigned-$KVER" >/dev/null 2>&1 ) \
            || { rm -rf "$deb_dir"; die "apt-get download linux-image-unsigned-$KVER failed.
  Either the archive is unreachable, or this kernel has no unsigned package.
  Alternative (ONE sudo, yours to run, not ours):
      sudo install -m 0644 /boot/vmlinuz-$KVER $VMLINUZ"; }
        deb=$(echo "$deb_dir"/*.deb)
        ( cd "$deb_dir" && dpkg-deb -x "$deb" x ) || { rm -rf "$deb_dir"; die "dpkg-deb -x failed"; }
        found=$(find "$deb_dir/x" -name "vmlinuz-$KVER" -o -name 'vmlinuz*' | head -1)
        [[ -s $found ]] || { rm -rf "$deb_dir"; die "no vmlinuz inside $deb"; }
        cp "$found" "$VMLINUZ"
        rm -rf "$deb_dir"
    fi
fi
say "kernel: $VMLINUZ ($(stat -c%s "$VMLINUZ") bytes)"

MODULE_SRC=/usr/lib/modules/$KVER/kernel/drivers/virtio/virtio_input.ko.zst
[[ -r $MODULE_SRC ]] || MODULE_SRC=/lib/modules/$KVER/kernel/drivers/virtio/virtio_input.ko
[[ -r $MODULE_SRC ]] || die "cannot read virtio_input.ko for $KVER"

# ── 2. the initramfs ──────────────────────────────────────────────────────
WORK=$(mktemp -d -t ra-t2-XXXXXX)
cleanup() {
    [[ -n ${BACKEND_PID:-} ]] && kill "$BACKEND_PID" 2>/dev/null
    [[ -n ${REPLICA_PID:-} ]] && kill "$REPLICA_PID" 2>/dev/null
    if [[ $KEEP == 1 ]]; then echo "workdir kept: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

ROOT=$WORK/root
mkdir -p "$ROOT"/{bin,dev,etc/udev,proc,run,sys,tmp,usr/bin,usr/lib/systemd,usr/lib/udev/rules.d,lib/modules}

cp /usr/bin/busybox "$ROOT/bin/busybox"
ln -sf busybox "$ROOT/bin/sh"

# udevadm IS systemd-udevd on Ubuntu (the daemon is a symlink to it), so
# one binary plus its library closure gives us the real classifier — the
# same `input_id` builtin that produced ruling a5ed17ac's verdicts.
cp "$(readlink -f /usr/bin/udevadm)" "$ROOT/usr/bin/udevadm"
ln -sf ../../bin/udevadm "$ROOT/usr/lib/systemd/systemd-udevd"

copy_closure() {
    # ldd's closure, preserving the /lib64 vs /usr/lib/... split the
    # interpreter path actually names.
    local bin=$1 lib
    while read -r lib; do
        [[ -e $lib ]] || continue
        mkdir -p "$ROOT$(dirname "$lib")"
        [[ -e "$ROOT$lib" ]] || cp -L "$lib" "$ROOT$lib"
    done < <(ldd "$bin" 2>/dev/null | grep -oE '/[^ ]*\.so[^ ]*' | sort -u)
}
copy_closure "$ROOT/usr/bin/udevadm"

# The whole rules directory, not a curated subset: WHICH rules run is
# precisely what decides the classification, and a harness that ships only
# the rules it expects to matter is testing its own expectation.
cp -a /usr/lib/udev/rules.d/. "$ROOT/usr/lib/udev/rules.d/" 2>/dev/null
[[ -d /etc/udev/rules.d ]] && cp -a /etc/udev/rules.d "$ROOT/etc/udev/" 2>/dev/null
[[ -r /etc/udev/udev.conf ]] && cp /etc/udev/udev.conf "$ROOT/etc/udev/"
[[ -r /usr/lib/udev/hwdb.bin ]] && cp /usr/lib/udev/hwdb.bin "$ROOT/usr/lib/udev/"

printf 'root:x:0:0:root:/:/bin/sh\n' > "$ROOT/etc/passwd"
printf 'root:x:0:\ninput:x:104:\nvideo:x:44:\n' > "$ROOT/etc/group"

if [[ $MODULE_SRC == *.zst ]]; then
    zstd -qdf "$MODULE_SRC" -o "$ROOT/lib/modules/virtio_input.ko" || die "zstd -d failed"
else
    cp "$MODULE_SRC" "$ROOT/lib/modules/virtio_input.ko"
fi

cat > "$ROOT/init" <<'INIT'
#!/bin/sh
# T2 guest init. Prints RA-T2 markers the host script greps for; every
# other line is diagnostic and deliberately left in the log.
export PATH=/bin:/usr/bin:/usr/sbin
# udevadm paginates and colours when it thinks it has a terminal, which
# sprays cursor-position queries and clear-line escapes into the serial
# log. The captured greps below run through a pipe and are unaffected, but
# the human reading the log after a FAIL is not.
export TERM=dumb SYSTEMD_PAGER=cat SYSTEMD_COLORS=0 NO_COLOR=1 COLUMNS=200
/bin/busybox --install -s /bin 2>/dev/null
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mkdir -p /dev/pts /run/udev /dev/shm
mount -t devpts devpts /dev/pts 2>/dev/null

echo "RA-T2: begin"
insmod /lib/modules/virtio_input.ko && echo "RA-T2: module=loaded" || echo "RA-T2: module=FAILED"

/usr/lib/systemd/systemd-udevd --daemon 2>/dev/null
udevadm trigger --action=add >/dev/null 2>&1
udevadm settle --timeout=20 >/dev/null 2>&1

# Select the node by TOPOLOGY, not by name or by index: the only input
# device under /sys/bus/virtio is the one we presented. Picking event0, or
# matching on a name we ourselves supplied, would let a harness bug read a
# device we did not create.
node=""
for ev in /sys/bus/virtio/devices/*/input/input*/event*; do
    [ -e "$ev" ] || continue
    node="/dev/input/$(basename "$ev")"
    break
done

if [ -z "$node" ]; then
    echo "RA-T2: node=NONE"
    echo "--- /sys/bus/virtio/devices ---"; ls -l /sys/bus/virtio/devices 2>&1
    echo "--- /proc/bus/input/devices ---"; cat /proc/bus/input/devices 2>&1
    echo "RA-T2: verdict=NO-DEVICE"
    echo "RA-T2: end"
    reboot -f
fi

echo "RA-T2: node=$node"
echo "--- /proc/bus/input/devices ---"
cat /proc/bus/input/devices
echo "--- udevadm info ---"
udevadm info --query=property --name="$node" 2>&1

pad=$(udevadm info --query=property --name="$node" 2>/dev/null | grep -c '^ID_INPUT_TOUCHPAD=1$')
scr=$(udevadm info --query=property --name="$node" 2>/dev/null | grep -c '^ID_INPUT_TOUCHSCREEN=1$')
any=$(udevadm info --query=property --name="$node" 2>/dev/null | grep -c '^ID_INPUT=1$')
echo "RA-T2: ID_INPUT=$any ID_INPUT_TOUCHPAD=$pad ID_INPUT_TOUCHSCREEN=$scr"

# EV_SYN check. Our DEVICE_CFG reports size 0 for EV_BITS(EV_SYN) because a
# real evdev node has no such bitmap; the claim that the guest sets it
# anyway (input_register_device) is BELIEVED FROM SOURCE and verified HERE.
# If bit 0 of the EV mask is clear, SYN_REPORT is filtered and the device
# will enumerate perfectly and never move a cursor.
# Pull the EV and PROP masks out of OUR device's block specifically — the
# one whose S: Sysfs path runs through a virtio device. The guest always
# has an i8042 keyboard too, so "the last EV= line" is the wrong device.
masks=$(awk '
    /^S: Sysfs=/ { mine = ($0 ~ /virtio/) }
    mine && /^B: EV=/   { ev = $0; sub(/^B: EV=/, "", ev) }
    mine && /^B: PROP=/ { pr = $0; sub(/^B: PROP=/, "", pr) }
    END { printf "%s %s", ev, pr }
' /proc/bus/input/devices)
echo "RA-T2: evmask=$(echo "$masks" | cut -d' ' -f1) propmask=$(echo "$masks" | cut -d' ' -f2)"

if [ "$pad" = "1" ]; then v=TOUCHPAD
elif [ "$scr" = "1" ]; then v=TOUCHSCREEN
elif [ "$any" = "1" ]; then v=INPUT-OTHER
else v=UNCLASSIFIED; fi
echo "RA-T2: verdict=$v"
echo "RA-T2: end"
reboot -f
INIT
chmod +x "$ROOT/init"

INITRD=$WORK/initrd.cpio.gz
( cd "$ROOT" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 ) > "$INITRD" \
    || die "building the initramfs failed"
say "initramfs: $(stat -c%s "$INITRD") bytes"

# ── 3. the device under test ──────────────────────────────────────────────
QEMU_DEV=()
SOCK=$WORK/vhost-input.sock

case "$ARM" in
smoke)
    QEMU_DEV=(-device virtio-tablet-pci)
    say "arm=smoke — QEMU's own virtio-tablet-pci, no backend of ours"
    ;;
oracle)
    if [[ -z $EVDEV_NODE ]]; then
        REPLICA_BIN=$REPO/target/debug/uinput-replica
        [[ $BUILD == 1 ]] && ( cd "$REPO" && cargo build -p rotten-apple-devmodel --bin uinput-replica )
        [[ -x $REPLICA_BIN ]] || die "no uinput replica binary at $REPLICA_BIN"
        say "arm=oracle — creating a uinput replica of the measured fixture"
        "$REPLICA_BIN" --hold > "$WORK/replica.out" 2>&1 &
        REPLICA_PID=$!
        for _ in $(seq 1 50); do
            EVDEV_NODE=$(grep -m1 '^node=' "$WORK/replica.out" 2>/dev/null | cut -d= -f2)
            [[ -n $EVDEV_NODE ]] && break
            sleep 0.1
        done
        [[ -n $EVDEV_NODE ]] || { cat "$WORK/replica.out" >&2; die "the replica never reported a node"; }
    fi
    if [[ ! -r $EVDEV_NODE ]]; then
        die "cannot read $EVDEV_NODE — it is $(stat -c'%U:%G %a' "$EVDEV_NODE" 2>/dev/null), and QEMU runs as $(id -un).

  This is the ORACLE arm only; --arm ours and --arm smoke do not need it.
  The oracle exists to give us a known-good device model to compare
  against, so it is worth having, but it costs a group change:

      sudo usermod -aG input $(id -un)     # then log out and back in

  That is the operator's call and the operator's command, not ours."
    fi
    QEMU_DEV=(-device "virtio-input-host-pci,evdev=$EVDEV_NODE")
    say "arm=oracle — forwarding $EVDEV_NODE through QEMU's virtio-input-host-pci"
    ;;
ours)
    if [[ $BUILD == 1 ]]; then
        say "building the T2 backend"
        ( cd "$REPO" && cargo build -p rotten-apple-devmodel --features t2-harness \
            --bin rotten-apple-devmodel-t2 ) || die "cargo build failed"
    fi
    [[ -x $BACKEND ]] || die "no backend binary at $BACKEND.
  This arm needs Ra's vhost-user adapter. Until it exists, the guest half
  is provable on its own:
      scripts/devmodel-vhost-input.sh --arm smoke"
    say "arm=ours — starting $BACKEND on $SOCK"
    "$BACKEND" --socket "$SOCK" > "$WORK/backend.log" 2>&1 &
    BACKEND_PID=$!
    for _ in $(seq 1 100); do [[ -S $SOCK ]] && break; sleep 0.1; done
    [[ -S $SOCK ]] || { cat "$WORK/backend.log" >&2; die "backend never created $SOCK"; }
    QEMU_DEV=(-chardev "socket,id=vinput,path=$SOCK"
              -device "vhost-user-input-pci,chardev=vinput")
    ;;
esac

# ── 4. run ────────────────────────────────────────────────────────────────
ACCEL=(-accel tcg)
if [[ -r /dev/kvm ]] && qemu-system-x86_64 -accel help 2>/dev/null | grep -qx kvm; then
    ACCEL=(-accel kvm -cpu host)
fi

# memory-backend-memfd with share=on is NOT optional for the vhost-user
# arm: the backend maps the guest's memory through the fd table it is
# handed, and a private mapping means every descriptor it reads is a
# different page than the one the guest wrote. Used for all arms so the
# three differ in the device and nothing else.
LOG=$WORK/serial.log
say "booting (timeout ${TIMEOUT}s, accel=${ACCEL[1]})"
timeout "${TIMEOUT}s" qemu-system-x86_64 \
    "${ACCEL[@]}" \
    -m 512 -smp 1 \
    -object memory-backend-memfd,id=ramnode,size=512M,share=on \
    -machine memory-backend=ramnode \
    -kernel "$VMLINUZ" \
    -initrd "$INITRD" \
    -append "console=ttyS0,115200 loglevel=4 rdinit=/init panic=-1" \
    "${QEMU_DEV[@]}" \
    -nographic -no-reboot -display none \
    -serial "file:$LOG" \
    > "$WORK/qemu.log" 2>&1
QRC=$?

# ── 5. verdict ────────────────────────────────────────────────────────────
echo
if [[ ! -s $LOG ]]; then
    echo "no serial output at all. QEMU said:" >&2
    cat "$WORK/qemu.log" >&2
    exit 1
fi
sed -n '/RA-T2: begin/,/RA-T2: end/p' "$LOG"
echo

VERDICT=$(grep -o 'RA-T2: verdict=.*' "$LOG" | tail -1 | cut -d= -f2 | tr -d '\r')
[[ -z $VERDICT ]] && { echo "the guest never reached a verdict (qemu rc=$QRC)"; KEEP=1; exit 1; }

case "$ARM" in
    smoke)  WANT="any input device, classified" ;;
    *)      WANT=TOUCHPAD ;;
esac

if [[ $ARM == smoke ]]; then
    case "$VERDICT" in
        TOUCHPAD|TOUCHSCREEN|INPUT-OTHER)
            echo "PASS (smoke): virtio_input.ko bound and udev classified it as $VERDICT."
            echo "The harness is sound; the other two arms now mean something."
            exit 0 ;;
        *) echo "FAIL (smoke): verdict=$VERDICT — the HARNESS is broken, not the device model."
           KEEP=1; exit 1 ;;
    esac
fi

if [[ $VERDICT == TOUCHPAD ]]; then
    echo "PASS ($ARM): udev reports ID_INPUT_TOUCHPAD=1."
    echo "Replaying the measured Precision-5770 bits over virtio-input yields"
    echo "a TOUCHPAD in a real guest. That is Phase D's whole claim."
    exit 0
fi
echo "FAIL ($ARM): wanted $WANT, got $VERDICT."
echo "Read the ID_INPUT_* lines above and the EV/PROP masks from"
echo "/proc/bus/input/devices — the difference is in DEVICE_CFG."
KEEP=1
exit 1
