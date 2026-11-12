#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
simulate_thindom0_qemu.sh - boot the currently staged ThinDom0 assets in QEMU.

This is a local bring-up harness for the real host-side boot assets:
  /boot/xen-*.gz
  /boot/rotten-apple/vmlinuz
  /boot/rotten-apple/thin-dom0.cpio.gz

It does NOT prove laptop-specific hardware behavior. It is useful for
faster iteration on the early path:
  Xen -> dom0 kernel -> /init

BOOT METHOD (v2): direct multiboot, NO bootloader/firmware.
  Earlier revs built a GRUB rescue ISO and booted it under OVMF/UEFI. That
  stacked four fragile layers (OVMF -> grub-mkrescue -> GRUB -> multiboot2),
  none of which are the product. We now hand QEMU the hypervisor + modules
  directly, exactly like the Xen project's own QEMU CI:
      qemu -kernel <xen>  -initrd "<vmlinuz> <dom0 cmdline>,<cpio>"  -append "<xen cmdline>"
  xen-*.gz is gzip-compressed; QEMU's -kernel multiboot loader reads the
  header from the file start, so we decompress it into the workdir first.

The harness attaches a small ext4 scratch disk. /init mounts it (via the
/rotten-apple/vmlinuz marker file) and writes persistent logs under
/rotten-apple/log/, which this script extracts after QEMU exits.

Run as root so the staged /boot assets are readable:
  sudo scripts/simulate_thindom0_qemu.sh

Options:
  --mode normal|recovery|serial-debug
      normal       real normal ThinDom0 cmdline (autostart enabled, console=vga
                   -> BLIND over serial, faithful to the laptop)
      recovery     real recovery cmdline (no autostart, console=vga -> BLIND)
      serial-debug DEFAULT. Xen COM1 + dom0 hvc0 console -> readable on QEMU
                   serial. This is the dev-iteration mode.
  --break STAGE
      add rotten_apple.break=STAGE to the dom0 kernel cmdline
      useful stages: before-xen
  --dom0-pin N
      add rotten_apple.dom0_pinned_cpu=N to the dom0 cmdline — reproduces the
      laptop-only `xl vcpu-pin` branch in /init (the confirmed boot wedge)
  --init-overlay FILE
      replace /init in the staged cpio with FILE (via a concatenated overlay
      cpio) without rebuilding — to test an /init fix against the real image
  --extra-disk FILE
      attach FILE as an additional raw virtio disk (repeatable). The guest
      sees them as /dev/vdb, /dev/vdc, ... in attach order — used to hand
      the simulated dom0 a fake ESP (state volume) and guest disks so the
      REAL cockpit guest-create path runs against real block devices.
  --dom0-arg TOKEN
      append TOKEN to the dom0 kernel cmdline (repeatable, no commas —
      the -initrd module split eats them). E.g.
      rotten_apple.cockpit_manifest=/var/lib/rotten-apple/sim-guest.toml
  --autostart
      serial-debug mode only: DROP rotten_apple.no_autostart=1 from the
      dom0 cmdline so the cockpit's manifest autostart fires in the sim —
      this is how the guest-create path is exercised end-to-end on the
      desk instead of burning a metal reboot per attempt.
  --guest-boot DIR
      copy DIR/vmlinuz and DIR/initrd.img (symlinks followed) into the
      scratch disk root, so /init's guest-kernel staging finds a REAL
      kernel where on metal it finds the host's /boot
  --no-uplink
      restore the old network-isolated behavior (-nic none, no NIC device
      at all). DEFAULT (no flag) now attaches a slirp-backed virtio-net
      uplink so dom0's eth0 fallback (the sim's stand-in for wlan0 on
      metal) has something to DHCP from: QEMU slirp offers the guest
      10.0.2.15/24, gw 10.0.2.2, dns 10.0.2.3. Mutually exclusive with
      --expect-network (no uplink means network verification can never
      pass).
  --expect-network
      after the run, grep the extracted /rotten-apple/log/network.log for:
      xenbr0 carrying 10.42.0.1, a MASQUERADE rule in the nat table,
      a configured udhcpd.conf, ip_forward=1, and (soft — WARN, not FAIL,
      on a miss) the slirp uplink lease 10.0.2.15. Emits one
      "NETWORK-VERIFY: PASS|FAIL|WARN <check>" line per check plus a
      summary line, and exits non-zero if any hard check failed. Requires
      the uplink NIC (errors out if combined with --no-uplink). /init is
      expected to write network.log twice, ~15s apart — keep --timeout at
      its 180s default (or at least 60s) so the run isn't killed before
      the second snapshot lands.
  --expect-staging
      after the run, verify the build-from-inside ingest path (#20): /init
      bound the outbox loop device, cockpit's startup scan ran, and the
      fixture's committed candidate ('sim-candidate', pre-seeded by
      build-fixtures.sh) was staged into pending. Greps the extracted
      staging.log + init log; emits "STAGING-VERIFY: PASS|FAIL <check>"
      lines plus a summary, exits non-zero if any check failed. Does NOT
      authorize/promote — that half is signature-gated and covered by the
      crate tests; the sim proves the guest→dom0 transport.
  --expect-guest-unlock
      after the run, verify the TPM guest auto-unlock boot wiring: /init ran
      `guest-unlock prepare` (the sim has no TPM, so the expected status is
      "unavailable: ...") and /dev/loop5 (the RAKEY disk) ended up bound,
      by prepare or by /init's empty-image fallback. Greps the extracted init
      logs + serial; emits "GUEST-UNLOCK-VERIFY: PASS|FAIL <check>" lines plus
      a summary, exits non-zero if any check failed.
  --dom0-mem MB
      override Xen dom0_mem for the simulated entry
      default: read /etc/grub.d/41_rotten_apple_thindom0, fallback 2048
  --accel auto|kvm|tcg
      auto prefers KVM when /dev/kvm is usable, else falls back to TCG
  --timeout SEC
      kill QEMU after SEC seconds (default: 180)
  --memory MB
      guest RAM in MB (default: 4096)
  --smp N
      vCPU count (default: 2)
  --keep
      keep the temporary workdir instead of deleting it on success
  --workdir DIR
      reuse a caller-chosen workdir instead of mktemp
  -h, --help
      show this help
EOF
}

mode="serial-debug"
accel="auto"
# 45s was the OVMF-era default; a nested Xen PV dom0 boot to /init needs far
# longer even with low console verbosity. 180s comfortably reaches the cockpit
# handoff. On a successful boot the cockpit respawn loop keeps dom0 up, so QEMU
# runs to this timeout regardless — keep it tight enough for fast iteration.
timeout_sec=180
memory_mb=4096
smp=2
keep=0
workdir=""
break_stage=""
dom0_mem_mb=""
dom0_pin=""
init_overlay=""
overlay_dir=""
extra_disks=()
dom0_args=()
autostart=0
guest_boot=""
no_uplink=0
expect_network=0
network_pass=1
expect_staging=0
staging_pass=1
expect_guest_unlock=0
guest_unlock_pass=1

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)
            mode="${2:?missing value for --mode}"
            shift 2
            ;;
        --accel)
            accel="${2:?missing value for --accel}"
            shift 2
            ;;
        --break)
            break_stage="${2:?missing value for --break}"
            shift 2
            ;;
        --dom0-pin)
            dom0_pin="${2:?missing value for --dom0-pin}"
            shift 2
            ;;
        --init-overlay)
            init_overlay="${2:?missing value for --init-overlay}"
            shift 2
            ;;
        --overlay-dir)
            overlay_dir="${2:?missing value for --overlay-dir}"
            shift 2
            ;;
        --extra-disk)
            extra_disks+=("${2:?missing value for --extra-disk}")
            shift 2
            ;;
        --dom0-arg)
            dom0_args+=("${2:?missing value for --dom0-arg}")
            shift 2
            ;;
        --autostart)
            autostart=1
            shift
            ;;
        --guest-boot)
            guest_boot="${2:?missing value for --guest-boot}"
            shift 2
            ;;
        --no-uplink)
            no_uplink=1
            shift
            ;;
        --expect-network)
            expect_network=1
            shift
            ;;
        --expect-staging)
            expect_staging=1
            shift
            ;;
        --expect-guest-unlock)
            expect_guest_unlock=1
            shift
            ;;
        --dom0-mem)
            dom0_mem_mb="${2:?missing value for --dom0-mem}"
            shift 2
            ;;
        --timeout)
            timeout_sec="${2:?missing value for --timeout}"
            shift 2
            ;;
        --memory)
            memory_mb="${2:?missing value for --memory}"
            shift 2
            ;;
        --smp)
            smp="${2:?missing value for --smp}"
            shift 2
            ;;
        --keep)
            keep=1
            shift
            ;;
        --workdir)
            workdir="${2:?missing value for --workdir}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    echo "run this script as root (sudo) so /boot/rotten-apple assets are readable" >&2
    exit 2
fi

case "$mode" in
    normal|recovery|serial-debug) ;;
    *)
        echo "invalid --mode: $mode" >&2
        exit 2
        ;;
esac

case "$accel" in
    auto|kvm|tcg) ;;
    *)
        echo "invalid --accel: $accel" >&2
        exit 2
        ;;
esac

if [[ $no_uplink -eq 1 && $expect_network -eq 1 ]]; then
    echo "--no-uplink and --expect-network are contradictory: --no-uplink" >&2
    echo "removes the NIC entirely, so network verification can never pass" >&2
    exit 2
fi

require_tool() {
    local name="$1"
    command -v "$name" >/dev/null 2>&1 || {
        echo "required tool missing from PATH: $name" >&2
        exit 2
    }
}

require_tool qemu-system-x86_64
require_tool qemu-img
require_tool guestfish
require_tool timeout
require_tool gzip

if [[ -z "$workdir" ]]; then
    workdir="$(mktemp -d /tmp/ra-thindom-sim.XXXXXX)"
else
    mkdir -p "$workdir"
fi

cleanup() {
    if [[ $keep -eq 0 ]]; then
        rm -rf "$workdir"
    fi
}
trap cleanup EXIT

select_xen_image() {
    find /boot -maxdepth 1 -name 'xen-*.gz' -printf '%f\n' | sort | tail -n 1
}

xen_basename="$(select_xen_image)"
if [[ -z "$xen_basename" ]]; then
    echo "no /boot/xen-*.gz image found" >&2
    exit 2
fi

if [[ ! -r /boot/rotten-apple/vmlinuz || ! -r /boot/rotten-apple/thin-dom0.cpio.gz ]]; then
    echo "staged ThinDom0 assets missing under /boot/rotten-apple/" >&2
    exit 2
fi

detect_dom0_mem_mb() {
    local detected=""
    if [[ -n "$dom0_mem_mb" ]]; then
        printf '%s\n' "$dom0_mem_mb"
        return
    fi
    if [[ -r /etc/grub.d/41_rotten_apple_thindom0 ]]; then
        detected="$(grep -o 'dom0_mem=[0-9]\+M' /etc/grub.d/41_rotten_apple_thindom0 | head -n 1 | sed 's/^dom0_mem=//; s/M$//')"
    fi
    if [[ -n "$detected" ]]; then
        printf '%s\n' "$detected"
    else
        printf '2048\n'
    fi
}

sim_dom0_mem_mb="$(detect_dom0_mem_mb)"
if ! [[ "$sim_dom0_mem_mb" =~ ^[0-9]+$ ]]; then
    echo "invalid dom0 memory value: $sim_dom0_mem_mb" >&2
    exit 2
fi
if (( memory_mb <= sim_dom0_mem_mb )); then
    echo "--memory (${memory_mb}) must exceed dom0_mem (${sim_dom0_mem_mb})" >&2
    exit 2
fi

# Stage the boot inputs flat in the workdir. xen-*.gz must be decompressed:
# QEMU's -kernel multiboot loader looks for the multiboot header at the start
# of the file, which a gzip wrapper hides. zcat -> a plain 32-bit multiboot
# ELF that QEMU loads directly (verified against Xen 4.20 + QEMU 10.1).
gzip -dc "/boot/$xen_basename" > "$workdir/xen"
cp /boot/rotten-apple/vmlinuz          "$workdir/vmlinuz"
cp /boot/rotten-apple/thin-dom0.cpio.gz "$workdir/thin-dom0.cpio.gz"

# --init-overlay FILE: append a tiny cpio.gz carrying just /init (= FILE) AFTER
# the staged rootfs. The kernel's initramfs unpacker processes concatenated
# cpio archives in order and later entries OVERWRITE earlier ones, so this swaps
# /init in place WITHOUT decompressing/repacking the ~250 MB rootfs. Lets us
# test a fixed /init against the real staged image in seconds. This is exactly
# the override mechanism we use to stage the fix onto /boot, so a successful sim
# here also validates the delivery path.
if [[ -n "$init_overlay" ]]; then
    if [[ ! -r "$init_overlay" ]]; then
        echo "--init-overlay: cannot read $init_overlay" >&2
        exit 2
    fi
    ov="$workdir/init-overlay-build"
    mkdir -p "$ov"
    cp "$init_overlay" "$ov/init"
    chmod 0755 "$ov/init"
    ( cd "$ov" && echo init | cpio --quiet -o -H newc | gzip ) > "$workdir/init-overlay.cpio.gz"
    cat "$workdir/init-overlay.cpio.gz" >> "$workdir/thin-dom0.cpio.gz"
    echo "init-overlay: /init replaced via concatenated cpio ($init_overlay)"
fi

# --overlay-dir DIR: the general form of --init-overlay — append DIR's whole
# tree, so a sim run can override arbitrary files (e.g. /init AND the
# rotten-apple binary AND /etc/rotten-apple/*) against the staged base image
# WITHOUT re-lifting /boot. Crucial when the staged artifact is being held
# for a metal boot-retry and must not be replaced (one variable at a time).
# scripts/sim/build-overlay.sh assembles the standard working-tree overlay.
if [[ -n "$overlay_dir" ]]; then
    if [[ ! -d "$overlay_dir" ]]; then
        echo "--overlay-dir: not a directory: $overlay_dir" >&2
        exit 2
    fi
    ( cd "$overlay_dir" && find . -mindepth 1 | sed 's|^\./||' \
        | cpio --quiet -o -H newc | gzip ) > "$workdir/dir-overlay.cpio.gz"
    cat "$workdir/dir-overlay.cpio.gz" >> "$workdir/thin-dom0.cpio.gz"
    echo "overlay-dir: $(find "$overlay_dir" -type f | wc -l) file(s) appended from $overlay_dir"
fi

# Build the Xen hypervisor cmdline (-append) and the dom0 kernel cmdline
# (the first multiboot module's argument string). These mirror the real GRUB
# entries rendered by thin_dom0_grub.rs.
#
# CRITICAL: the dom0 cmdline goes inside -initrd, where COMMAS SEPARATE
# MODULES. It must not contain a comma. (com1=115200,8n1 / console=com1,vga
# live on the Xen -append line, which is a single string and may contain
# commas.)
break_arg=""
if [[ -n "$break_stage" ]]; then
    break_arg=" rotten_apple.break=$break_stage"
fi

xen_cmdline=""
dom0_cmdline=""
case "$mode" in
    normal)
        xen_cmdline="dom0_mem=${sim_dom0_mem_mb}M,max:${sim_dom0_mem_mb}M dom0_max_vcpus=1 iommu=verbose,no-igfx console=vga loglvl=all guest_loglvl=all"
        dom0_cmdline="console=tty0 loglevel=7 iommu=pt intel_iommu=on amd_iommu=on rotten_apple.user_root_uuid=sim-root${break_arg}"
        ;;
    recovery)
        xen_cmdline="dom0_mem=${sim_dom0_mem_mb}M,max:${sim_dom0_mem_mb}M dom0_max_vcpus=1 iommu=verbose,no-igfx console=vga sync_console=true loglvl=all guest_loglvl=all"
        dom0_cmdline="console=tty0 loglevel=7 iommu=pt intel_iommu=on amd_iommu=on rotten_apple.user_root_uuid=sim-root rotten_apple.no_autostart=1${break_arg}"
        ;;
    serial-debug)
        # NOTE: IOMMU flags (iommu=pt intel_iommu=on amd_iommu=on) are
        # deliberately omitted here. They exist on the real laptop cmdline only
        # for GPU passthrough; this QEMU machine has no IOMMU (Xen logs
        # "I/O virtualisation disabled"), and leaving intel_iommu=on hangs the
        # PV dom0 kernel during PCI enumeration (reproduced 2026-05-21). Add
        # `-device intel-iommu` + restore the flags only if testing passthrough.
        # sync_console deliberately OFF: under nested KVM it forces a vmexit
        # per serial char, and combined with the verbose boot it turns PCI
        # enumeration into a wall-clock crawl (guest clock barely advances
        # while minutes of real time pass — a vmexit storm). Async console is
        # plenty for the sim; /init's persistent log on the scratch disk is the
        # durable forensic channel anyway.
        # Verbosity kept low on purpose: console output is the dominant cost
        # under nested virt (each char is a vmexit). loglevel=4 still shows
        # kernel errors (level <=3) and does NOT gate /init's userspace writes
        # to /dev/console. Dropped Xen loglvl=all/guest_loglvl=all for the same
        # reason. Bump these back up only when chasing an early-boot kernel issue.
        xen_cmdline="dom0_mem=${sim_dom0_mem_mb}M,max:${sim_dom0_mem_mb}M dom0_max_vcpus=1 console=com1,vga com1=115200,8n1"
        dom0_cmdline="console=hvc0 loglevel=4 rotten_apple.user_root_uuid=sim-root rotten_apple.no_autostart=1${break_arg}"
        ;;
esac

# --dom0-pin N: append the pin hint that the REAL laptop GRUB entry carries but
# the sim normally omits. This reproduces the laptop-only `xl vcpu-pin` branch
# in /init — the confirmed wedge — so we can prove a fixed /init survives it.
if [[ -n "$dom0_pin" ]]; then
    dom0_cmdline="$dom0_cmdline rotten_apple.dom0_pinned_cpu=$dom0_pin"
fi

# --autostart: serial-debug deliberately parks the cockpit (no_autostart=1)
# because a TUI on a headless serial sim can't be driven interactively. To
# exercise the guest-create path, the manifest's own [autostart] must be
# allowed to fire — so strip the token back out.
if [[ $autostart -eq 1 ]]; then
    dom0_cmdline="${dom0_cmdline// rotten_apple.no_autostart=1/}"
fi

for tok in "${dom0_args[@]:+"${dom0_args[@]}"}"; do
    dom0_cmdline="$dom0_cmdline $tok"
done

if [[ "$dom0_cmdline" == *,* ]]; then
    echo "internal error: dom0 cmdline contains a comma (would break -initrd module split): $dom0_cmdline" >&2
    exit 3
fi

# The first multiboot module is the dom0 kernel; Xen treats the leading token
# (here the file path) as the module name and passes the rest as the dom0
# command line (same role 'placeholder' plays in the real GRUB module2 line).
# The second module is the cpio rootfs (no cmdline).
initrd_arg="$workdir/vmlinuz $dom0_cmdline,$workdir/thin-dom0.cpio.gz"

qemu-img create -f raw "$workdir/bootlog.img" 256M >/dev/null

guestfish -a "$workdir/bootlog.img" <<'EOF' >/dev/null
run
part-disk /dev/sda mbr
mkfs ext4 /dev/sda1
mount /dev/sda1 /
mkdir /rotten-apple
mkdir /rotten-apple/log
write /rotten-apple/vmlinuz marker
mkdir /boot
mkdir /boot/rotten-apple
write /boot/rotten-apple/vmlinuz marker
EOF

# --guest-boot DIR: make the scratch disk look like the host's /boot so
# /init's guest-kernel staging (cp -L /boot-host/vmlinuz + initrd.img into
# /run) finds the real thing. Symlinks are resolved HERE — guestfish
# upload writes plain files, and /init's cp -L expects to land on content.
if [[ -n "$guest_boot" ]]; then
    if [[ ! -r "$guest_boot/vmlinuz" || ! -r "$guest_boot/initrd.img" ]]; then
        echo "--guest-boot: $guest_boot must contain vmlinuz and initrd.img" >&2
        exit 2
    fi
    guestfish -a "$workdir/bootlog.img" -m /dev/sda1 <<EOF >/dev/null
upload $(readlink -f "$guest_boot/vmlinuz") /vmlinuz
upload $(readlink -f "$guest_boot/initrd.img") /initrd.img
EOF
    echo "guest-boot: staged $(readlink -f "$guest_boot/vmlinuz") + initrd.img onto scratch disk"
fi

extra_drive_args=()
for d in "${extra_disks[@]:+"${extra_disks[@]}"}"; do
    if [[ ! -r "$d" ]]; then
        echo "--extra-disk: cannot read $d" >&2
        exit 2
    fi
    extra_drive_args+=(-drive "file=$d,format=raw,if=virtio")
done

# Default: attach a slirp-backed virtio-net NIC so dom0's uplink detection
# (wlan0 on metal, first wired eth* otherwise) has a wired eth0 to find and
# DHCP from — QEMU slirp offers the guest 10.0.2.15/24, gw 10.0.2.2,
# dns 10.0.2.3. --no-uplink restores the old fully-isolated -nic none.
net_args=()
if [[ $no_uplink -eq 1 ]]; then
    net_args=(-nic none)
else
    # shellcheck disable=SC2054 # commas here are QEMU -netdev/-device value
    # syntax (user,id=uplink / virtio-net-pci,netdev=uplink), not array
    # element separators — each token below is still one array element.
    net_args=(-netdev user,id=uplink -device virtio-net-pci,netdev=uplink)
fi

pick_accel() {
    if [[ "$accel" == "kvm" || "$accel" == "tcg" ]]; then
        printf '%s\n' "$accel"
        return
    fi
    if [[ -r /dev/kvm ]] && qemu-system-x86_64 -accel help 2>/dev/null | grep -qx 'kvm'; then
        printf 'kvm\n'
    else
        printf 'tcg\n'
    fi
}

qemu_accel="$(pick_accel)"

# Nested Xen needs the GUEST cpu to expose virtualization extensions, or Xen
# boots but can't run HVM/PVH guests — and on several Xen versions dom0
# bring-up itself stalls. The pre-v2 harness passed NO -cpu, so QEMU used
# the default qemu64 model with no vmx/svm: a prime suspect for the
# "boots then halts" behaviour under nested KVM. Pass the host CPU through
# under KVM (exposes VT-x on this Intel laptop); use -cpu max under TCG so
# the extensions are at least advertised to the emulated guest.
if [[ "$qemu_accel" == "kvm" ]]; then
    qemu_cpu="host"
else
    qemu_cpu="max"
fi
serial_log="$workdir/qemu-serial.log"

echo "workdir: $workdir"
echo "mode:    $mode"
echo "accel:   $qemu_accel"
echo "cpu:     $qemu_cpu"
echo "timeout: ${timeout_sec}s"
echo "dom0:    ${sim_dom0_mem_mb} MB"
echo "memory:  ${memory_mb} MB"
echo "smp:     $smp"
if [[ $no_uplink -eq 1 ]]; then
    echo "network: isolated (--no-uplink, -nic none)"
else
    echo "network: uplink (slirp: guest 10.0.2.15/24, gw 10.0.2.2, dns 10.0.2.3)"
fi
echo "xen:     $xen_basename (decompressed -> $workdir/xen)"
echo
echo "xen cmdline:  $xen_cmdline"
echo "dom0 cmdline: $dom0_cmdline"
echo
echo "booting nested ThinDom0 (direct multiboot, no GRUB/OVMF)..."

set +e
# stdin from /dev/null: `-serial stdio` READS stdin, and `timeout` runs QEMU
# outside the terminal's foreground process group, so the first read from a
# tty gets SIGTTIN and the kernel STOPS QEMU. A stopped process never acts
# on timeout's SIGTERM either -- the sim hung for 21 hours this way when run
# from a script under sudo (2026-11-11). The serial console needs no input.
timeout "${timeout_sec}s" qemu-system-x86_64 \
    -machine "q35,accel=$qemu_accel" \
    -cpu "$qemu_cpu" \
    -m "$memory_mb" \
    -smp "$smp" \
    -kernel "$workdir/xen" \
    -initrd "$initrd_arg" \
    -append "$xen_cmdline" \
    -drive "file=$workdir/bootlog.img,format=raw,if=virtio" \
    "${extra_drive_args[@]:+"${extra_drive_args[@]}"}" \
    "${net_args[@]}" \
    -vga none -display none -serial stdio -monitor none -no-reboot \
    </dev/null >"$serial_log" 2>&1
qemu_rc=$?
set -e

echo
echo "QEMU exit code: $qemu_rc"
echo
echo "--- serial ---"
sed -n '1,400p' "$serial_log"

echo
echo "--- persistent logs ---"
# Every log under /rotten-apple/log/ is extracted generically (whatever names
# are present) and saved in full under $workdir/logs/ — not just the
# 260-line stdout preview — so --expect-network (and anyone eyeballing the
# workdir afterward) can grep the complete content, e.g. network.log's two
# network_snapshot writes.
mkdir -p "$workdir/logs"
if guestfish -a "$workdir/bootlog.img" -m /dev/sda1 ls /rotten-apple/log >/tmp/ra-thindom-loglist.$$ 2>/dev/null; then
    cat /tmp/ra-thindom-loglist.$$ || true
    while IFS= read -r log_name; do
        [[ -n "$log_name" ]] || continue
        echo "--- /rotten-apple/log/$log_name ---"
        guestfish -a "$workdir/bootlog.img" -m /dev/sda1 cat "/rotten-apple/log/$log_name" \
            | tee "$workdir/logs/$log_name" | sed -n '1,260p'
    done < /tmp/ra-thindom-loglist.$$
else
    echo "(none)"
fi
rm -f /tmp/ra-thindom-loglist.$$

# The scratch-disk logs above only cover what /init wrote BEFORE the state
# volume mounted — once dom0's ESP home (state.img nested inside a fake-ESP
# extra disk) comes up, everything (network.log, libxl.log, cockpit-stderr,
# console transcripts) moves INSIDE that nested image. Pull those out too:
# try each extra disk for /rotten-apple/state.img, tar its /log straight
# into $workdir/logs/ (one guestfish appliance per image, not per file), so
# --expect-network greps the real network.log and forensics need no manual
# nested guestfish.
for d in "${extra_disks[@]:+"${extra_disks[@]}"}"; do
    guestfish -a "$d" -m /dev/sda1 download /rotten-apple/state.img \
        "$workdir/state-volume.img" 2>/dev/null || continue
    echo "--- state-volume logs (nested in $d) ---"
    if guestfish -a "$workdir/state-volume.img" -m /dev/sda tar-out /log \
        "$workdir/state-log.tar" 2>/dev/null; then
        tar -xf "$workdir/state-log.tar" -C "$workdir/logs"
        tar -tf "$workdir/state-log.tar" | while IFS= read -r member; do
            f="$workdir/logs/${member#./}"
            [[ -f "$f" ]] || continue
            echo "--- state:/log/${member#./} ---"
            sed -n '1,120p' "$f"
        done
    else
        echo "(state image found but /log not extractable)"
    fi
    break
done

if [[ $expect_network -eq 1 ]]; then
    echo
    echo "--- network verification ---"
    net_log="$workdir/logs/network.log"

    # name, hard(1)/soft(0)-failure ok flag is passed by the caller after it
    # runs the actual grep; this just standardizes the PASS/FAIL/WARN line
    # and tallies network_pass.
    network_check() {
        local check_name="$1" result="$2" soft="${3:-0}"
        if [[ "$result" -eq 0 ]]; then
            echo "NETWORK-VERIFY: PASS $check_name"
        elif [[ "$soft" -eq 1 ]]; then
            echo "NETWORK-VERIFY: WARN $check_name"
        else
            echo "NETWORK-VERIFY: FAIL $check_name"
            network_pass=0
        fi
    }

    if [[ ! -r "$net_log" ]]; then
        echo "NETWORK-VERIFY: FAIL network-log-present"
        network_pass=0
    else
        # NOTE: `cmd || rc=$?` (not a bare `cmd; ... $?`) is required here —
        # this script runs under `set -e`, and a plain grep with a nonzero
        # (no-match) exit would abort the whole script before network_check
        # ever ran. The `||` form is exempt from errexit.

        # xenbr0 carries its static 10.42.0.1 — match the `ip addr show`
        # numbered-interface stanza ("N: xenbr0: <...") and look for the
        # address within the next few indented lines belonging to it.
        rc=0
        grep -A3 -E '^[0-9]+: xenbr0' "$net_log" 2>/dev/null | grep -q '10\.42\.0\.1' || rc=$?
        network_check xenbr0-static-addr "$rc"

        # `iptables-legacy -t nat -S` prints rule specs like
        # "-A POSTROUTING -o eth0 -j MASQUERADE".
        rc=0
        grep -q -- '-j MASQUERADE' "$net_log" || rc=$?
        network_check masquerade-rule "$rc"

        # udhcpd.conf's pool start marker.
        rc=0
        grep -qE 'start[[:space:]]+10\.42\.0\.100' "$net_log" || rc=$?
        network_check udhcpd-conf "$rc"

        # ip_forward sysctl, expected as a line/value of exactly 1 near an
        # "ip_forward" label (format: either a bare "1" a couple of lines
        # after the label, or an inline "ip_forward = 1" / "ip_forward: 1").
        rc=0
        grep -A2 -i 'ip_forward' "$net_log" 2>/dev/null | grep -qE '(^|[^0-9])1([^0-9]|$)' || rc=$?
        network_check ip-forward-enabled "$rc"

        # Uplink got a slirp lease. SOFT: dhcp timing in a short sim run can
        # legitimately miss this even when the uplink wiring is correct.
        rc=0
        grep -q '10\.0\.2\.15' "$net_log" || rc=$?
        network_check uplink-slirp-lease "$rc" 1
    fi

    echo
    if [[ $network_pass -eq 1 ]]; then
        echo "NETWORK-VERIFY: SUMMARY all hard checks passed"
    else
        echo "NETWORK-VERIFY: SUMMARY one or more hard checks FAILED"
    fi
fi

if [[ $expect_staging -eq 1 ]]; then
    echo
    echo "--- staging verification (#20 ingest path) ---"
    staging_log="$workdir/logs/staging.log"

    staging_check() {
        local check_name="$1" result="$2"
        if [[ "$result" -eq 0 ]]; then
            echo "STAGING-VERIFY: PASS $check_name"
        else
            echo "STAGING-VERIFY: FAIL $check_name"
            staging_pass=0
        fi
    }

    # RETIRED: outbox-loop-bound. It grepped 'outbox bound', emitted only by
    # the /init losetup block that B1 (d8a928d) deleted along with the whole
    # outbox transport — the push is ssh now. Asserting a mechanism that no
    # longer exists is not a check, it is a permanently-red light that trains
    # readers to ignore the section (thread e155e5f2).

    if [[ ! -r "$staging_log" ]]; then
        echo "STAGING-VERIFY: FAIL staging-log-present"
        staging_pass=0
    else
        # Cockpit's startup scan ran on the dom0 marker.
        rc=0
        # The cockpit logs "startup: N candidate(s) pending authorization";
        # the older 'startup scan:' wording is gone from the source, so a grep
        # for it could never match (Ptah XI, review b84226a4).
        grep -qE '^\[staging\] startup: [0-9]+ candidate' "$staging_log" || rc=$?
        staging_check cockpit-startup-scan "$rc"

        # A candidate reached pending and auto_pass acted on it. Anchored on
        # auto_pass's own per-candidate notes, which is what survived the
        # outbox retirement; the old "outbox 'sim-candidate': staged" came
        # from Staging::scan_outbox, deleted by B1.
        rc=0
        grep -qE "^\[staging\] .+: (AUTHORIZED|REFUSED|already (live|promoted))" \
            "$staging_log" || rc=$?
        staging_check candidate-seen-by-auto-pass "$rc"

        # Nothing was promoted: the sim never authorizes (signature-gated,
        # operator-interactive). An AUTHORIZED line here means the gate
        # opened without a signature — the one thing that must not happen.
        #
        # THIS CHECK WAS VACUOUS UNTIL 2026-09-14. AUTHORIZED is produced into
        # AutoPass.notes, and nothing read that field, so the string never
        # reached staging.log and this grep could not match on ANY input — a
        # safety assertion that was structurally incapable of failing. Fixed
        # by routing notes through log_line at the cockpit call site. If that
        # routing is ever removed, THIS CHECK SILENTLY GOES GREEN FOREVER, so
        # the candidate-seen-by-auto-pass check above is deliberately its
        # canary: it fails loudly if notes stop reaching the log.
        rc=0
        if grep -q 'AUTHORIZED' "$staging_log"; then rc=1; fi
        staging_check no-unauthorized-promote "$rc"
    fi

    echo
    if [[ $staging_pass -eq 1 ]]; then
        echo "STAGING-VERIFY: SUMMARY all checks passed"
    else
        echo "STAGING-VERIFY: SUMMARY one or more checks FAILED"
    fi
fi

if [[ $expect_guest_unlock -eq 1 ]]; then
    echo
    echo "--- guest auto-unlock verification ---"
    # /init's stage() lines go to the console (serial log) and the persistent
    # init log; accept either so a log-extraction miss is not a false FAIL.
    unlock_srcs=("$serial_log")
    for f in "$workdir"/logs/init-*.log; do
        [[ -f "$f" ]] && unlock_srcs+=("$f")
    done

    unlock_check() {
        local check_name="$1" result="$2"
        if [[ "$result" -eq 0 ]]; then
            echo "GUEST-UNLOCK-VERIFY: PASS $check_name"
        else
            echo "GUEST-UNLOCK-VERIFY: FAIL $check_name"
            guest_unlock_pass=0
        fi
    }

    # `|| rc=$?`: errexit-exempt, see the network checks above.
    rc=0
    grep -qhE '\[init\] guest-unlock prepare: ' "${unlock_srcs[@]}" 2>/dev/null || rc=$?
    unlock_check prepare-ran "$rc"

    # The sim has no TPM and its fake ESP no sealed blobs, so prepare must
    # report SOME unavailable reason (which one depends on the order it
    # checks: "no blobs" before "no TPM") and boot must proceed.
    rc=0
    grep -qhE 'guest-unlock prepare: .*status=unavailable: ' "${unlock_srcs[@]}" 2>/dev/null || rc=$?
    unlock_check prepare-status-unavailable "$rc"

    rc=0
    grep -qhE '\[init\] guest-unlock: /dev/loop5 bound' "${unlock_srcs[@]}" 2>/dev/null || rc=$?
    unlock_check loop5-bound "$rc"

    # Boot reached the cockpit handoff after the prepare step.
    rc=0
    grep -qhE '\[init\] init complete' "${unlock_srcs[@]}" 2>/dev/null || rc=$?
    unlock_check boot-proceeded "$rc"

    echo
    if [[ $guest_unlock_pass -eq 1 ]]; then
        echo "GUEST-UNLOCK-VERIFY: SUMMARY all checks passed"
    else
        echo "GUEST-UNLOCK-VERIFY: SUMMARY one or more checks FAILED"
    fi
fi

echo
echo "artifacts:"
echo "  xen (mb):   $workdir/xen"
echo "  scratch fs: $workdir/bootlog.img"
echo "  serial log: $serial_log"

if [[ $qemu_rc -eq 124 ]]; then
    echo
    echo "note: timeout hit before QEMU exited. For serial-debug that usually"
    echo "means /init reached its cockpit respawn loop (dom0 stayed up) — read"
    echo "the serial + persistent logs above to confirm where it got to."
fi

if [[ $expect_network -eq 1 && $network_pass -ne 1 ]]; then
    exit 1
fi

if [[ $expect_staging -eq 1 && $staging_pass -ne 1 ]]; then
    exit 1
fi

if [[ $expect_guest_unlock -eq 1 && $guest_unlock_pass -ne 1 ]]; then
    exit 1
fi

exit 0
