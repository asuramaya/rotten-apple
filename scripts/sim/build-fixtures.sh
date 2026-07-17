#!/usr/bin/env bash
# Build the fake-ESP + guest disks the ThinDom0 guest-create sim consumes
# (ruling 79dbbb23). Output goes to a PERSISTENT cache dir that survives
# reboots — NEVER /tmp, which gets wiped and forced a full reconstruction
# of this very script from memory in a prior session (2026-07-16).
#
# Usage:
#   sudo scripts/sim/build-fixtures.sh [MANIFEST.toml]
#     MANIFEST  optional guest manifest to bake into the state volume;
#               defaults to the sibling sim-guest.toml (gpu.mode=none).
#     RA_SIM_DIR env var overrides the output dir.
#
# Then point the sim at the fixtures:
#   sudo scripts/simulate_thindom0_qemu.sh --autostart \
#     --guest-boot <valid-kernel-dir> \
#     --extra-disk "$RA_SIM_DIR/fake-esp.img" \
#     --extra-disk "$RA_SIM_DIR/guest-root.img" \
#     --extra-disk "$RA_SIM_DIR/guest-bootp.img" \
#     --dom0-arg rotten_apple.cockpit_manifest=/var/lib/rotten-apple/sim-guest.toml \
#     --dom0-mem 2048 --memory 8192 --expect-network --expect-staging
# (--expect-staging verifies the #20 ingest path against the pre-committed
#  candidate this script seeds into outbox.img.)
#
# Fixtures are STATIC (fake disks + the baked manifest) — they do NOT depend
# on the cpio, so a rebuilt dom0 image reuses the same fixtures. Only rerun
# this when the manifest changes.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="${RA_SIM_DIR:-/var/cache/rotten-apple/sim}"
MANIFEST="${1:-$HERE/sim-guest.toml}"

for t in qemu-img mkfs.ext4 mkfs.vfat guestfish; do
    command -v "$t" >/dev/null 2>&1 || { echo "missing required tool: $t" >&2; exit 2; }
done
[ -r "$MANIFEST" ] || { echo "manifest not readable: $MANIFEST" >&2; exit 2; }

mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"
echo "building sim fixtures in $BUILD_DIR (manifest: $MANIFEST)"

rm -f state.img guest-esp.img outbox.img fake-esp.img guest-root.img guest-bootp.img

qemu-img create -f raw state.img 96M >/dev/null
mkfs.ext4 -q -F state.img
guestfish -a state.img -m /dev/sda >/dev/null <<EOF
touch /.rotten-apple-state
mkdir /log
mkdir /state
mkdir /vtpm
upload $MANIFEST /sim-guest.toml
EOF

qemu-img create -f raw guest-esp.img 8M >/dev/null
mkfs.vfat guest-esp.img >/dev/null

# outbox.img — the build-from-inside outbox (#20), pre-seeded with one
# COMMITTED candidate (fake assets, real SHA256SUMS) so the sim exercises
# the whole dom0 ingest path: /init losetup loop6 → cockpit startup scan
# mounts ro → scan_outbox stages it into pending → staging.log records it.
# Small on purpose: the sim proves the PATH, not the payload size.
qemu-img create -f raw outbox.img 32M >/dev/null
mkfs.ext4 -q -F -L ra-outbox outbox.img
cand_dir="$(mktemp -d)"
printf 'sim fake dom0 cpio\n' > "$cand_dir/initrd.cpio.gz"
printf 'sim fake kernel\n'    > "$cand_dir/vmlinuz"
(cd "$cand_dir" && sha256sum initrd.cpio.gz vmlinuz > SHA256SUMS)
printf 'dom0-core' > "$cand_dir/KIND"
: > "$cand_dir/COMMIT"
guestfish -a outbox.img -m /dev/sda >/dev/null <<EOF
write /.rotten-apple-outbox sim-outbox
mkdir /candidates
mkdir /candidates/sim-candidate
upload $cand_dir/initrd.cpio.gz /candidates/sim-candidate/initrd.cpio.gz
upload $cand_dir/vmlinuz /candidates/sim-candidate/vmlinuz
upload $cand_dir/SHA256SUMS /candidates/sim-candidate/SHA256SUMS
upload $cand_dir/KIND /candidates/sim-candidate/KIND
upload $cand_dir/COMMIT /candidates/sim-candidate/COMMIT
EOF
rm -rf "$cand_dir"

qemu-img create -f raw fake-esp.img 256M >/dev/null
guestfish -a fake-esp.img >/dev/null <<'EOF'
run
part-disk /dev/sda mbr
mkfs vfat /dev/sda1
mount /dev/sda1 /
mkdir-p /EFI/xen
write /EFI/xen/xen.efi marker
mkdir /rotten-apple
upload state.img /rotten-apple/state.img
upload guest-esp.img /rotten-apple/guest-esp.img
upload outbox.img /rotten-apple/outbox.img
EOF

qemu-img create -f raw guest-root.img 64M >/dev/null
qemu-img create -f raw guest-bootp.img 64M >/dev/null
echo "built in $BUILD_DIR: fake-esp.img guest-root.img guest-bootp.img"
