#!/usr/bin/env bash
# One boot that answers: can this machine's graphics chip be split into slices
# (SR-IOV) under Xen? The next boot only, it starts dom0 with the `xe` driver
# and the IOMMU on for the graphics chip, makes one slice, writes a report to
# the ESP and reboots by itself into the usual system, within three minutes at
# most. No guest is started and no disk is unlocked.
#
# The existing boot entries and their config files are not changed: the test
# has its own (EFI/xen/gpu-test.cfg, and an entry that is not in the boot order).
#
# Usage: sudo scripts/gpu-slice-test.sh            set it up for the next boot
#        scripts/gpu-slice-test.sh --print         only show the config
#        scripts/gpu-slice-test.sh --report        show the last report
#        sudo scripts/gpu-slice-test.sh --remove   take everything away again
set -euo pipefail
ESP=${RA_ESP:-/boot/efi}; X=$ESP/EFI/xen; LABEL="rotten-apple GPU test"
die() { echo "gpu-slice-test: $*" >&2; exit 1; }
entries() { efibootmgr | sed -nE "s/^Boot([0-9A-F]{4})\*? $LABEL(\t.*)?$/\1/p"; }

case "${1:-}" in
    --report) cat "$ESP/rotten-apple/gpu-test.log"; exit ;;
    --remove)
        [[ $EUID -eq 0 ]] || die "needs sudo"
        for n in $(entries); do efibootmgr -q -b "$n" -B; echo "removed Boot$n"; done
        rm -f "$X/gpu-test.cfg"; exit ;;
    ''|--print) ;;
    *) die "unknown argument $1" ;;
esac

# --- the graphics chip that drives the screens, and whether it can do this.
gpu=
for d in /sys/bus/pci/devices/*; do
    [[ $(<"$d/class") == 0x03* && -r $d/sriov_totalvfs && $(<"$d/sriov_totalvfs") -gt 0 ]] || continue
    gpu=${d##*/}; break
done
[[ -n $gpu ]] || die "no graphics chip here can be split (none reports SR-IOV)"
d=/sys/bus/pci/devices/$gpu; id=$(<"$d/device"); id=${id#0x}
[[ $(<"$d/vendor") == 0x8086 ]] || die "$gpu is not an Intel chip; this test is about the xe driver"
modinfo -F alias xe | grep -qi "d0000${id}sv" || die "the xe driver does not know chip $id"

# --- the config: the normal one, with three differences.
section=$(awk '/^\[/{on=($0=="[thindom0]")} on && /^(options|kernel|ramdisk)=/' "$X/xen.cfg")
[[ $(wc -l <<<"$section") -eq 3 ]] || die "$X/xen.cfg has no complete [thindom0] section"
cfg=$(printf '# Made by scripts/gpu-slice-test.sh\n[global]\ndefault=gputest\n\n[gputest]\n'
    sed -E '/^options=/ s/,no-igfx|no-igfx,//
        /^kernel=/ s/$/ i915.force_probe=!'"$id"' xe.force_probe='"$id"' rotten_apple.gpu_test='"$gpu"'/' <<<"$section")
! grep -q no-igfx <<<"$cfg" || die "could not take no-igfx out of the Xen options"
echo "$cfg"; [[ ${1:-} != --print ]] || exit 0

[[ $EUID -eq 0 ]] || die "needs sudo to set the next boot"
[[ -r $X/shimx64.efi && -r $X/grubx64.efi ]] || die "no shim chain in $X (scripts/secureboot/shim-chain.sh)"
n=$(gzip -dc "$X/initrd.cpio.gz" | grep -ac 'rotten_apple.gpu_test=' || true)
[[ $n -gt 0 ]] || die "the installed dom0 does not know this test yet: run the lift first"
part=$(findmnt -no SOURCE "$ESP"); disk=/dev/$(lsblk -no PKNAME "$part"); num=$(<"/sys/class/block/${part##*/}/partition")
order=$(efibootmgr | sed -n 's/^BootOrder: //p')

echo "$cfg" > "$X/gpu-test.cfg"; sync -f "$X/gpu-test.cfg"
for n in $(entries); do efibootmgr -q -b "$n" -B; done
# Shim takes the first word as the program to load, Xen skips the second as
# its own name, and the final NUL is needed (see secureboot/shim-chain.sh).
opt=$(mktemp); trap 'rm -f "$opt"' EXIT
printf 'grubx64.efi xen -cfg=gpu-test.cfg gputest\0' | iconv -f UTF-8 -t UTF-16LE > "$opt"
efibootmgr -q -C -d "$disk" -p "$num" -L "$LABEL" -l '\EFI\xen\shimx64.efi' -@ "$opt"
new=$(entries); [[ $new =~ ^[0-9A-F]{4}$ ]] || die "the firmware did not take the entry"
[[ $(efibootmgr | sed -n 's/^BootOrder: //p') == "$order" ]] || efibootmgr -q -o "$order"
efibootmgr -q -n "$new"
echo
echo "The next boot, and only that one, is the test (Boot$new). Boot order unchanged: $order"
echo "Reboot when you like. It returns by itself within three minutes; if it does"
echo "not, hold the power button. Then: scripts/gpu-slice-test.sh --report"
