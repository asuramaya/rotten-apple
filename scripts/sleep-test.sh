#!/usr/bin/env bash
# One boot that answers: how deep does this laptop sleep under Xen? The next
# boot only, it starts dom0 with no guest, sleeps twice for a minute and a
# half, writes a report to the ESP and reboots by itself into the usual system.
# No disk is unlocked.
#
# The existing boot entries and their config files are not changed: the test
# has its own (EFI/xen/sleep-test.cfg, and an entry that is not in the boot
# order). For it Xen answers dom0's reads of registers it does not know with
# zero (dom0=msr-relaxed): Intel's PMC driver, which has the counter, refuses
# to sleep when such a read fails.
#
# Usage: sudo scripts/sleep-test.sh            set it up for the next boot
#        scripts/sleep-test.sh --print         only show the config
#        scripts/sleep-test.sh --report        show the last report
#        sudo scripts/sleep-test.sh --remove   take everything away again
set -euo pipefail
ESP=${RA_ESP:-/boot/efi}; X=$ESP/EFI/xen; LABEL="rotten-apple sleep test"
die() { echo "sleep-test: $*" >&2; exit 1; }
entries() { efibootmgr | sed -nE "s/^Boot([0-9A-F]{4})\*? $LABEL(\t.*)?$/\1/p"; }

case "${1:-}" in
    --report) cat "$ESP/rotten-apple/sleep-test.log"; exit ;;
    --remove)
        [[ $EUID -eq 0 ]] || die "needs sudo"
        for n in $(entries); do efibootmgr -q -b "$n" -B; echo "removed Boot$n"; done
        rm -f "$X/sleep-test.cfg"; exit ;;
    ''|--print) ;;
    *) die "unknown argument $1" ;;
esac

section=$(awk '/^\[/{on=($0=="[thindom0]")} on && /^(options|kernel|ramdisk)=/' "$X/xen.cfg")
[[ $(wc -l <<<"$section") -eq 3 ]] || die "$X/xen.cfg has no complete [thindom0] section"
! grep -qE '^options=.*[ =]dom0=' <<<"$section" || die "the Xen options have a dom0= already; add msr-relaxed there"
cfg=$(printf '# Made by scripts/sleep-test.sh\n[global]\ndefault=sleeptest\n\n[sleeptest]\n'
    sed -E '/^options=/ s/$/ dom0=msr-relaxed/
        /^kernel=/ s/$/ rotten_apple.sleep_test=90/' <<<"$section")
echo "$cfg"; [[ ${1:-} != --print ]] || exit 0

[[ $EUID -eq 0 ]] || die "needs sudo to set the next boot"
[[ -r $X/shimx64.efi && -r $X/grubx64.efi ]] || die "no shim chain in $X (scripts/secureboot/shim-chain.sh)"
list=$(gzip -dc "$X/initrd.cpio.gz" | cpio -t --quiet 2>/dev/null || true)
grep -q 'ra_xen_wake.ko' <<<"$list" || die "the installed dom0 cannot wake up: run scripts/secureboot/wake-module.sh, then the lift"
n=$(gzip -dc "$X/initrd.cpio.gz" | grep -ac 'rotten_apple.sleep_test=' || true)
[[ $n -gt 0 ]] || die "the installed dom0 does not know this test yet: run the lift first"
next=$(efibootmgr | sed -n 's/^BootNext: //p')
[[ -z $next || " $(entries | tr '\n' ' ')" == *" $next "* ]] || die "Boot$next is set for the next boot already ($(efibootmgr | grep "^Boot$next")). Reboot for that first, or: sudo efibootmgr -N"
part=$(findmnt -no SOURCE "$ESP"); disk=/dev/$(lsblk -no PKNAME "$part"); num=$(<"/sys/class/block/${part##*/}/partition")
order=$(efibootmgr | sed -n 's/^BootOrder: //p')

echo "$cfg" > "$X/sleep-test.cfg"; sync -f "$X/sleep-test.cfg"
for n in $(entries); do efibootmgr -q -b "$n" -B; done
# See gpu-slice-test.sh for the words before the options and the final NUL.
opt=$(mktemp); trap 'rm -f "$opt"' EXIT
printf 'grubx64.efi xen -cfg=sleep-test.cfg sleeptest\0' | iconv -f UTF-8 -t UTF-16LE > "$opt"
efibootmgr -q -C -d "$disk" -p "$num" -L "$LABEL" -l '\EFI\xen\shimx64.efi' -@ "$opt"
new=$(entries); [[ $new =~ ^[0-9A-F]{4}$ ]] || die "the firmware did not take the entry"
[[ $(efibootmgr | sed -n 's/^BootOrder: //p') == "$order" ]] || efibootmgr -q -o "$order"
efibootmgr -q -n "$new"
echo
echo "The next boot, and only that one, is the test (Boot$new). Boot order unchanged: $order"
echo "Pull the charger first, to see the battery's side of it, and leave the lid open."
echo "The screen goes dark twice for 90 seconds. If it stays dark longer, press a key,"
echo "then the power button briefly; if nothing helps, hold the power button."
echo "Afterwards: scripts/sleep-test.sh --report"
