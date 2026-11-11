#!/usr/bin/env bash
# Install the SBAT-patched, signed Xen onto the ESP.
#
# The boot path is: firmware -db-> EFI/xen/shimx64.efi -MokList-> EFI/xen/grubx64.efi
# (shim's compiled-in second-stage name). grubx64.efi IS the thing that boots;
# xen.efi is kept in sync only so the two never disagree for anything that
# reads it. Both are backed up before being overwritten.
#
# grubx64.cfg: Xen derives its config file name from its OWN image name
# (xen/common/efi/boot.c:1416-1430) with no fallback to xen.cfg. Loaded by
# shim as grubx64.efi, Xen looks for grubx64.cfg. So EFI/xen/xen.cfg is
# mirrored to EFI/xen/grubx64.cfg (exact copy) whenever xen.cfg exists.
#
# The distro boot entry is untouched: nothing here writes EFI/<distro> or
# EFI/BOOT, and BootOrder is not modified at all.
set -euo pipefail

usage() {
    cat <<USAGE
usage: install-xen-signed.sh <signed.efi> --cert CERT [--esp /boot/efi] [--dry-run]

  <signed.efi>  output of sign-xen-efi.sh
  --cert CERT   certificate the image must verify against
  --esp DIR     ESP mount point (default /boot/efi)
  --dry-run     verify and print what would happen; write nothing
Needs root for the copy (run with sudo; dry-run needs none).
Requires EFI/xen/ to exist already (shimx64.efi comes from shim-chain.sh).
USAGE
}

SRC='' CERT='' ESPROOT=/boot/efi DRY=0
while (($#)); do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --cert) CERT=${2:?--cert needs a file}; shift 2 ;;
        --esp) ESPROOT=${2:?--esp needs a dir}; shift 2 ;;
        --dry-run) DRY=1; shift ;;
        -*) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
        *) if [[ -z $SRC ]]; then SRC=$1; else echo "too many arguments" >&2; exit 2; fi; shift ;;
    esac
done
[[ -n $SRC ]] || { usage >&2; exit 2; }
[[ -n $CERT ]] || { echo "REFUSING: --cert is required" >&2; exit 2; }
ESP=$ESPROOT/EFI/xen
STAMP=$(date +%Y%m%d-%H%M%S)

[[ -r $SRC  ]] || { echo "source not readable: $SRC" >&2; exit 1; }
[[ -r $CERT ]] || { echo "cert not readable: $CERT" >&2; exit 1; }
[[ -d $ESP  ]] || { echo "no $ESP — is the ESP mounted (--esp)?" >&2; exit 1; }
if ((!DRY)) && [[ $EUID -ne 0 ]]; then echo "REFUSING: needs root (or use --dry-run)" >&2; exit 1; fi

# Run a mutating command, or just print it under --dry-run.
do_() { if ((DRY)); then echo "  [dry-run] $*"; else "$@"; fi; }

echo "== verify the source BEFORE it goes anywhere near the ESP =="
sbverify --cert "$CERT" "$SRC" 2>&1 | grep -v "gaps between" || {
    echo "REFUSING: source does not verify against $CERT" >&2; exit 1; }
objcopy -O binary --only-section=.sbat "$SRC" /dev/stdout 2>/dev/null | grep -q '^sbat,1,' || {
    echo "REFUSING: source has no usable .sbat section" >&2; exit 1; }
echo "  signature OK, .sbat present"

NEED=$(( $(stat -c%s "$SRC") * 2 ))   # two backups' worth of headroom
FREE=$(( $(df --output=avail -k "$ESPROOT" | tail -1) * 1024 ))
echo "  need ~$((NEED/1024/1024))MB headroom, have $((FREE/1024/1024))MB"
[[ $FREE -gt $NEED ]] || { echo "REFUSING: not enough ESP headroom" >&2; exit 1; }

echo
echo "== back up what is there now =="
for f in grubx64.efi xen.efi grubx64.cfg; do
    if [[ -e $ESP/$f ]]; then
        do_ cp -v "$ESP/$f" "$ESP/$f.pre-sbat-$STAMP"
    fi
done

echo
echo "== install =="
do_ cp -v "$SRC" "$ESP/grubx64.efi"
do_ cp -v "$SRC" "$ESP/xen.efi"
if [[ -e $ESP/xen.cfg ]]; then
    do_ cp -v "$ESP/xen.cfg" "$ESP/grubx64.cfg"
else
    echo "  WARNING: no $ESP/xen.cfg; grubx64.cfg NOT written — Xen will not find its config" >&2
fi
((DRY)) || sync

if ((DRY)); then echo; echo "dry run: nothing written"; exit 0; fi

echo
echo "== verify ON THE ESP, not on the source =="
bad=0
for f in grubx64.efi xen.efi; do
    printf '  %-14s ' "$f"
    if cmp -s "$SRC" "$ESP/$f"; then printf 'identical to source  '; else printf 'DIFFERS FROM SOURCE  '; bad=1; fi
    if sbverify --cert "$CERT" "$ESP/$f" 2>/dev/null | grep -q OK; then echo "signature OK"; else echo "SIGNATURE FAILED"; bad=1; fi
done
if [[ -e $ESP/xen.cfg ]]; then
    if cmp -s "$ESP/xen.cfg" "$ESP/grubx64.cfg"; then echo "  grubx64.cfg    identical to xen.cfg"; else echo "  grubx64.cfg    DIFFERS FROM xen.cfg"; bad=1; fi
fi
echo
echo "  .sbat on the ESP copy:"
objcopy -O binary --only-section=.sbat "$ESP/grubx64.efi" /dev/stdout 2>/dev/null | sed 's/^/    /'

echo
echo "== the chain, as the firmware will walk it =="
for f in shimx64.efi grubx64.efi mmx64.efi xen.cfg grubx64.cfg vmlinuz initrd.cpio.gz; do
    if [[ -e $ESP/$f ]]; then printf '  %-16s %10s\n' "$f" "$(stat -c%s "$ESP/$f")"; else printf '  %-16s %10s\n' "$f" "(missing)"; fi
done
if command -v efibootmgr >/dev/null; then
    echo
    echo "== BootOrder (unchanged by this script — distro entry MUST be first) =="
    efibootmgr | sed -n 's/^BootOrder: /  /p'
fi
((!bad)) || { echo "VERIFICATION FAILED" >&2; exit 1; }
