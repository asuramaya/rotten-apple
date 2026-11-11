#!/usr/bin/env bash
# Route the Xen EFI boot through shim instead of straight at the firmware.
# WHY: firmware verifies against db (our cert is not there, it is in MokList),
# and this xen.efi links EFI_SHIM_LOCK_PROTOCOL, so it needs shim resident to
# verify the dom0 kernel. A firmware->xen.efi entry cannot work.
# The distro's own boot entry is never touched and is forced first in BootOrder.
set -euo pipefail

usage() {
    cat <<USAGE
usage: shim-chain.sh [--esp /boot/efi] [--distro DIR] [--disk DEV] [--part N] [--dry-run]

  --esp DIR     ESP mount point (default /boot/efi)
  --distro DIR  distro directory under EFI/ holding shimx64.efi and mmx64.efi
                (default: auto-detect = the only EFI/*/ with shimx64.efi,
                excluding xen and BOOT; "ubuntu" wins if several)
  --disk DEV    disk of the ESP for efibootmgr (default: derived from --esp)
  --part N      ESP partition number (default: derived from --esp)
  --dry-run     print every action; change nothing
Copies shimx64.efi + mmx64.efi from the distro dir into EFI/xen/, copies
xen.efi to grubx64.efi (shim's compiled-in second-stage name), replaces the
direct-to-firmware Xen entries with shim-chained ones, then puts the distro
entry FIRST in BootOrder. Needs root.
USAGE
}

ESPROOT=/boot/efi DISTRO='' DISK='' PART='' DRY=0
while (($#)); do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --esp) ESPROOT=${2:?--esp needs a dir}; shift 2 ;;
        --distro) DISTRO=${2:?--distro needs a name}; shift 2 ;;
        --disk) DISK=${2:?--disk needs a device}; shift 2 ;;
        --part) PART=${2:?--part needs a number}; shift 2 ;;
        --dry-run) DRY=1; shift ;;
        *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done
EFI=$ESPROOT/EFI
do_() { if ((DRY)); then echo "  [dry-run] $*"; else "$@"; fi; }

[[ -d $EFI/xen ]] || { echo "no $EFI/xen — is the ESP mounted, and has Xen been staged?" >&2; exit 1; }
[[ -r $EFI/xen/xen.efi ]] || { echo "no $EFI/xen/xen.efi (install-xen-signed.sh first)" >&2; exit 1; }
command -v efibootmgr >/dev/null || { echo "missing tool: efibootmgr" >&2; exit 1; }
if ((!DRY)) && [[ $EUID -ne 0 ]]; then echo "REFUSING: needs root (or --dry-run)" >&2; exit 1; fi

# --- find the distro shim dir
if [[ -z $DISTRO ]]; then
    cands=()
    for d in "$EFI"/*/; do
        n=$(basename "$d")
        [[ ${n^^} == XEN || ${n^^} == BOOT ]] && continue
        [[ -r $d/shimx64.efi ]] && cands+=("$n")
    done
    case ${#cands[@]} in
        0) echo "REFUSING: no EFI/*/shimx64.efi found (other than xen, BOOT); pass --distro" >&2; exit 1 ;;
        1) DISTRO=${cands[0]} ;;
        *) if printf '%s\n' "${cands[@]}" | grep -qx ubuntu; then DISTRO=ubuntu
           else echo "REFUSING: several shim dirs (${cands[*]}); pass --distro" >&2; exit 1; fi ;;
    esac
fi
SD=$EFI/$DISTRO
[[ -r $SD/shimx64.efi && -r $SD/mmx64.efi ]] || { echo "REFUSING: $SD lacks shimx64.efi or mmx64.efi" >&2; exit 1; }
echo "distro shim dir: EFI/$DISTRO"

# --- find the distro NVRAM entry BEFORE changing anything
# Match by loader path \EFI\<distro>\shimx64.efi (case-insensitive).
find_distro_entry() {
    efibootmgr -v | grep -iE "^Boot[0-9A-F]{4}\*? .*\\\\EFI\\\\${DISTRO}\\\\shimx64\.efi" \
        | head -1 | sed -n 's/^Boot\([0-9A-F]\{4\}\).*/\1/p'
}
UB=$(find_distro_entry || true)
if [[ -z $UB ]]; then
    echo "REFUSING: could not identify the $DISTRO boot entry; NVRAM and ESP left alone." >&2
    echo "Fix it by hand first, so the distro entry exists and is bootable." >&2
    exit 1
fi
echo "distro boot entry: Boot$UB"

# --- ESP disk/partition for new entries
if [[ -z $DISK || -z $PART ]]; then
    src=$(findmnt -no SOURCE "$ESPROOT" 2>/dev/null || true)
    [[ -b $src ]] || { echo "REFUSING: cannot derive ESP device from $ESPROOT; pass --disk and --part" >&2; exit 1; }
    base=$(basename "$(readlink -f "$src")")
    [[ -n $PART ]] || PART=$(cat "/sys/class/block/$base/partition")
    [[ -n $DISK ]] || DISK=/dev/$(lsblk -no PKNAME "$src" | head -1)
fi
echo "ESP: $DISK partition $PART"

echo
echo "== 1. place the shim chain in EFI/xen/ =="
do_ cp -v "$SD/shimx64.efi" "$EFI/xen/shimx64.efi"
do_ cp -v "$SD/mmx64.efi"   "$EFI/xen/mmx64.efi"
do_ cp -v "$EFI/xen/xen.efi" "$EFI/xen/grubx64.efi"   # shim's compiled-in 2nd-stage name
if ((!DRY)); then
    sync
    cmp "$SD/shimx64.efi" "$EFI/xen/shimx64.efi" && echo "  shim OK identical"
    cmp "$SD/mmx64.efi"   "$EFI/xen/mmx64.efi"   && echo "  mm   OK identical"
    cmp "$EFI/xen/xen.efi" "$EFI/xen/grubx64.efi" && echo "  xen  OK identical"
    if command -v sbverify >/dev/null; then
        sbverify --list "$EFI/xen/grubx64.efi" 2>&1 | grep -E 'signature [0-9]|subject:' | head -3 || true
    fi
fi
[[ -e $EFI/xen/grubx64.cfg || ! -e $EFI/xen/xen.cfg ]] || \
    echo "  WARNING: xen.cfg exists but grubx64.cfg does not; run install-xen-signed.sh" >&2

echo
echo "== 2. drop direct-to-firmware Xen entries and stale shim-chained duplicates =="
while read -r n; do
    [[ -n $n ]] || continue
    if ((DRY)); then echo "  [dry-run] efibootmgr -b $n -B"
    else efibootmgr -b "$n" -B >/dev/null && echo "  deleted Boot$n"; fi
done < <(efibootmgr -v | grep -iE '\\EFI\\xen\\(xen|grubx64|shimx64)\.efi' \
         | sed -n 's/^Boot\([0-9A-F]\{4\}\).*/\1/p')

echo
echo "== 3. create the shim-chained entries =="
do_ efibootmgr -q -c -d "$DISK" -p "$PART" -L "rotten-apple Xen" -l '\EFI\xen\shimx64.efi'
# Recovery options must name the loader FIRST: shim treats the first token
# of its load options as the second stage to load (load-options.c), so a
# bare "recovery" makes shim look for \EFI\xen\recovery, fail, and fall
# back to grubx64.efi with NO options -- a normal boot under a recovery
# label. shim then hands the rest ("xen recovery") to Xen, which skips
# argv[0] as its image name and takes "recovery" as the xen.cfg section.
# The trailing UCS-2 NUL matters: Xen only treats its options as a plain
# command line when the sole NUL is the last character. efibootmgr -u
# cannot add it, so the bytes go through -@. Verified under OVMF Secure
# Boot with a MokList-signed Xen (Ra, 2026-11-11).
RECOPT=$(mktemp); trap 'rm -f "$RECOPT"' EXIT
printf 'grubx64.efi xen recovery\0' | iconv -f UTF-8 -t UTF-16LE > "$RECOPT"
do_ efibootmgr -q -c -d "$DISK" -p "$PART" -L "rotten-apple Xen (recovery)" -l '\EFI\xen\shimx64.efi' -@ "$RECOPT"

echo
echo "== 4. distro entry back to the front of BootOrder =="
# NOTE: efibootmgr -c PREPENDS new entries, so after step 3 Xen sits first.
# mawk (Ubuntu default awk) has no {4} interval support -- use grep -E, not awk.
if ((DRY)); then
    echo "  [dry-run] efibootmgr -o ${UB},<rest of current BootOrder>"
else
    REST=$(efibootmgr | sed -n 's/^BootOrder: //p' | tr ',' '\n' | grep -v "^${UB}$" | paste -sd, || true)
    efibootmgr -q -o "${UB}${REST:+,$REST}"
    echo "  BootOrder now: $(efibootmgr | sed -n 's/^BootOrder: //p')"
    echo
    echo "== RESULT =="
    efibootmgr -v | grep -E '^(BootOrder|BootCurrent|Boot[0-9A-F]{4})'
fi
