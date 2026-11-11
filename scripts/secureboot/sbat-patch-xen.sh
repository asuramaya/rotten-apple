#!/usr/bin/env bash
# Add an .sbat section to a Xen EFI image so shim will accept it, and keep
# its .reloc section loaded so Xen can still relocate itself under shim.
#
# Shim requires exactly one .sbat section, no relocations in it,
# SizeOfRawData >= VirtualSize, Characteristics 0x40000040 (initialized
# data, readable), and a CSV with 6 columns per line.
# The section's address is DERIVED from the PE headers: the end of the last
# loaded section (LOAD/ALLOC; the non-loaded .debug_* VMAs are ignored),
# rounded up to SectionAlignment. The result is verified afterwards.
set -euo pipefail

usage() {
    cat <<USAGE
usage: sbat-patch-xen.sh <in.efi> <out.efi> [--csv FILE] [--dry-run]

  <in.efi>     unsigned Xen EFI image (e.g. /boot/xen-4.20-amd64.efi)
  <out.efi>    patched copy (input is never modified)
  --csv FILE   SBAT CSV to embed. Default: xen-sbat.csv.in beside this
               script, with @XEN_VERSION@ replaced by the version found in
               the input's strings.
  --dry-run    derive and print the address; write nothing
Patch BEFORE signing: signing covers the section, patching invalidates a
signature.
USAGE
}

IN='' OUT='' CSV='' DRY=0
while (($#)); do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --csv) CSV=${2:?--csv needs a file}; shift 2 ;;
        --dry-run) DRY=1; shift ;;
        -*) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
        *) if [[ -z $IN ]]; then IN=$1; elif [[ -z $OUT ]]; then OUT=$1
           else echo "too many arguments" >&2; exit 2; fi; shift ;;
    esac
done
[[ -n $IN && -n $OUT ]] || { usage >&2; exit 2; }
[[ -r $IN ]] || { echo "input not readable: $IN" >&2; exit 1; }
[[ $IN != "$OUT" ]] || { echo "REFUSING: output must differ from input" >&2; exit 1; }
for t in objdump objcopy strings; do
    command -v "$t" >/dev/null || { echo "missing tool: $t (binutils)" >&2; exit 1; }
done

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT

if objdump -h "$IN" | awk '$2==".sbat"{f=1} END{exit !f}'; then
    echo "REFUSING: $IN already has an .sbat section (shim wants exactly one)" >&2; exit 1
fi

if [[ -z $CSV ]]; then
    VER=$(strings -a "$IN" | grep -Eo '^[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
    [[ -n $VER ]] || { echo "REFUSING: no Xen version found in $IN; pass --csv" >&2; exit 1; }
    [[ -r $HERE/xen-sbat.csv.in ]] || { echo "missing template $HERE/xen-sbat.csv.in" >&2; exit 1; }
    sed "s/@XEN_VERSION@/$VER/g" "$HERE/xen-sbat.csv.in" > "$TMPD/sbat.csv"
    CSV=$TMPD/sbat.csv
    echo "xen version from image: $VER"
else
    [[ -r $CSV ]] || { echo "csv not readable: $CSV" >&2; exit 1; }
fi
# 6 columns per non-empty line (5 commas; the URL must not contain commas).
awk -F, 'NF && NF!=6 {bad=1} END{exit bad}' "$CSV" || {
    echo "REFUSING: every line of $CSV must have exactly 6 comma-separated columns" >&2; exit 1; }

hdr=$(objdump -p "$IN")
IMGBASE=$(awk '$1=="ImageBase"{print $2}' <<<"$hdr")
SECALIGN=$(awk '$1=="SectionAlignment"{print $2}' <<<"$hdr")
SIZEIMG=$(awk '$1=="SizeOfImage"{print $2}' <<<"$hdr")
[[ -n $IMGBASE && -n $SECALIGN && -n $SIZEIMG ]] || { echo "not a PE image: $IN" >&2; exit 1; }
IMGBASE=$((16#$IMGBASE)); SECALIGN=$((16#$SECALIGN)); SIZEIMG=$((16#$SIZEIMG))

# Highest end RVA over sections that are LOADed or ALLOCated.
# objdump -h prints two lines per section: "Idx Name Size VMA ..." then flags.
END_RVA=0
while read -r _ size vma flags; do
    [[ $flags == *LOAD* || $flags == *ALLOC* ]] || continue
    e=$(( 16#$vma - IMGBASE + 16#$size ))
    ((e > END_RVA)) && END_RVA=$e
done < <(objdump -h "$IN" | awk '/^ +[0-9]+ /{n=$2;s=$3;v=$4;getline;sub(/^ +/,"");print n,s,v,$0}')
((END_RVA > 0)) || { echo "could not derive section layout" >&2; exit 1; }

SBAT_RVA=$(( (END_RVA + SECALIGN - 1) / SECALIGN * SECALIGN ))
CSV_SIZE=$(stat -c%s "$CSV")
SBAT_VMA=$(( IMGBASE + SBAT_RVA ))
printf 'ImageBase 0x%x  SectionAlignment 0x%x  SizeOfImage 0x%x\n' "$IMGBASE" "$SECALIGN" "$SIZEIMG"
printf 'last loaded section ends at RVA 0x%x -> .sbat at RVA 0x%x (VMA 0x%x), %d bytes\n' \
    "$END_RVA" "$SBAT_RVA" "$SBAT_VMA" "$CSV_SIZE"
((SBAT_RVA + CSV_SIZE <= SIZEIMG)) || {
    echo "REFUSING: .sbat would fall outside SizeOfImage (0x$(printf %x "$SIZEIMG"))" >&2; exit 1; }
((DRY)) && { echo "dry run: nothing written"; exit 0; }

objcopy --add-section .sbat="$CSV" \
        --set-section-flags .sbat=contents,readonly,data \
        --change-section-address .sbat="$(printf '0x%x' "$SBAT_VMA")" \
        "$IN" "$OUT"

# shim never memcpy's a DISCARDABLE section (pe.c: ".reloc ... often marked
# discardable, so we don't want to memcpy it"), but Xen reads its own .reloc
# at runtime to relocate itself. Loaded by shim, Xen finds zeroes there and
# stops with "Unsupported relocation type" -- before it even reads its config.
# Clearing the flag is the fix proposed upstream (xen-devel, July 2025,
# "fix xen.efi boot crash from some bootloaders"). Firmware's own loader
# copies the section either way, which is why chainloading from GRUB worked.
if command -v python3 >/dev/null; then
    python3 -I - "$OUT" <<'PY'
import struct, sys
p = sys.argv[1]; b = bytearray(open(p, 'rb').read())
pe = struct.unpack_from('<I', b, 0x3c)[0]
n = struct.unpack_from('<H', b, pe + 6)[0]; opt = struct.unpack_from('<H', b, pe + 20)[0]
for i in range(n):
    o = pe + 24 + opt + 40 * i
    if bytes(b[o:o + 8]) == b'.reloc\0\0':
        ch = struct.unpack_from('<I', b, o + 36)[0]
        struct.pack_into('<I', b, o + 36, ch & ~0x02000000)
        print(f"  .reloc characteristics 0x{ch:08x} -> 0x{ch & ~0x02000000:08x} (not discardable)")
open(p, 'wb').write(b)
PY
else
    echo "REFUSING: python3 needed to clear .reloc's DISCARDABLE flag" >&2; rm -f "$OUT"; exit 1
fi

echo "== verify =="
fail=0
objdump -h "$OUT" | awk '$2==".reloc"{f=1} END{exit !f}' || {
    echo "FAIL: no .reloc section" >&2; fail=1; }
n=$(objdump -h "$OUT" | awk '$2==".sbat"' | wc -l)
[[ $n -eq 1 ]] || { echo "FAIL: $n .sbat sections, want 1" >&2; fail=1; }
line=$(objdump -h "$OUT" | awk '/^ +[0-9]+ +\.sbat /{n=$2;s=$3;v=$4;getline;print s,v,$0}')
read -r vsize vvma vflags <<<"$line"
if [[ -z $vsize ]]; then echo "FAIL: .sbat not found in output" >&2; fail=1; else
    [[ $((16#$vvma)) -eq $SBAT_VMA ]] || { echo "FAIL: .sbat landed at 0x$vvma" >&2; fail=1; }
    ((16#$vsize >= CSV_SIZE)) || { echo "FAIL: .sbat size 0x$vsize < csv $CSV_SIZE" >&2; fail=1; }
    for f in CONTENTS READONLY DATA; do
        [[ $vflags == *$f* ]] || { echo "FAIL: .sbat flags lack $f ($vflags)" >&2; fail=1; }
    done
    nsize=$(objdump -p "$OUT" | awk '$1=="SizeOfImage"{print $2}')
    ((16#$vvma - IMGBASE + 16#$vsize <= 16#$nsize)) || { echo "FAIL: .sbat outside SizeOfImage 0x$nsize" >&2; fail=1; }
fi
objcopy -O binary --only-section=.sbat "$OUT" "$TMPD/rt.csv"
head -c "$CSV_SIZE" "$TMPD/rt.csv" | cmp -s - "$CSV" || { echo "FAIL: .sbat contents differ from CSV" >&2; fail=1; }
if ((fail)); then rm -f "$OUT" 2>/dev/null || true; echo "patched image removed" >&2; exit 1; fi
echo "  .sbat present once, 0x$vsize bytes at 0x$vvma, flags: $vflags, inside SizeOfImage"
echo "wrote $OUT -- now sign it (sign-xen-efi.sh)"
