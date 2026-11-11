#!/usr/bin/env bash
# Build an OVMF varstore that mirrors a Secure-Boot-ON machine with a MOK
# cert enrolled, using virt-firmware's virt-fw-vars.
set -euo pipefail

usage() {
    cat <<USAGE
usage: build-varstore.sh --out VARS.fd [--mok CERT]... [--sbat-level FILE]
                         [--shim-verbose] [--no-secure-boot] [--base VARS.fd]

  --out FILE        varstore to write (required)
  --mok CERT        cert to inject into MokList (PEM or DER); repeatable
  --sbat-level FILE contents for the SbatLevel variable (e.g. the 46-byte
                    value read from the real machine)
  --shim-verbose    set SHIM_VERBOSE (default OFF; the Dell hang reproduces
                    here only as a console flood, see README)
  --no-secure-boot  leave Secure Boot OFF. DO NOT use to test Secure Boot
                    links: it proves nothing about them. For control runs only.
  --base FILE       template vars (default /usr/share/OVMF/OVMF_VARS_4M.ms.fd,
                    which carries the Microsoft PK/KEK/db)
Env: VIRT_FW_VARS overrides the virt-fw-vars binary.
Shim's MokList owner GUID is 605dab50-e046-4300-abb6-3dd810dd8b23.
Install virt-firmware with: pip install virt-firmware  (in a venv)
USAGE
}

OUT='' SBATLEVEL='' VERBOSE=0 SB=1 BASE=/usr/share/OVMF/OVMF_VARS_4M.ms.fd MOKS=()
VFV=${VIRT_FW_VARS:-virt-fw-vars}
SHIM_GUID=605dab50-e046-4300-abb6-3dd810dd8b23
while (($#)); do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --out) OUT=${2:?}; shift 2 ;;
        --mok) MOKS+=("${2:?}"); shift 2 ;;
        --sbat-level) SBATLEVEL=${2:?}; shift 2 ;;
        --shim-verbose) VERBOSE=1; shift ;;
        --no-secure-boot) SB=0; shift ;;
        --base) BASE=${2:?}; shift 2 ;;
        *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done
[[ -n $OUT ]] || { usage >&2; exit 2; }
command -v "$VFV" >/dev/null || { echo "missing $VFV (pip install virt-firmware)" >&2; exit 1; }
[[ -r $BASE ]] || { echo "base varstore not readable: $BASE" >&2; exit 1; }
for c in "${MOKS[@]}"; do [[ -r $c ]] || { echo "cert not readable: $c" >&2; exit 1; }; done
[[ -z $SBATLEVEL || -r $SBATLEVEL ]] || { echo "sbat-level file not readable: $SBATLEVEL" >&2; exit 1; }

args=(--input "$BASE" --output "$OUT")
((SB)) && args+=(--secure-boot)
for c in "${MOKS[@]}"; do args+=(--add-mok "$SHIM_GUID" "$c"); done
[[ -z $SBATLEVEL ]] || args+=(--set-sbat-level "$SBATLEVEL")
((VERBOSE)) && args+=(--set-shim-verbose)
"$VFV" "${args[@]}"
((SB)) || echo "WARNING: Secure Boot is OFF in $OUT — results prove nothing about Secure Boot links" >&2
echo "wrote $OUT"
"$VFV" --input "$OUT" --print | grep -E 'SecureBoot|SbatLevel|MokList|SHIM_VERBOSE' || true
