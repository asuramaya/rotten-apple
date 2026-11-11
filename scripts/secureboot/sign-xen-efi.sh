#!/usr/bin/env bash
# Sign a Xen EFI binary with the YubiKey PIV key in slot 9C.
#
# WHY THIS SCRIPT EXISTS, rather than a one-liner:
# slot 9C is "PIN required for use: ALWAYS" (CKA_ALWAYS_AUTHENTICATE). PKCS#11
# then demands a SECOND login — C_Login(CKU_CONTEXT_SPECIFIC) — after
# C_SignInit and before the signature. libp11 can do that, but only from a
# STORED pin; a PIN typed at libp11's interactive prompt is used for the first
# login and then gone, so the second one fails with
#     ERR_CKR_error:User not logged in:p11_rsa.c:153
# which reads like a bad PIN and is not one (the retry counter never moves —
# the first login SUCCEEDED). So the pin must reach libp11 via the URI.
#
# pin-source (a file) is preferred over pin-value (argv) because argv is
# visible to `ps` for this user; the file is 0600, in a private dir, and
# shredded on exit including on failure or Ctrl-C. pin-value is the automatic
# fallback if this libp11 rejects the pin-source syntax.
#
# Run WITHOUT sudo. Touch the key when it blinks — the PIN gets past login,
# the touch authorises the signature itself.
set -euo pipefail

usage() {
    cat <<USAGE
usage: sign-xen-efi.sh <in.efi> <out.efi> --cert CERT [--key-id %02] [--engine-cnf FILE]

  <in.efi>          SBAT-patched Xen image (see sbat-patch-xen.sh)
  <out.efi>         signed output
  --cert CERT       PEM signing certificate (public half of the key on the token)
  --key-id ID       PKCS#11 object id (default %02 = PIV slot 9C under ykcs11;
                    env KEYID also works)
  --engine-cnf FILE OpenSSL config binding the pkcs11 engine to libykcs11
                    (default: pkcs11-ykcs11.cnf beside this script)

Env overrides for the engine/module paths written into the default cnf
(Debian/Ubuntu amd64 multiarch defaults otherwise):
  RA_PKCS11_ENGINE   path to the libp11 engine, pkcs11.so
  RA_YKCS11_MODULE   path to libykcs11.so
Prompts for the PIV PIN. Run without sudo. Touch the key when it blinks.
USAGE
}

IN='' OUT='' CERT=${CERT:-} KEYID=${KEYID:-%02}
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CFG=$HERE/pkcs11-ykcs11.cnf
while (($#)); do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --cert) CERT=${2:?--cert needs a file}; shift 2 ;;
        --key-id) KEYID=${2:?--key-id needs a value}; shift 2 ;;
        --engine-cnf) CFG=${2:?--engine-cnf needs a file}; shift 2 ;;
        -*) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
        *) if [[ -z $IN ]]; then IN=$1; elif [[ -z $OUT ]]; then OUT=$1
           else echo "too many arguments" >&2; exit 2; fi; shift ;;
    esac
done
[[ -n $IN && -n $OUT ]] || { usage >&2; exit 2; }
[[ -n $CERT ]] || { echo "REFUSING: --cert is required" >&2; exit 2; }

[[ -r $IN   ]] || { echo "input not readable: $IN" >&2; exit 1; }
[[ -r $CERT ]] || { echo "cert not readable: $CERT" >&2; exit 1; }
[[ -r $CFG  ]] || { echo "openssl cfg not readable: $CFG" >&2; exit 1; }
[[ $IN != "$OUT" ]] || { echo "REFUSING: output must differ from input" >&2; exit 1; }
for t in sbsign sbverify objcopy; do
    command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 1; }
done
if [[ $EUID -eq 0 ]]; then
    echo "REFUSING: do not run as root (the token session and PIN file belong to your user)" >&2; exit 1
fi
objcopy -O binary --only-section=.sbat "$IN" /dev/stdout 2>/dev/null | grep -q '^sbat,1,' || {
    echo "REFUSING: $IN has no .sbat section; run sbat-patch-xen.sh first" >&2; exit 1; }

# Private scratch for the pin file. TMPDIR may be shared; make our own.
umask 077
PD=$(mktemp -d) ; chmod 700 "$PD"
PF="$PD/pin"
cleanup() { if command -v shred >/dev/null; then shred -u "$PF" 2>/dev/null || rm -f "$PF"; else rm -f "$PF"; fi; rm -rf "$PD"; }
trap cleanup EXIT INT TERM

# Apply env overrides for engine/module paths to a private copy of the cnf.
if [[ -n ${RA_PKCS11_ENGINE:-} || -n ${RA_YKCS11_MODULE:-} ]]; then
    sed -e "s|^dynamic_path *=.*|dynamic_path = ${RA_PKCS11_ENGINE:-/usr/lib/x86_64-linux-gnu/engines-3/pkcs11.so}|" \
        -e "s|^MODULE_PATH *=.*|MODULE_PATH  = ${RA_YKCS11_MODULE:-/usr/lib/x86_64-linux-gnu/libykcs11.so}|" \
        "$CFG" > "$PD/engine.cnf"
    CFG=$PD/engine.cnf
fi

read -rsp "PIV PIN for YubiKey slot 9C: " PIN; echo
printf '%s' "$PIN" > "$PF"

echo
echo "signing $(basename "$IN") -> $(basename "$OUT")"
echo "  cert: $(basename "$CERT")"
echo "  TOUCH THE KEY WHEN IT BLINKS"
echo

rc=0
OPENSSL_CONF=$CFG sbsign --engine pkcs11 \
  --key "pkcs11:id=$KEYID;type=private;pin-source=$PF" \
  --cert "$CERT" --output "$OUT" "$IN" 2>"$PD/err" || rc=$?

if [[ $rc -ne 0 ]] && grep -q "pin-source" "$PD/err"; then
    echo "  (this libp11 rejected pin-source; retrying with pin-value)" >&2
    rc=0
    OPENSSL_CONF=$CFG sbsign --engine pkcs11 \
      --key "pkcs11:id=$KEYID;type=private;pin-value=$PIN" \
      --cert "$CERT" --output "$OUT" "$IN" 2>"$PD/err" || rc=$?
fi
unset PIN

# "gaps between PE/COFF sections" is normal for every Xen binary, patched or
# not — it is about the debug sections, not about our change. Show everything
# else verbatim.
grep -v "gaps between PE/COFF sections" "$PD/err" >&2 || true

if [[ $rc -ne 0 ]]; then
    echo >&2
    echo "SIGNING FAILED (rc=$rc). The PIN retry counter tells you which kind:" >&2
    ykman piv info 2>/dev/null | grep -E "PIN tries" >&2 || true
    echo "  unchanged at 5/5 -> plumbing, not your PIN" >&2
    echo "  decremented      -> the PIN itself was wrong" >&2
    exit "$rc"
fi

echo "=== signed. verifying against the cert that signed it ==="
sbverify --cert "$CERT" "$OUT" 2>&1 | grep -v "gaps between" || true
echo
echo "=== .sbat survived signing? ==="
objcopy -O binary --only-section=.sbat "$OUT" /dev/stdout 2>/dev/null | head -c 400
echo
echo "=== sizes ==="
printf '  in  %10s  %s\n' "$(stat -c%s "$IN")"  "$(basename "$IN")"
printf '  out %10s  %s\n' "$(stat -c%s "$OUT")" "$(basename "$OUT")"
