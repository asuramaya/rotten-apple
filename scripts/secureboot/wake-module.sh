#!/usr/bin/env bash
# Build the small kernel module that lets dom0 wake from sleep (kmod/xen-wake),
# and sign it with the key that also signs Xen: with Secure Boot on, dom0's
# kernel takes no other. The next lift puts it into dom0. It fits one kernel
# only, so do this again for a new one; without it the laptop stays awake.
#
# Usage: scripts/secureboot/wake-module.sh --cert CERT [--key-id %02] [--kver VER]
#            asks for the PIV PIN and a touch, then for sudo to install it
#        ... --key FILE --cert CERT    a key in a file (tests)
#        ... --unsigned                for computers without Secure Boot
#        ... --out FILE                write it there, install nothing
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd); SRC=$HERE/../../kmod/xen-wake
CERT='' KEY='' KEYID=%02 KVER=$(uname -r) OUT='' SIGN=1
die() { echo "wake-module: $*" >&2; exit 1; }
while (($#)); do case $1 in
    --cert) CERT=${2:?}; shift 2 ;;
    --key) KEY=${2:?}; shift 2 ;;
    --key-id) KEYID=${2:?}; shift 2 ;;
    --kver) KVER=${2:?}; shift 2 ;;
    --out) OUT=$(realpath -m "${2:?}"); shift 2 ;;
    --unsigned) SIGN=0; shift ;;
    -h|--help) sed -n '2,/^set /{/^set /d;s/^# \{0,1\}//;p}' "$0"; exit ;;
    *) die "unknown argument $1" ;;
esac; done
[[ $EUID -ne 0 ]] || die "not as root: the key's session belongs to your user"
[[ $SIGN -eq 0 || -r $CERT ]] || die "needs --cert CERT (or --unsigned)"
H=/usr/src/linux-headers-$KVER; [[ -d $H ]] || die "no $H (apt install linux-headers-$KVER)"
umask 077; D=$(mktemp -d); trap 'shred -u "$D/pin" 2>/dev/null || true; rm -rf "$D"' EXIT
cp "$SRC"/{ra_xen_wake.c,Kbuild} "$D"
make -s -C "$H" M="$D" modules > "$D/log" 2>&1 || { cat "$D/log" >&2; die "it does not build"; }
# Before signing: the signature is at the end, and stripping would drop it.
strip --strip-debug "$D/ra_xen_wake.ko"
if [[ $SIGN -eq 1 ]]; then
    # The kernel's own sign-file cannot ask the YubiKey; OpenSSL can, and
    # sign-file then only attaches the result.
    how=(-inkey "$KEY")
    if [[ -z $KEY ]]; then
        read -rsp "PIV PIN for YubiKey slot 9C: " PIN; echo; printf %s "$PIN" > "$D/pin"; unset PIN
        echo "TOUCH THE KEY WHEN IT BLINKS"
        export OPENSSL_CONF=$HERE/pkcs11-ykcs11.cnf
        how=(-engine pkcs11 -keyform engine -inkey "pkcs11:id=$KEYID;type=private;pin-source=$D/pin")
    fi
    openssl cms -sign -binary -noattr -nocerts -nosmimecap -md sha512 -outform DER \
        -signer "$CERT" "${how[@]}" -in "$D/ra_xen_wake.ko" -out "$D/sig" || die "signing failed; nothing was installed"
    unset OPENSSL_CONF
    openssl cms -verify -binary -inform DER -in "$D/sig" -content "$D/ra_xen_wake.ko" -certfile "$CERT" -noverify -out /dev/null 2> "$D/log" || { cat "$D/log" >&2; die "the signature does not match $CERT"; }
    "$H/scripts/sign-file" -s "$D/sig" sha512 "$CERT" "$D/ra_xen_wake.ko" "$D/signed.ko"
    mv "$D/signed.ko" "$D/ra_xen_wake.ko"
fi
if [[ -n $OUT ]]; then install -m 644 "$D/ra_xen_wake.ko" "$OUT"; echo "wrote $OUT"; exit; fi
to=/var/lib/rotten-apple/kmod/$KVER
umask 022; sudo install -D -m 644 "$D/ra_xen_wake.ko" "$to/ra_xen_wake.ko"
echo "installed $to/ra_xen_wake.ko; the next lift puts it into dom0"
