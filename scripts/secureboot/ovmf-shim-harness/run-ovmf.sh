#!/usr/bin/env bash
# Boot an ESP image under QEMU + OVMF (secboot build) + SMM + swtpm.
set -euo pipefail

usage() {
    cat <<USAGE
usage: run-ovmf.sh --esp ESP.img --vars VARS.fd --log FILE [--timeout SEC] [--no-tpm]
       run-ovmf.sh --make-esp ESP.img --populate DIR [--size-mb 128]

  --esp FILE        raw ESP disk image to boot (GPT with an EFI System partition)
  --vars FILE       varstore from build-varstore.sh (copied; original is kept)
  --log FILE        serial console output goes here
  --timeout SEC     kill QEMU after SEC seconds (default 150)
  --no-tpm          skip swtpm (shim measures to the TPM; keep it ON to mirror metal)
  --make-esp IMG --populate DIR
                    build IMG from DIR (copied into the FAT ESP; DIR holds EFI/...
                    e.g. EFI/BOOT/BOOTX64.EFI = shimx64.efi, grubx64.efi,
                    mmx64.efi, and your signed xen.efi/xen.cfg). Needs
                    sgdisk, mkfs.vfat, mcopy (mtools); no root.
Env: OVMF_CODE (default /usr/share/OVMF/OVMF_CODE_4M.secboot.fd).
The CODE image MUST be the .secboot build, or SMM-protected variables and
Secure Boot enforcement are not real.
Exit status is QEMU's; READ THE LOG, a timeout is the normal way a boot ends.
USAGE
}

ESP='' VARS='' LOG='' TMO=150 TPM=1 MK='' POP='' SIZE=128
CODE=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.secboot.fd}
while (($#)); do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --esp) ESP=${2:?}; shift 2 ;;
        --vars) VARS=${2:?}; shift 2 ;;
        --log) LOG=${2:?}; shift 2 ;;
        --timeout) TMO=${2:?}; shift 2 ;;
        --no-tpm) TPM=0; shift ;;
        --make-esp) MK=${2:?}; shift 2 ;;
        --populate) POP=${2:?}; shift 2 ;;
        --size-mb) SIZE=${2:?}; shift 2 ;;
        *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ -n $MK ]]; then
    [[ -d $POP ]] || { echo "--populate DIR required and must exist" >&2; exit 1; }
    for t in sgdisk mkfs.vfat mcopy; do command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 1; }; done
    [[ ! -e $MK ]] || { echo "REFUSING: $MK exists" >&2; exit 1; }
    truncate -s "${SIZE}M" "$MK"
    sgdisk -n 1:2048:0 -t 1:ef00 "$MK" >/dev/null
    off=$((2048*512)); len=$(( (SIZE*1024*1024 - off - 33*512) / 512 ))
    # FAT filesystem inside partition 1 via mtools offset syntax.
    mkfs.vfat --offset 2048 "$MK" $((len/2)) >/dev/null
    MTOOLS_SKIP_CHECK=1 mcopy -s -i "$MK@@$off" "$POP"/* ::/
    echo "built $MK from $POP"; exit 0
fi

[[ -n $ESP && -n $VARS && -n $LOG ]] || { usage >&2; exit 2; }
[[ -r $ESP && -r $VARS && -r $CODE ]] || { echo "ESP, vars, or OVMF code not readable ($CODE)" >&2; exit 1; }
command -v qemu-system-x86_64 >/dev/null || { echo "missing tool: qemu-system-x86_64" >&2; exit 1; }

D=$(mktemp -d); trap 'rm -rf "$D"; [[ -n ${SWTPM_PID:-} ]] && kill "$SWTPM_PID" 2>/dev/null || true' EXIT
cp "$VARS" "$D/vars.fd"
tpmargs=()
if ((TPM)); then
    command -v swtpm >/dev/null || { echo "missing tool: swtpm (or --no-tpm)" >&2; exit 1; }
    swtpm socket --tpm2 --tpmstate dir="$D" --ctrl type=unixio,path="$D/sock" \
        --flags startup-clear --daemon --pid file="$D/pid"
    sleep 1; SWTPM_PID=$(cat "$D/pid")
    tpmargs=(-chardev "socket,id=chrtpm,path=$D/sock" -tpmdev "emulator,id=tpm0,chardev=chrtpm" -device "tpm-tis,tpmdev=tpm0")
fi
accel=tcg; [[ -r /dev/kvm ]] && accel=kvm
cpu=max; [[ $accel == kvm ]] && cpu=host

# Newer OVMF has the memory attribute protocol; shim then maps Xen's code
# read-only and Xen 4.20 page-faults on its own page tables. The Dell boots the
# same pair, so it has no such protocol: switch it off here as well.
rc=0
timeout "$TMO" qemu-system-x86_64 \
  -machine "q35,smm=on,accel=$accel" -cpu "$cpu" -m 2048 \
  -global driver=cfi.pflash01,property=secure,value=on \
  -drive if=pflash,format=raw,unit=0,readonly=on,file="$CODE" \
  -drive if=pflash,format=raw,unit=1,file="$D/vars.fd" \
  -drive file="$ESP",format=raw,if=virtio \
  -fw_cfg name=opt/org.tianocore/UninstallMemAttrProtocol,string=y \
  "${tpmargs[@]}" -nographic -no-reboot -serial mon:stdio > "$LOG" 2>&1 || rc=$?
echo "qemu rc=$rc" >> "$LOG"
echo "log: $LOG (qemu rc=$rc; 124 = timeout, normal when a boot reaches a prompt)"
