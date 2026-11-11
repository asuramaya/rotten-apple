# OVMF shim harness

Boots an ESP image under QEMU + OVMF (secboot build, SMM) + swtpm against a
varstore that mirrors the real machine: Microsoft keys, Secure Boot ON, your
cert in shim's MokList, optional `SHIM_VERBOSE`.

## Why it exists

On the Dell Precision 5770, shim's verbose output hangs the firmware: the
screen stops at `fill_esl`, never advances, and even a distro boot dies.
Reproduced here, the same chain runs to GRUB with 600+ console lines, so shim,
MOK, SBAT, keys and ESP were fine and the stall was in the firmware's
console. Debugging shim on metal is therefore unsafe: a diagnostic boot can
brick the boot path. This harness is the only safe place to do it.

## The lesson that cost a day

A harness run with Secure Boot OFF proves nothing about Secure Boot links.
shim_lock, MokList lookups and SBAT checks are only exercised when the
varstore has `SecureBoot=1`. `build-varstore.sh` turns Secure Boot on by
default; `--no-secure-boot` exists only for control arms. Check the printed
`SecureBoot` line in its output, and the shim log, before believing a pass.

## Use

    pip install virt-firmware          # in a venv; provides virt-fw-vars
    ./build-varstore.sh --out vars.fd --mok my-sb.crt --sbat-level sbatlevel.txt
    ./build-varstore.sh --out vars-v.fd --mok my-sb.crt --shim-verbose   # verbose arm

    mkdir -p esp/EFI/BOOT
    cp /boot/efi/EFI/ubuntu/{shimx64.efi,mmx64.efi,grubx64.efi} esp/EFI/BOOT/   # or your Xen chain
    cp esp/EFI/BOOT/shimx64.efi esp/EFI/BOOT/BOOTX64.EFI
    ./run-ovmf.sh --make-esp esp.img --populate esp
    ./run-ovmf.sh --esp esp.img --vars vars.fd --log out.log

- `--mok` is repeatable; certs are injected with owner GUID
  605dab50-e046-4300-abb6-3dd810dd8b23 (shim's).
- Control arm: same ESP, same certs, no `--shim-verbose`. Diff the logs.
- Success for a Xen chain: the log shows shim verifying grubx64.efi (Xen) via
  MokList and Xen starting. A GRUB prompt means the Ubuntu chain was used.
- Needs: qemu-system-x86_64, ovmf (`/usr/share/OVMF/OVMF_CODE_4M.secboot.fd`),
  swtpm, virt-fw-vars; for `--make-esp`: sgdisk, mkfs.vfat, mtools.
- Never put private keys in the ESP image or the varstore; only public certs.
