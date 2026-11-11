# Secure Boot for rotten-apple

Operator runbook. Tools live in `scripts/secureboot/`. Each takes `--help`.

## The chain

    firmware --db--> shimx64.efi --MokList--> Xen (named grubx64.efi) --shim_lock--> dom0 vmlinuz

- Firmware trusts only `db`. The distro shim is in `db` (Microsoft-signed).
- Your signing cert is NOT in `db`. It goes in shim's MokList.
- shim loads its second stage by the compiled-in name `grubx64.efi`. That file
  is the signed Xen image.
- This Xen links `EFI_SHIM_LOCK_PROTOCOL` and calls it to verify the dom0
  kernel. shim must stay resident.

## Why firmware -> xen.efi directly cannot work

1. Firmware checks `db`; your cert is not there, so it refuses the image.
2. Even if it loaded, Xen asks shim_lock to verify vmlinuz. Without shim there
   is no shim_lock; Xen refuses to boot the kernel under Secure Boot.

Always boot through `EFI\xen\shimx64.efi`.

## SBAT requirements

shim refuses images without valid SBAT metadata. The image needs exactly one
`.sbat` section, no relocations in it, SizeOfRawData >= VirtualSize,
characteristics 0x40000040, CSV with 6 columns per line.
`sbat-patch-xen.sh` derives the section address from the PE headers and
verifies the result. Patch BEFORE signing.

## The .reloc rule

shim never copies a DISCARDABLE section into memory, and the distro Xen marks
`.reloc` discardable. Xen relocates itself at startup from its in-memory
`.reloc`; under shim it finds zeroes and stops with
`Unsupported relocation type`, before it reads any config. Firmware's own
loader (the GRUB chainload path) copies the section anyway, which is why
GRUB -> Xen works while the shim entry does not.
`sbat-patch-xen.sh` clears the flag (the fix proposed upstream on xen-devel,
July 2025). Reproduced and fixed under OVMF Secure Boot, 2026-11-11: the
unpatched image stops at the relocation error; the patched one reads
`grubx64.cfg` and loads vmlinuz and the initrd through shim_lock.

## Recovery entry options

shim takes the first token of its load options as the loader to run, so the
recovery entry's options are `grubx64.efi xen recovery` plus a UCS-2 NUL.
shim loads `grubx64.efi` and passes `xen recovery`; Xen skips `xen` as its
own name and boots the `recovery` section. A bare `recovery` silently boots
the default section. `shim-chain.sh` writes the right bytes.

## Procedure

1. Enroll the cert (operator action, needs a reboot into MokManager):

        mokutil --import my-sb.crt      # set a one-time password, reboot, enroll

   Confirm: `mokutil --list-enrolled`. Do not turn on shim verbose.
2. Patch SBAT:

        scripts/secureboot/sbat-patch-xen.sh /boot/xen-4.20-amd64.efi xen-sbat.efi
3. Sign (no sudo; touch the key when it blinks):

        scripts/secureboot/sign-xen-efi.sh xen-sbat.efi xen-signed.efi --cert my-sb.crt
4. Install (order matters: sign, then install):

        sudo scripts/secureboot/install-xen-signed.sh xen-signed.efi --cert my-sb.crt --dry-run
        sudo scripts/secureboot/install-xen-signed.sh xen-signed.efi --cert my-sb.crt
5. Lay down the shim chain and boot entries (once per machine, after the
   install):

        sudo scripts/secureboot/shim-chain.sh --dry-run
        sudo scripts/secureboot/shim-chain.sh

`shim-chain.sh` keeps the distro entry first in BootOrder and refuses if it
cannot find that entry. The other scripts never touch `EFI/<distro>`,
`EFI/BOOT` or BootOrder.

YubiKey signing: slot 9C requires a PIN on every use; the script stores it in
a 0600 temp file for libp11 and shreds it on exit. See comments in the script.
Override library paths with `RA_PKCS11_ENGINE` / `RA_YKCS11_MODULE`.

## The grubx64.cfg rule

Xen derives its config file name from its own image name
(`xen/common/efi/boot.c`, no fallback to `xen.cfg`). shim loads Xen as
`grubx64.efi`, so Xen reads `EFI/xen/grubx64.cfg`. `install-xen-signed.sh`
copies `EFI/xen/xen.cfg` to `EFI/xen/grubx64.cfg`. After editing `xen.cfg`,
re-run the installer (or copy by hand). Missing grubx64.cfg = Xen boots
without its config.

## Never leave SHIM_VERBOSE on

On the Dell Precision 5770, shim's verbose output hangs the firmware, and
every later shim boot (even the distro's) stops on the verbose dump. Do not
run `mokutil --set-verbosity true` on metal. If it was set, turn it off with
`mokutil --set-verbosity false` from a distro boot. Debug shim in
`scripts/secureboot/ovmf-shim-harness/` instead.

## Recovery

1. Boot menu (firmware key at power-on): pick the distro entry (`Ubuntu`). It
   is untouched and first in BootOrder.
2. From the distro: re-run steps above, or delete the Xen entries with
   `efibootmgr -b NNNN -B`.
3. Last resort: disable Secure Boot in firmware setup, boot, fix, re-enable.
   Re-enabling can require re-enrolling keys; the MokList survives.
