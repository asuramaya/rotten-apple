#!/bin/sh
# The guest-side half of E1 (Ra XXXII, msg 1168) — pokes a single x86
# legacy conf1 PCI config-space cycle from RING 3, via /dev/port, against
# an ALREADY-RUNNING guest. This sidesteps the boot-time race entirely:
# Linux's own kernel-side PCI probe runs once at boot and never again, so
# a dom0-side probe that isn't registered yet when that ONE pass happens
# would see nothing — not because Xen fails to route, but because there
# was nothing left to route by the time we were listening. A userspace
# process opening /dev/port generates the SAME PIO instructions (trapped
# by Xen exactly like the kernel's), on demand, whenever the dom0 probe
# is already up and watching.
#
# Run this from INSIDE the guest, as root (root:root 0660 is /dev/port's
# usual mode), while `rotten-apple-devmodel-probe --domid N` is already
# running in dom0 against this guest and watching /var/lib/rotten-apple/
# log/devmodel.log.
#
# Usage: guest-poke-conf1.sh [BUS] [DEVICE] [FUNCTION] [REGISTER]
#   Defaults to bus 0, device 0, function 0, register 0 — the first
#   possible conf1 read, present or not; a response (even "no device
#   here") is a working round trip.
#
# NOTE ON WIRE SHAPE (see crates/devmodel/src/ioreq.rs's module doc):
# /dev/port's read_port/write_port do byte-granular hardware access
# REGARDLESS of the transfer size requested — a 4-byte dd write here
# becomes 4 separate 1-byte port writes at 0xCF8/0xCF9/0xCFA/0xCFB, not
# one dword outl(). The dom0 probe already accounts for this (its
# CONFIG_ADDRESS latch is byte-lane aware); this script does not need to
# do anything differently to compensate — it exists so a human running
# this end to end understands why devmodel.log will show 4 small writes
# instead of 1, and that this is expected, not a sign of anything wrong.

set -eu

bus=${1:-0}
device=${2:-0}
function=${3:-0}
register=${4:-0}

# The x86 conf1 CONFIG_ADDRESS layout (enable=bit31, bus=bits23-16,
# device=bits15-11, function=bits10-8, register=bits7-2, dword-aligned —
# same layout crates/devmodel/src/ioreq.rs::decode_conf1_config_address
# parses on the dom0 side, so the two ends agree on the wire format
# without needing to share code across the guest/dom0 boundary).
addr=$(( (1 << 31) | ((bus & 0xFF) << 16) | ((device & 0x1F) << 11) | ((function & 0x7) << 8) | (register & 0xFC) ))

printf 'writing CONFIG_ADDRESS=0x%08x (bus=%s device=%s function=%s register=0x%x) to port 0xCF8\n' \
    "$addr" "$bus" "$device" "$function" "$register"

# Emit the 4 raw little-endian bytes of $addr, then dd them onto port
# 0xCF8 (byte-offset seek — see the NOTE above for why this becomes 4
# separate 1-byte port writes regardless of dd's own block size).
printf '%b' \
    "$(printf '\\%03o' $(( addr & 0xFF )))" \
    "$(printf '\\%03o' $(( (addr >> 8) & 0xFF )))" \
    "$(printf '\\%03o' $(( (addr >> 16) & 0xFF )))" \
    "$(printf '\\%03o' $(( (addr >> 24) & 0xFF )))" \
    | dd of=/dev/port bs=1 seek=$((0xCF8)) count=4 conv=notrunc status=none

# Read the 4-byte CONFIG_DATA response back from port 0xCFC.
data_hex=$(dd if=/dev/port bs=1 skip=$((0xCFC)) count=4 status=none | od -An -tx1 | tr -d ' \n')

printf 'read CONFIG_DATA=0x%s from port 0xCFC\n' "$data_hex"
printf '\n'
printf 'expect: all-ones (ffffffff), answered by XEN ITSELF, not by the dom0 probe.\n'
printf 'devmodel.log will show the CF8 write/read above but NOTHING for this CFC read\n'
printf '— that is correct, not a bug (Ra XXXII, msg 1169, read against Xen source):\n'
printf 'once CF8 is enabled, Xen reclassifies CFC-aligned PIO to PCI-range addressing,\n'
printf 'which only ever reaches a registered device (map_pcidev_to_ioreq_server) — a\n'
printf "plain PORT registration like E1's never sees it. Silence there means \"a bus\n"
printf 'with no registered devices," which is exactly what E1 is.\n'
printf 'check dom0 for the CF8 lines in /var/lib/rotten-apple/log/devmodel.log\n'
