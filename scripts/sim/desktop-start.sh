#!/usr/bin/env bash
# Desk proof of the desktop start path: boot the INSTALLED dom0 image under
# nested Xen, let the cockpit autostart a tiny real guest that loads the real
# xen-kbdfront + drm_xen_front, and check both reach a live backend. The guest
# also runs the real input-clone client: a peer without the token must get
# nothing, and a mouse move in dom0 must arrive in the guest. A software TPM
# holds a throwaway key, enrolled the way `guest-unlock enroll` does it: dom0
# must unseal it and the guest must read exactly that key off the RAKEY disk.
#
# Unprivileged: reads the world-readable copies on the ESP, needs only kvm
# group membership. Never writes outside its workdir.
#
# Usage: scripts/sim/desktop-start.sh [--installed] [--virtio] [--passthrough] [--gpu-test] [--prompt] [--two-screens] [--sound] [WORKDIR]
#   RA_SIM_BIN=…  use another binary, e.g. an old build as a control
#   --installed   test the rotten-apple binary already in the image
#                 (default: overlay target/release/rotten-apple)
#   --virtio      give the guest our virtio-gpu instead of vdispl, compare a
#                 screenshot of dom0's panel with what the guest drew, then
#                 kill the presenter: the guest must keep running
#   --passthrough add an emulated IOMMU and a network card that can split
#                 itself (SR-IOV, as Intel's GPUs do); dom0 makes one slice and
#                 lends it to the guest, which must reach the network with it
#   --lend-later  the same, but the guest starts with neither device
#   --gpu-test    instead of all that, dom0's one-shot GPU slice test, with the
#                 same network card for a GPU and the kernel locked down as
#                 under Secure Boot: a report on the ESP, then a reboot
#   --prompt      a real systemd initrd (made here with dracut, or RA_SIM_INITRD)
#                 and a throwaway encrypted disk that the key from the TPM does
#                 not open: the guest must ask on the panel, and what is typed
#                 on dom0's keyboard must open it. Implies --virtio
#   --two-screens dom0's card has a second monitor; the guest must get both
#                 and show something else on each, also after the second was
#                 pulled out and plugged in again. Implies --virtio
#   --sound       dom0 has a sound card that records; what the guest plays
#                 must be in the recording. What its microphone hears
#                 must reach the guest. Implies --virtio
#   --usb         a USB stick is there from the start and one is plugged in
#                 later: the guest must get the first by itself and the other
#                 when the question on the panel is answered with yes. A USB
#                 sound card and a keyboard follow. Implies --virtio
#   --two-cards   dom0 has a second graphics card with a monitor of its own: the
#                 guest must get that one, too. Implies --virtio
#   --two-desktops a second desktop is started from the cockpit, by keyboard;
#                 Ctrl+Alt+1 and 2 must switch the panel and the keyboard.
#                 Implies --virtio
#   --sleep       the lid is closed: the guest must lock its screen and stand
#                 still, dom0 sleep and wake, and all go on. Implies --virtio
#   --sleep-test  only the one-shot boot of scripts/sleep-test.sh
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
overlay=1 virtio=0 pass=0 gputest=0 prompt=0 two=0 sound=0 usb=0 desk=0 cards=0 late=0 sleep=0 sleeptest=0
while :; do case "${1:-}" in
    --installed) overlay=0; shift ;;
    --virtio) virtio=1; shift ;;
    --passthrough) pass=1; shift ;;
    --lend-later) pass=1 late=1; shift ;;
    --gpu-test) gputest=1; shift ;;
    # Only the virtual screen shows text consoles; drm_xen_front cannot.
    --prompt) prompt=1 virtio=1; shift ;;
    --two-screens) two=1 virtio=1; shift ;;
    --sound) sound=1 virtio=1; shift ;;
    --usb) usb=1 virtio=1; shift ;;
    --two-desktops) desk=1 virtio=1; shift ;;
    --sleep-test) sleeptest=1; shift ;;
    --sleep) sleep=1 virtio=1; shift ;;
    --two-cards) cards=1 virtio=1; shift ;;
    *) break ;;
esac; done
W="${1:-$(mktemp -d)}"; mkdir -p "$W"; cd "$W"
ESP="${RA_SIM_ESP:-/boot/efi/EFI/xen}"
KVER="${RA_SIM_KVER:-$(file -b "$ESP/vmlinuz" | sed -n 's/.*version \([^ ]*\).*/\1/p')}"
TIMEOUT="${RA_SIM_TIMEOUT:-180}"
GBIN="${RA_SIM_BIN:-$REPO/target/release/rotten-apple}"
wiggle=
# Only our own helpers: the mouse loop and a software TPM a failed step left.
trap 'kill $wiggle $(cat "$W/tpm.pid" 2>/dev/null) 2>/dev/null || true' EXIT
rm -rf shot-*.ppm second-*.ppm back-*.ppm groot scratch state esp ./*.img ./*.cpio.gz logs serial.log

# --- the guest: busybox + the two frontends, reporting on hvc0.
mkdir -p groot/{bin,proc,sys,dev,mods}
cp /usr/bin/busybox groot/bin/
n=0
gpu=drm_xen_front; [[ $virtio -eq 1 ]] && gpu=virtio_gpu
slice=; [[ $pass -eq 1 ]] && slice=igbvf
[[ $sound -eq 1 ]] && slice+=" virtio_snd"
[[ $usb -eq 1 ]] && slice+=" xhci_pci usb_storage uas sd_mod snd_usb_audio"
for m in xen_kbdfront $gpu $slice nls_iso8859-1; do modprobe -C /dev/null -S "$KVER" --show-depends "$m"; done \
  | awk '$1=="insmod" && !s[$2]++ {print $2}' | while read -r f; do
    n=$((n+1)); zstd -dqf "$f" -o "groot/mods/$(printf %02d $n)-$(basename "$f" .zst)"
done
mkdir -p groot/usr/local/bin; cp "$GBIN" groot/usr/local/bin/rotten-apple
ldd "$GBIN" | grep -oE '/[^ ]+' | sort -u | while read -r l; do
    mkdir -p "groot$(dirname "$l")"; cp -L "$l" "groot$l"; done
if [[ $usb -eq 1 ]]; then
    for i in 1 2; do head -c 16M /dev/urandom > stick$i.img; done; touch groot/usb
fi
[[ $desk -eq 0 ]] || touch groot/desk
if [[ $sleep -eq 1 ]]; then
    touch groot/sleep; mkdir -p groot/usr/bin
    printf '#!/bin/busybox sh\necho "SIMGUEST ASKED TO $*"\n' > groot/usr/bin/loginctl; chmod 755 groot/usr/bin/loginctl
fi
if [[ $sound -eq 1 || $usb -eq 1 ]]; then
    "$REPO/scripts/sim/tone.py" make groot/tone.wav
    cp "$(command -v aplay)" groot/bin/; cp groot/bin/aplay groot/bin/arecord; mkdir -p groot/usr/share; cp -r /usr/share/alsa groot/usr/share/; rm -rf groot/usr/share/alsa/ucm2
    ldd groot/bin/aplay | grep -oE '/[^ ]+' | sort -u | while read -r l; do mkdir -p "groot$(dirname "$l")"; cp -L "$l" "groot$l"; done
fi
if [[ $virtio -eq 1 ]]; then
    head -c 40M /dev/urandom > groot/picture
    cc -static -O1 -o groot/bin/cursor "$REPO/scripts/sim/cursor.c"
fi
cat > groot/init <<'G'
#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc p /proc; $B mount -t sysfs s /sys; $B mount -t devtmpfs d /dev
up() { $B cut -d' ' -f1 /proc/uptime; }
echo "SIMGUEST up t=$(up)"
for m in /mods/*.ko; do $B insmod $m; echo "SIMGUEST insmod $m rc=$? t=$(up)"; done
i=0
while [ $i -lt 450 ]; do
  k=$($B grep -c 'Xen Virtual Keyboard' /proc/bus/input/devices)
  # Ask for a probe: DRM otherwise refreshes `status` only every 10 s.
  for st in /sys/class/drm/card*-*/status; do [ -e $st ] && echo detect > $st; done
  c=$($B cat /sys/class/drm/card*-*/status 2>/dev/null | $B grep -x -m1 connected)
  m=$($B cat /sys/class/drm/card*-*/modes 2>/dev/null | $B head -n1)
  if [ "$k" -ge 1 ] && [ "$c" = connected ]; then
    echo "SIMGUEST READY keyboard=$k display=$c mode=$m t=$(up)"; break
  fi
  i=$((i+1)); $B sleep 0.2
done
[ $i -lt 450 ] || echo "SIMGUEST TIMEOUT keyboard=$k display=$c"
if [ -e /desk ]; then
  # What is typed must reach this one only while it is in front.
  me=SIMGUEST; $B grep -q simsecond /proc/cmdline && me=SIMSECOND
  if [ $me = SIMGUEST ]; then $B ip addr add 10.42.0.50/24 dev eth0; $B ip link set eth0 up; fi
  if [ $me = SIMSECOND ]; then
    IFS=, read w h < /sys/class/graphics/fb0/virtual_size; read stride < /sys/class/graphics/fb0/stride
    echo 0 > /sys/class/graphics/fbcon/cursor_blink; printf '\033[H\033[2J' > /dev/tty1; $B sleep 1
    $B dd if=/dev/zero bs=$stride count=$h 2>/dev/null | $B tr '\000' '\144' > /dev/fb0; echo again > /dev/tty1
    $B ip addr add 10.42.0.51/24 dev eth0; $B ip link set eth0 up; i=0
    until $B ping -c1 -W1 10.42.0.1 >/dev/null 2>&1 || [ $i -ge 30 ]; do i=$((i+1)); $B sleep 1; done
    $B ping -c1 -W2 10.42.0.1 >/dev/null 2>&1 && echo "SIMSECOND REACHES DOM0"
    $B udhcpc -i eth0 -n -q -s /bin/true 2>&1 | $B grep -i lease | $B sed 's/^/SIMSECOND /'
    $B ping -c2 -W2 10.42.0.50 >/dev/null 2>&1; echo "SIMSECOND PING FIRST rc=$?"
    # Under another hardware address nobody should listen to it.
    $B ip link set eth0 down; was=$($B cat /sys/class/net/eth0/address); $B ip link set eth0 address 00:16:3e:01:02:03 && $B ip link set eth0 up && $B sleep 2
    $B ping -c2 -W2 10.42.0.1 >/dev/null 2>&1; echo "SIMSECOND SPOOFED $($B cat /sys/class/net/eth0/address) rc=$?"
    $B ip link set eth0 down; $B ip link set eth0 address $was; $B ip link set eth0 up; $B sleep 2
    /usr/local/bin/rotten-apple input-clone --connect 10.42.0.1:7845 2>&1 | $B sed 's/^/SIMSECOND /' &
  fi
  for e in /dev/input/event*; do $B cat $e > /typed-${e##*/} 2>/dev/null & done
  got() { $B cat /typed-* | $B od -An -v -tx2 -w24 | $B grep -q " 0001 $1 0001 "; }
  echo "$me LISTENS"; i=0; mine=0024 other=0025; [ $me = SIMGUEST ] || mine=0025 other=0024
  until got $mine || [ $i -ge 180 ]; do i=$((i+1)); $B sleep 0.5; done
  [ $i -ge 180 ] || echo "$me GOT ITS KEY"
  $B sleep 6; got $other && echo "$me GOT THE OTHER KEY"; got 001d && $B sleep 1
  $B killall cat 2>/dev/null; echo "$me TYPED"; $B grep '^N:' /proc/bus/input/devices | $B sed "s/^/$me HAS /"
  [ $me = SIMGUEST ] || while :; do $B sleep 60; done
fi
$B mkdir -p /key
for d in /dev/xvd*; do
  $B dd if=$d bs=512 count=1 2>/dev/null | $B grep -q 'RAKEY' || continue
  $B mount -t vfat -o ro $d /key && echo "SIMGUEST KEY disk=$d sha=$($B sha256sum /key/luks.key | $B cut -c1-64)"
  $B umount /key; break
done
for v in /sys/bus/pci/drivers/igbvf/0000:*; do
  [ -e $v ] || continue
  n=$($B ls $v/net); $B ip link set $n up; $B ip addr add 10.0.2.77/24 dev $n; $B sleep 4
  $B ping -c3 -W2 -I $n 10.0.2.2 >/dev/null 2>&1; echo "SIMGUEST SLICE $n ping=$? rx=$($B cat $v/net/$n/statistics/rx_bytes) $($B grep $n /proc/interrupts | $B tr -s ' ' | $B tr '\n' ';')"
done
if [ -e /usb ]; then
  # Read all of it, then write half of it back a little further on.
  stick() {
    i=0; until [ -e /dev/$1 ] || [ $i -ge 60 ]; do i=$((i+1)); $B sleep 0.5; done
    [ -e /dev/$1 ] || $B grep -E 'xhci|CPU0' /proc/interrupts | $B sed 's/^/SIMGUEST IRQ /'
    echo "SIMGUEST STICK $1 speed=$($B cat /sys/block/$1/device/../../../../speed) sha=$($B dd if=/dev/$1 bs=1M 2>/dev/null | $B sha256sum | $B cut -c1-64) t=$(up)"
    $B dd if=/picture of=/dev/$1 bs=1M count=8 seek=8 conv=fsync 2>&1 | $B grep -v records | $B sed "s/^/SIMGUEST WROTE $1 /"
  }
  stick sda
  echo "SIMGUEST PLUG THE SECOND"; stick sdb
  echo "SIMGUEST TAKE THE SECOND"; i=0
  while [ -e /dev/sdb ] && [ $i -lt 30 ]; do i=$((i+1)); $B sleep 0.5; done; [ -e /dev/sdb ] || echo "SIMGUEST SECOND GONE"
  $B ip addr add 10.42.0.50/24 dev eth0; $B ip link set eth0 up; echo "SIMGUEST ASKS TO MANAGE"
  call() { echo "SIMGUEST CALL $1: $(/usr/local/bin/rotten-apple manage call "$@" 2>&1 | $B tr '\n' ' ')"; }
  call usb.list; call domain.kill '{"domid":1}'; call domain.list
  echo "SIMGUEST LEND THE SOUND CARD"; i=0
  until [ -e /proc/asound/card0/pcm0p ] || [ $i -ge 30 ]; do i=$((i+1)); $B sleep 0.5; done
  t0=$(up); /bin/aplay -q -D plughw:0,0 /tone.wav 2>&1 | $B sed 's/^/SIMGUEST APLAY /'; echo "SIMGUEST PLAYED OVER USB from=$t0 to=$(up)"
  for e in /dev/input/event*; do $B timeout 25 $B cat $e > /plug-${e##*/} 2>/dev/null & done
  echo "SIMGUEST PLUG A KEYBOARD"; i=0
  until $B cat /plug-* | $B od -An -v -tx2 -w24 | $B grep -q ' 0001 0025 0001 ' || [ $i -ge 40 ]; do i=$((i+1)); $B sleep 0.5; done
  [ $i -ge 40 ] || echo "SIMGUEST NEW KEYBOARD WORKS"
elif [ -e /tone.wav ]; then
  t0=$(up); /bin/aplay -q -D hw:0,0 /tone.wav 2>&1 | $B sed 's/^/SIMGUEST APLAY /'; echo "SIMGUEST PLAYED from=$t0 to=$(up)"
  $B sleep 1
  # Both ways at once, as in a call. Then play what was heard.
  /bin/arecord -q -D hw:0,0 -f S16_LE -c 2 -r 48000 -d 5 /heard.wav & rec=$!
  /bin/aplay -q -D hw:0,0 /tone.wav && echo "SIMGUEST PLAYED AGAIN"
  wait $rec && echo "SIMGUEST RECORDED $($B stat -c %s /heard.wav)"
  /bin/aplay -q -D hw:0,0 /heard.wav
  $B sleep 1; echo "SIMGUEST PLAYS ON"; /bin/aplay -q -D hw:0,0 /tone.wav && echo "SIMGUEST PLAYED ON"
fi
echo "SIMGUEST USB $($B cat /sys/bus/pci/devices/0000:00:03.0/usb*/*-*/product 2>/dev/null) irqs:$($B grep 0000:00:03.0 /proc/interrupts | $B tr -s ' ')"
$B ip addr add 10.42.0.50/24 dev eth0; $B ip link set eth0 up
i=0; until $B ping -c1 -W1 10.42.0.1 >/dev/null 2>&1 || [ $i -ge 30 ]; do i=$((i+1)); $B sleep 1; done
ls_xen=$($B ls /dev/xen 2>&1 | $B tr '\n' ' '); echo "SIMGUEST dev-xen: $ls_xen"
n=$( (echo stranger; $B sleep 3) | $B nc -w 5 10.42.0.1 7845 | $B wc -c)
echo "SIMGUEST stranger got $n bytes"
/usr/local/bin/rotten-apple input-clone --connect 10.42.0.1:7845 2>&1 | $B sed 's/^/SIMGUEST /' &
if [ -d /sys/bus/pci/drivers/igbvf ]; then
  P=/sys/bus/pci/devices/0000:00:0
  await() { i=0; until eval "$1" || [ $i -ge 80 ]; do i=$((i+1)); $B sleep 0.5; done; [ $i -lt 80 ] && echo "SIMGUEST HOT $2"; }
  echo "SIMGUEST TAKE BOTH AWAY"; await '[ ! -e ${P}2.0 ] && [ ! -e ${P}3.0 ]' "both gone"
  echo "SIMGUEST GIVE ONE BACK"; await '[ -n "$($B ls ${P}[2-6].0/net 2>/dev/null)" ]' "the slice is back"
  v=$(echo ${P}[2-6].0); n=$($B ls $v/net); $B ip link set $n up; $B ip addr add 10.0.2.77/24 dev $n; $B sleep 4
  $B ping -c3 -W2 -I $n 10.0.2.2 >/dev/null 2>&1; echo "SIMGUEST HOT SLICE ping=$?"
  RA=/usr/local/bin/rotten-apple; echo "SIMGUEST ASKS FOR THE CARD"
  $RA gpu request --minutes 5 2>&1 | $B sed 's/^/SIMGUEST GPU /'
  await '$B cat ${P}[2-6].0/usb*/*-*/product 2>/dev/null | $B grep -q Tablet' "the card is here and works"
  $RA gpu status 2>&1 | $B sed 's/^/SIMGUEST GPU STATUS /'
  $RA gpu release 2>&1 | $B sed 's/^/SIMGUEST GPU /'; await '! $B cat ${P}[2-6].0/class | $B grep -q 0x0c03' "the card is gone again"
fi
i=0; ev=
while [ $i -lt 40 ] && [ -z "$ev" ]; do
  ev=$($B awk '/^N:/{m=/Mouse/} /^H:/&&m{for(i=1;i<=NF;i++) if($i ~ /event[0-9]+$/){sub(/.*=/,"",$i); print $i; exit}}' /proc/bus/input/devices)
  i=$((i+1)); $B sleep 0.5
done
n=$($B timeout 30 $B dd if=/dev/input/$ev bs=24 count=4 2>/dev/null | $B wc -c)
if [ -e /sleep ]; then
  echo "SIMGUEST CLOSE THE LID"; i=0; last=$($B cut -d. -f1 /proc/uptime); gap=0
  while [ $gap -lt 4 ] && [ $i -lt 200 ]; do
    i=$((i+1)); $B sleep 0.2; now=$($B cut -d. -f1 /proc/uptime); gap=$((now-last)); last=$now
  done
  [ $gap -lt 4 ] || echo "SIMGUEST STOOD STILL for $gap s"
  $B ping -c3 -W2 10.42.0.1 >/dev/null 2>&1; echo "SIMGUEST PING AFTER SLEEP rc=$?"
  echo "SIMGUEST MOVED AFTER SLEEP bytes=$($B timeout 20 $B dd if=/dev/input/$ev bs=24 count=4 2>/dev/null | $B wc -c)"
fi
if [ -e /picture ]; then
  $B dmesg | $B grep -E '\[drm\] features|virtio_gpu' | $B sed 's/^/SIMGUEST DMESG /'
  # The boot text is here too: clear it, so that our lines stay off the pointer.
  echo 0 > /sys/class/graphics/fbcon/cursor_blink; printf '\033[H\033[2Jhello\n' > /dev/tty1; $B sleep 1
  read stride < /sys/class/graphics/fb0/stride; IFS=, read w h < /sys/class/graphics/fb0/virtual_size
  $B dd if=/picture of=/dev/fb0 bs=$stride count=$h 2>/dev/null
  # A raw write is flushed only with the console's next output.
  echo again > /dev/tty1; $B sleep 3
  echo "SIMGUEST PICTURE ${w}x$h stride=$stride"
  screens() { $B grep -lx connected /sys/class/drm/card*-*/status | $B wc -l; }
  await() { i=0; until [ $(screens) = $1 ] || [ $i -ge 40 ]; do i=$((i+1)); $B sleep 0.25; done; echo "SIMGUEST SCREENS $(screens) t=$(up)"; }
  had=$(screens); echo "SIMGUEST SCREENS $had t=$(up)"
  # dom0 unplugs the second one now, and plugs it in again when told.
  [ $had -lt 2 ] || { await 1; echo "SIMGUEST UNPLUGGED"; await 2; echo "SIMGUEST REPLUGGED"; $B sleep 1; }
  /bin/cursor 2>&1
fi
echo "SIMGUEST MOUSE dev=$ev bytes=$n"
if [ -e /picture ]; then
  # dom0 now kills the presenter. Reads of a device nobody serves give ff;
  # if they were left unanswered, this CPU would never get past one.
  gpu=/sys/bus/pci/devices/0000:00:01.0/config; i=0
  # Three CPUs hammer it meanwhile, so that accesses are always in flight.
  for c in 1 2 3; do (while [ ! -e /quiet ]; do $B dd if=$gpu of=/dev/null bs=64 count=1 2>/dev/null; done) & done
  until [ "$($B dd if=$gpu bs=2 count=1 2>/dev/null | $B od -An -tx1 | $B tr -d ' ')" = ffff ] || [ $i -ge 60 ]; do
    i=$((i+1)); $B sleep 0.5; done
  : > /quiet; [ $i -lt 60 ] && for c in 0 1 2 3; do $B taskset -c $c $B true || i=60; done
  [ $i -lt 60 ] && echo "SIMGUEST outlived its screen"
fi
# The computer's power button, on whichever keyboard it arrives. Not where
# the presenter, which passes it on, gets killed.
if [ -e /end ]; then
for e in /dev/input/event*; do $B timeout 20 $B cat $e > /keys-${e##*/} 2>/dev/null & done
$B sleep 1; echo "SIMGUEST PRESS THE POWER BUTTON"; i=0
until $B cat /keys-* | $B od -An -v -tx2 -w24 | $B grep -q ' 0001 0074 0001 ' || [ $i -ge 30 ]; do i=$((i+1)); $B sleep 0.5; done
[ $i -ge 30 ] || echo "SIMGUEST POWER BUTTON PRESSED"
fi
power() { for s in /sys/class/power_supply/*; do echo "$s: $($B cat $s/type $s/status $s/capacity $s/online $s/model_name 2>/dev/null | $B tr '\n' ' ')"; done; }
power | $B sed 's/^/SIMGUEST POWER /'; echo "SIMGUEST UNPLUG THE CHARGER"
i=0; until [ "$($B cat /sys/class/power_supply/AC/online 2>/dev/null)" != 1 ] || [ $i -ge 30 ]; do i=$((i+1)); $B sleep 0.5; done
power | $B sed 's/^/SIMGUEST NOW /'
echo "SIMGUEST DONE"
[ ! -e /end ] || { $B sleep 3; $B $($B cat /end) -f; }
while :; do $B sleep 60; done
G
chmod 755 groot/init
# A guest whose screen we do not kill ends as its user would end it: the
# computer has to follow.
[[ $virtio -eq 1 || $prompt -eq 1 || $gputest -eq 1 ]] && end= || { end=${RA_SIM_END:-poweroff}; echo $end > groot/end; }
(cd groot && find . -mindepth 1 | cpio --quiet -o -H newc -R 0:0 | gzip -1) > guest-initrd.img

# --- scratch disk: stands in for the host /boot (guest kernel + marker).
mkdir -p scratch/rotten-apple/log scratch/boot/rotten-apple
echo marker > scratch/rotten-apple/vmlinuz; echo marker > scratch/boot/rotten-apple/vmlinuz
cp "$ESP/vmlinuz" scratch/vmlinuz; cp guest-initrd.img scratch/initrd.img
if [[ $prompt -eq 1 ]]; then
    # As on a real /boot: files named after the kernel, and an initrd that
    # knows nothing of our screen and keyboard.
    if [[ -z ${RA_SIM_INITRD:-} ]]; then
        RA_SIM_INITRD=$W/dracut-initrd.img
        nice dracut --force --no-hostonly --no-hostonly-cmdline --kver "$KVER" --add "systemd crypt dm" --tmpdir "$W" \
            --omit "network nfs iscsi nvmf multipath mdraid lvm btrfs plymouth fido2 tpm2-tss pcsc pkcs11 bluetooth resume" \
            --omit-drivers "i915 xe nvidia nvidia-drm amdgpu nouveau radeon drm_xen_front xen-kbdfront virtio-gpu" \
            "$RA_SIM_INITRD" > dracut.log 2>&1
    fi
    rm scratch/vmlinuz scratch/initrd.img
    cp "$ESP/vmlinuz" "scratch/vmlinuz-$KVER"; cp "$RA_SIM_INITRD" "scratch/initrd.img-$KVER"
fi
part() { # IMG MB TYPE
    truncate -s "$2M" "$1"; echo "2048,,$3" | sfdisk -q "$1" >/dev/null; }
part scratch.img 256 83
mke2fs -q -t ext4 -d scratch -E offset=1048576 scratch.img 255M 2>/dev/null

# --- fake ESP carrying the state volume with our manifest.
mkdir -p state/{log,state,vtpm}; touch state/.rotten-apple-state
sed -e 's/^delay_after_boot.*/&\npresent_on_panel   = true/' \
    -e 's|^\[boot\]|[[storage.extra_disks]]\nkind = "block"\nsource = "/dev/loop5"\nmode = "ro"\n\n&|' \
    "$REPO/scripts/sim/sim-guest.toml" > state/sim-guest.toml
if [[ $desk -eq 1 ]]; then
    # The same guest, but for its name, its one disk and a word for our script.
    mkdir -p state/guests
    sed -e 's/user-desktop/second/' -e '/^\[\[storage.extra_disks\]\]/,/^$/d' -e 's|^root .*|root = { kind = "block", source = "/dev/loop5", mode = "ro" }|' \
        -e 's/^cmdline = "/&simsecond /' state/sim-guest.toml > state/guests/second.toml
fi
[[ $late -eq 1 ]] && printf '\n[capabilities_required]\nneed_iommu = true\n' >> state/sim-guest.toml
[[ $pass -eq 1 && $late -eq 0 ]] && printf '\n[[pci_passthrough]]\ndevice = "%s"\n' 0000:01:10.0 0000:00:1d.0 >> state/sim-guest.toml
if [[ $prompt -eq 1 ]]; then
    luks=$(uuidgen)
    sed -i "s|^cmdline.*|cmdline = \"root=/dev/mapper/simroot ro console=hvc0 plymouth.enable=0 rd.luks.crypttab=no rd.luks.name=$luks=simroot rd.luks.key=$luks=/luks.key:LABEL=RAKEY rd.luks.options=$luks=keyfile-timeout=10s,timeout=0\"|" state/sim-guest.toml
fi
truncate -s 96M state.img; mke2fs -q -t ext4 -d state state.img
truncate -s 8M guest-esp.img; mkfs.vfat guest-esp.img >/dev/null
truncate -s 32M outbox.img; mke2fs -q -t ext4 -L ra-outbox outbox.img
# --- software TPM with a throwaway key sealed as an install blob (no PCR
# policy, like enroll). dom0 must reseal it to PCR7 and hand it to the guest.
rm -rf tpm blob; mkdir -p tpm blob
head -c 48 /dev/urandom | base64 -w0 > blob/key
swtpm socket --tpm2 --tpmstate dir=tpm --server type=unixio,path="$W/tpm-cmd.sock" \
    --ctrl type=unixio,path="$W/tpm-cmd.sock.ctrl" --flags not-need-init,startup-clear --daemon --pid file=tpm.pid
export TPM2TOOLS_TCTI="swtpm:path=$W/tpm-cmd.sock"
tpm2_createprimary -Q -C o -g sha256 -G ecc -c blob/primary.ctx
tpm2_flushcontext -t
tpm2_create -Q -C blob/primary.ctx -i - -u blob/install.pub -r blob/install.priv < blob/key
tpm2_shutdown || true
unset TPM2TOOLS_TCTI
kill "$(cat tpm.pid)"; while kill -0 "$(cat tpm.pid 2>/dev/null)" 2>/dev/null; do sleep 0.1; done
rm -f tpm-cmd.sock.ctrl
swtpm socket --tpm2 --tpmstate dir=tpm --ctrl type=unixio,path="$W/tpm-cmd.sock.ctrl" --daemon --terminate
part esp.img 256 c
truncate -s 255M espfs.img; mkfs.vfat -F32 espfs.img >/dev/null
mmd -i espfs.img ::EFI ::EFI/xen ::rotten-apple ::rotten-apple/guest-unlock
mcopy -i espfs.img blob/install.pub blob/install.priv ::rotten-apple/guest-unlock/
echo marker | mcopy -i espfs.img - ::EFI/xen/xen.efi
mcopy -i espfs.img state.img guest-esp.img outbox.img ::rotten-apple/
[[ $virtio -eq 1 ]] && echo on | mcopy -i espfs.img - ::rotten-apple/virtio-gpu
dd if=espfs.img of=esp.img bs=1M seek=1 conv=notrunc status=none
truncate -s 64M root.img bootp.img
[[ $prompt -eq 1 ]] && printf ramses | cryptsetup luksFormat -q --type luks2 --uuid "$luks" --pbkdf pbkdf2 --pbkdf-force-iterations 1000 root.img -

# --- dom0: the installed image, optionally with our binary laid over it.
gzip -dc "$(find /boot -maxdepth 1 -name 'xen-*.gz' | sort | tail -1)" > xen
cp "$ESP/vmlinuz" vmlinuz; cp "$ESP/initrd.cpio.gz" dom0.cpio.gz; chmod u+w vmlinuz dom0.cpio.gz
rm -rf ov; mkdir -p ov/usr/local/bin ov/simmods
[[ $overlay -eq 1 ]] && cp "$GBIN" ov/usr/local/bin/rotten-apple
# The image carries only this laptop's GPU driver. Load QEMU's first, so dom0
# has a panel (fb0) for the presenter to open; then run the image's own /init.
sim_modules=bochs; [[ $two -eq 1 ]] && sim_modules=virtio_gpu; [[ $cards -eq 1 ]] && sim_modules="virtio_gpu bochs"
sim_modules+=" test_power" # a battery at half, and a charger
[[ $pass -eq 1 || $gputest -eq 1 ]] && sim_modules+=" igb"
[[ $sound -eq 1 ]] && sim_modules+=" snd_hda_codec_generic"
for m in $sim_modules; do modprobe -C /dev/null -S "$KVER" --show-depends $m; done | awk '$1=="insmod" && !s[$2]++ {print $2}' | {
    n=0; while read -r f; do n=$((n+1))
        zstd -dqf "$f" -o "ov/simmods/$(printf %02d $n)-$(basename "$f" .zst)"; done; }
gzip -dc dom0.cpio.gz | cpio -i --quiet --to-stdout init > ov/init.image
[[ $overlay -eq 1 ]] && "$GBIN" lift --emit-init ov/init.image
[[ $overlay -eq 1 ]] && { mkdir -p ov/etc/xen/scripts; "$GBIN" emit-baked vif-bridge > ov/etc/xen/scripts/vif-bridge; chmod 755 ov/etc/xen/scripts/vif-bridge; }
mkdir -p ov/usr/share/rotten-apple; [[ $overlay -eq 1 ]] && "$GBIN" lift --emit-guest-power ov/usr/share/rotten-apple/guest-power.cpio
if [[ $sound -eq 1 && $overlay -eq 1 ]]; then
    "$GBIN" lift --emit-sound ov
    # Also keep what the card is given: QEMU's drops sound on a busy machine.
    cat > ov/etc/asound.conf <<'CONF'
pcm.!plughw {
    @args [ CARD DEV ]
    @args.CARD { type string }
    @args.DEV { type integer default 0 }
    type asym
    playback.pcm {
        type file
        slave.pcm { type plug slave.pcm { type hw card $CARD device $DEV } }
        # Not on a disk, which could hold the player up.
        file "/run/played.raw"
        format raw
        truncate false
    }
    # What the microphone hears.
    capture.pcm {
        type file
        slave.pcm { type plug slave.pcm { type hw card $CARD device $DEV } }
        file "/dev/null"
        infile "/etc/heard.raw"
        format raw
    }
}
CONF
    tail -c +45 groot/tone.wav > ov/etc/heard.raw
fi
if [[ $prompt -eq 1 && $overlay -eq 1 ]]; then
    mkdir -p ov/usr/share/rotten-apple
    "$GBIN" lift --kver "$KVER" --emit-guest-early "ov/usr/share/rotten-apple/guest-early-$KVER.cpio"
fi
printf '#!/bin/busybox sh\nfor m in /simmods/*.ko; do /bin/busybox insmod $m; done\nexec /init.image\n' > ov/init
if [[ $pass -eq 1 ]]; then
    cat > ov/init.slice <<'K'
#!/bin/busybox sh
B=/bin/busybox
$B mount -t sysfs s /sys
for p in /sys/bus/pci/drivers/igb/0000:*; do
    $B ip link set $($B ls $p/net) up; echo 1 > $p/sriov_numvfs; $B readlink $p/virtfn0
done
$B umount /sys
K
    chmod 755 ov/init.slice
    sed -i 's|^exec |/init.slice\n&|' ov/init
fi
if [[ $pass -eq 1 ]]; then
    cat > ov/init.hot <<'K'
#!/bin/busybox sh
L=/var/lib/rotten-apple/log B=/bin/busybox PATH=/usr/sbin:/usr/bin:/sbin:/bin RA=/usr/local/bin/rotten-apple
said() { until $B grep -q "$1" $L/console/* 2>/dev/null; do $B sleep 0.3; done; }
until [ -d $L/console ]; do $B sleep 1; done; exec >> $L/sim-hot.log 2>&1
echo 0000:00:1d > /var/lib/rotten-apple/gpu-card
said 'SIMGUEST TAKE BOTH AWAY'; $RA pci; $RA pci take 0000:00:1d.0; $RA pci take 0000:01:10.0; echo "left: $($RA pci)"
said 'SIMGUEST GIVE ONE BACK'; $RA pci give 0000:01:10.0 1; $RA pci
said 'SIMGUEST ASKS FOR THE CARD'; until $RA manage list | $B grep -q 'asks to'; do $B sleep 0.3; done; $RA manage allow user-desktop; $RA manage list
K
    chmod 755 ov/init.hot
    sed -i 's|^exec |/init.hot </dev/null >/dev/null 2>\&1 \&\n&|' ov/init
fi
if [[ $sleep -eq 1 || $sleeptest -eq 1 ]]; then
    "$REPO/scripts/secureboot/wake-module.sh" --unsigned --kver "$KVER" --out ov/usr/share/rotten-apple/ra_xen_wake.ko
fi
if [[ $sleeptest -eq 1 ]]; then
    # The outside waits for a line that init has turned off by then.
    printf '#!/bin/busybox sh\nwhile :; do echo 8 > /proc/sys/kernel/printk; /bin/busybox sleep 1; done\n' > ov/init.loud
    chmod 755 ov/init.loud; sed -i 's|^exec |/init.loud </dev/null >/dev/null 2>\&1 \&\n&|' ov/init
fi
if [[ $sleep -eq 1 ]]; then
    cc -static -O1 -o ov/lid "$REPO/scripts/sim/lid.c"
    cat > ov/init.sleep <<'K'
#!/bin/busybox sh
L=/var/lib/rotten-apple/log B=/bin/busybox
until $B grep -q 'SIMGUEST CLOSE THE LID' $L/console/* 2>/dev/null; do $B sleep 0.3; done
echo 8 > /proc/sys/kernel/printk; echo "SIM: LID CLOSED" > /dev/hvc0; /lid >> $L/sim-lid.log 2>&1 &
until $B grep -q opened $L/sim-lid.log; do $B sleep 0.3; done; $B dmesg | $B grep -iE 'PM: |suspend|resum' >> $L/sim-lid.log
K
    chmod 755 ov/init.sleep; sed -i 's|^exec |/init.sleep </dev/null >/dev/null 2>\&1 \&\n&|' ov/init
fi
if [[ $virtio -eq 1 ]]; then
    cat > ov/init.kill <<'K'
#!/bin/busybox sh
L=/var/lib/rotten-apple/log B=/bin/busybox PATH=/usr/sbin:/usr/bin:/sbin:/bin
if [ -e /two ]; then
    second=/sys/class/drm/card0-Virtual-2/status
    until $B grep -q 'SIMGUEST SCREENS 2' $L/console/* 2>/dev/null; do $B sleep 0.5; done; echo off > $second
    until $B grep -q 'SIMGUEST UNPLUGGED' $L/console/* 2>/dev/null; do $B sleep 0.5; done; echo on > $second
fi
if [ -e /etc/heard.raw ]; then
    # Pull out the sound card while it plays.
    until $B grep -q 'SIMGUEST PLAYS ON' $L/console/* 2>/dev/null; do $B sleep 0.2; done
    d=$($B readlink -f /sys/class/sound/card0/device); echo "${d##*/}" > /sys/bus/pci/drivers/snd_hda_intel/unbind
fi
if [ -e /usb ]; then
    said() { until $B grep -q "$1" $L/console/* 2>/dev/null; do $B sleep 0.3; done; }
    port() { /usr/local/bin/rotten-apple usb | $B awk -v w="$1" 'index($0,w){print $1; exit}'; }
    said 'SIMGUEST PLUG THE SECOND'; echo "SIM: PLUG THE STICK" > /dev/hvc0
    until $B grep -q 'usb: asking about' $L/presenter.log; do $B sleep 0.3; done; echo "SIM: ANSWER" > /dev/hvc0
    said 'SIMGUEST TAKE THE SECOND'; /usr/local/bin/rotten-apple usb >> $L/sim-usb.log; /usr/local/bin/rotten-apple usb take $(port 'lent to guest 1' | $B tail -n1) 2>/dev/null
    p=$($B awk '/is in port/{p=$2} END{print p}' $L/usb.log); /usr/local/bin/rotten-apple usb take $p >> $L/sim-usb.log 2>&1
    said 'SIMGUEST ASKS TO MANAGE'; until /usr/local/bin/rotten-apple manage list | $B grep -q 'asks to'; do $B sleep 0.3; done; echo "SIM: YES" > /dev/hvc0
    # dom0 keeps sound cards, so go behind its back.
    said 'SIMGUEST LEND THE SOUND CARD'; p=$(port sound); d=/sys/bus/usb/devices/$p
    /usr/local/bin/rotten-apple usb give $p 1 >> $L/sim-usb.log 2>&1
    echo "1 $($B cat $d/busnum)-$($B cat $d/devnum) $($B cat $d/idVendor)" > /run/rotten-apple/usb/loans/$p
    said 'SIMGUEST PLUG A KEYBOARD'; echo "SIM: PLUG THE KEYBOARD" > /dev/hvc0
fi
if [ -e /desk ]; then
    until $B grep -q 'SIMGUEST LISTENS' $L/console/* 2>/dev/null; do $B sleep 0.5; done; echo "SIM: START ANOTHER" > /dev/hvc0
    until $B grep -q 'SIMSECOND LISTENS' $L/console/* 2>/dev/null; do $B sleep 0.5; done; echo "SIM: TYPE IN BOTH" > /dev/hvc0
fi
until $B grep -q 'SIMGUEST MOUSE' $L/console/* 2>/dev/null; do $B sleep 1; done
[ ! -e /two ] || { $B sleep 2; echo "SIM: GIVE THE SCREENS BACK" > /dev/hvc0; $B sleep 5; }
$B sleep 4
p=$(pgrep -o -f 'rotten-apple presenter 1')
echo "sim: killing presenter $p of: $(pgrep -f 'rotten-apple presenter 1' | $B tr '\n' ' ')" >> $L/sim-kill.log
$B kill -9 $p; $B sleep 5
xl vcpu-list >> $L/sim-kill.log 2>&1; $B sleep 2; xl vcpu-list >> $L/sim-kill.log 2>&1
echo "sim: left: $(pgrep -f 'rotten-apple presenter 1' | $B tr '\n' ' ')" >> $L/sim-kill.log
while :; do $B sync; $B sleep 3; done
K
    chmod 755 ov/init.kill; [[ $two -eq 0 ]] || touch ov/two; [[ $usb -eq 0 ]] || touch ov/usb; [[ $desk -eq 0 ]] || touch ov/desk
    sed -i 's|^exec |/init.kill </dev/null >/dev/null 2>\&1 \&\n&|' ov/init
fi
# Power off as soon as everything is on the state volume.
cat > ov/init.done <<'K'
#!/bin/busybox sh
L=/var/lib/rotten-apple/log B=/bin/busybox
until $B grep -q 'SIMGUEST DONE' $L/console/* 2>/dev/null; do
    # No guest, nothing to wait for.
    $B grep -q 'create_new rc=-' $L/cockpit-stderr.log 2>/dev/null && { $B sleep 2; $B sync; echo o > /proc/sysrq-trigger; }
    $B sleep 1
done
[ ! -e /init.kill ] || until $B grep -q '^sim: left' $L/sim-kill.log 2>/dev/null; do $B sleep 1; done
$B cp /run/played.raw* $L/ 2>/dev/null
[ ! -e /follow ] || { $B sleep 40; echo "SIM: DOM0 DID NOT FOLLOW" > /dev/hvc0; }
$B sleep 2; $B sync; $B sleep 1; echo o > /proc/sysrq-trigger
K
[[ -z $end ]] || touch ov/follow
if [[ $prompt -eq 1 ]]; then
    # Tell the outside when the guest asks, so that it can type.
    cat > ov/init.done <<'K'
#!/bin/busybox sh
L=/var/lib/rotten-apple/log B=/bin/busybox
until $B grep -qi 'enter passphrase' $L/console/* 2>/dev/null; do $B sleep 1; done
$B sleep 2; echo "SIM: THE GUEST ASKS" > /dev/hvc0; i=0
until $B grep -q 'Finished.*Setup for simroot' $L/console/* 2>/dev/null || [ $i -ge 25 ]; do i=$((i+1)); $B sleep 1; done
$B sleep 1; $B sync; $B sleep 1; echo o > /proc/sysrq-trigger
K
fi
cat > ov/init.unplug <<'K'
#!/bin/busybox sh
L=/var/lib/rotten-apple/log B=/bin/busybox
[ ! -e /follow ] || until $B grep -q 'SIMGUEST PRESS' $L/console/* 2>/dev/null; do $B sleep 1; done; echo "SIM: PRESS" > /dev/hvc0
until $B grep -q 'SIMGUEST UNPLUG THE' $L/console/* 2>/dev/null; do $B sleep 1; done
cd /sys/module/test_power/parameters; echo discharging > battery_status; echo 49 > battery_capacity; echo off > ac_online
K
chmod 755 ov/init.unplug; sed -i 's|^exec |/init.unplug </dev/null >/dev/null 2>\&1 \&\n&|' ov/init
chmod 755 ov/init.done
sed -i 's|^exec |/init.done </dev/null >/dev/null 2>\&1 \&\n&|' ov/init
chmod 755 ov/init ov/init.image
(cd ov && find . -mindepth 1 | sed 's|^\./||' | cpio --quiet -o -H newc -R 0:0 | gzip -1) >> dom0.cpio.gz
args="console=hvc0 loglevel=4 rotten_apple.user_root_uuid=sim-root rotten_apple.cockpit_manifest=/var/lib/rotten-apple/sim-guest.toml"
[[ $gputest -eq 1 ]] && args+=" rotten_apple.gpu_test=0000:01:00.0"
# To see where it stops, if it does.
[[ $sleep -eq 1 || $sleeptest -eq 1 ]] && args+=" no_console_suspend pm_debug_messages"
[[ $sleeptest -eq 1 ]] && args+=" rotten_apple.sleep_test=8" xenargs=" dom0=msr-relaxed"
# Both must work with Secure Boot, under which dom0's kernel is locked down.
[[ $gputest -eq 1 || $pass -eq 1 ]] && args+=" lockdown=integrity"
# QEMU's second monitor is unplugged unless a viewer asks; plug it in here.
display=(-vga std)
[[ $two -eq 1 ]] && args+=" video=Virtual-2:e" display=(-vga none -device virtio-vga,id=video,max_outputs=2 -trace virtio_gpu_update_cursor -D qemu.log)
[[ $cards -eq 1 ]] && display=(-vga none -device virtio-vga,id=video -device bochs-display,id=other)
# Wiggle dom0's mouse for the whole run.
rm -f mon.sock
(i=0; while sleep 0.5; do
    i=$((i+1))
    grep -aq 'SIM: PRESS' serial.log && [[ -z ${pressed-} ]] && { pressed=1; echo system_powerdown | socat - UNIX-CONNECT:mon.sock; }
    { echo "mouse_move 7 5"; [[ $virtio -eq 0 ]] || echo "screendump shot-$i.ppm"; [[ $two -eq 0 ]] || echo "screendump second-$i.ppm video 1"; [[ $cards -eq 0 ]] || echo "screendump second-$i.ppm other"; } | socat - UNIX-CONNECT:mon.sock || true
    if [[ $two -eq 1 ]] && grep -aq 'SIM: GIVE THE SCREENS BACK' serial.log; then
        echo "sendkey meta_l-shift-esc" | socat - UNIX-CONNECT:mon.sock; sleep 2
        printf 'screendump back-0.ppm\nscreendump back-1.ppm video 1\n' | socat - UNIX-CONNECT:mon.sock; two=0
    fi
    # The power button wakes it, as the lid would on a laptop: same interrupt.
    if [[ $sleep -eq 1 ]] && grep -aq 'PM: suspend-to-idle' serial.log; then
        sleep=0; sleep 7; echo system_powerdown | socat - UNIX-CONNECT:mon.sock
    fi
    # QEMU's clock cannot wake it, so a button has to, twice.
    if [[ $sleeptest -eq 1 && $(grep -ac 'PM: suspend-to-idle' serial.log) -gt ${woken:=0} ]]; then
        woken=$((woken + 1)); sleep 4; echo system_powerdown | socat - UNIX-CONNECT:mon.sock
    fi
    if [[ $prompt -eq 1 ]] && grep -aq 'SIM: THE GUEST ASKS' serial.log; then
        sleep 1; echo "screendump prompt.ppm" | socat - UNIX-CONNECT:mon.sock
        for k in r a m s e s ret; do echo "sendkey $k" | socat - UNIX-CONNECT:mon.sock; sleep 0.2; done
        sleep 1; echo "screendump typed.ppm" | socat - UNIX-CONNECT:mon.sock; prompt=0
    fi
    if [[ $desk -eq 1 ]] && grep -aq 'SIM: START ANOTHER' serial.log; then
        desk=2; { echo "sendkey meta_l-shift-esc"; sleep 3; echo "sendkey o"; sleep 1; echo "screendump panel.ppm"; sleep 1; echo "sendkey ret"; sleep 1; } | socat - UNIX-CONNECT:mon.sock
    fi
    if [[ $desk -eq 2 ]] && grep -aq 'SIM: TYPE IN BOTH' serial.log; then
        desk=3; { sleep 1; echo "screendump d2.ppm"; echo "sendkey k"; sleep 1; echo "sendkey ctrl-alt-1"; sleep 1; echo "screendump d1-note.ppm"; sleep 3; echo "screendump d1.ppm"; echo "sendkey j"; sleep 1
            echo "sendkey ctrl-alt-2"; sleep 4; echo "screendump d2-again.ppm"; sleep 1; echo "sendkey ctrl-alt-1"; sleep 2; } | socat - UNIX-CONNECT:mon.sock
    fi
    said() { [[ $usb -eq $1 ]] && grep -aq "SIM: $2" serial.log && usb=$(($1 + 1)); }
    if said 1 'PLUG THE STICK'; then echo "device_add usb-storage,drive=stick2,bus=slow.0,id=second" | socat - UNIX-CONNECT:mon.sock; fi
    if said 2 ANSWER; then
        sleep 2; echo "screendump ask.ppm" | socat - UNIX-CONNECT:mon.sock; sleep 1
        echo "sendkey ctrl-alt-y" | socat - UNIX-CONNECT:mon.sock; sleep 2; echo "screendump asked.ppm" | socat - UNIX-CONNECT:mon.sock
    fi
    if said 3 YES; then
        sleep 2; echo "screendump manage.ppm" | socat - UNIX-CONNECT:mon.sock; sleep 1; echo "sendkey ctrl-alt-y" | socat - UNIX-CONNECT:mon.sock
    fi
    if said 4 'PLUG THE KEYBOARD'; then
        echo "device_add usb-kbd,bus=fast.0,id=kbd" | socat - UNIX-CONNECT:mon.sock; sleep 4
        for _ in 1 2 3; do echo "sendkey k" | socat - UNIX-CONNECT:mon.sock; sleep 1; done
    fi
done >/dev/null 2>&1) & wiggle=$!
machine=q35,accel=kvm devices=()
if [[ $pass -eq 1 || $gputest -eq 1 ]]; then
    machine+=,kernel-irqchip=split
    devices=(-device intel-iommu,intremap=on,caching-mode=on -device pcie-root-port,id=rp,bus=pcie.0,chassis=1
        -netdev user,id=slice -device igb,bus=rp,netdev=slice
        # A whole device, which dom0 has a driver for, with plain MSI like an Intel GPU.
        -device nec-usb-xhci,id=usb,bus=pcie.0,addr=1d.0,msix=off,msi=on -device usb-tablet,bus=usb.0)
fi
[[ $sound -eq 1 ]] && devices+=(-audiodev wav,id=snd,path=played.wav,out.frequency=48000
    -device ich9-intel-hda,msi=on -device hda-output,audiodev=snd
    -audiodev none,id=mic -device ich9-intel-hda,msi=on -device hda-duplex,audiodev=mic)
[[ $usb -eq 1 ]] && devices+=(-device qemu-xhci,id=fast -device usb-ehci,id=slow
    -drive if=none,id=stick1,format=raw,file=stick1.img -device usb-storage,drive=stick1,bus=fast.0
    -drive if=none,id=stick2,format=raw,file=stick2.img
    -audiodev wav,id=uac,path=usb.wav,out.frequency=48000 -device usb-audio,audiodev=uac,bus=fast.0)
[[ $usb -eq 1 ]] && sticks=($(sha256sum stick1.img stick2.img | cut -c1-64))
timeout "$TIMEOUT" qemu-system-x86_64 -machine $machine "${devices[@]}" -cpu host -m 5120 -smp 4 \
    -kernel xen -initrd "vmlinuz $args,dom0.cpio.gz" \
    -append "dom0_mem=2048M,max:2048M dom0_max_vcpus=1 iommu=verbose guest_loglvl=all console=com1,vga com1=115200,8n1${xenargs-}" \
    -drive file=scratch.img,format=raw,if=virtio -drive file=esp.img,format=raw,if=virtio \
    -drive file=root.img,format=raw,if=virtio -drive file=bootp.img,format=raw,if=virtio \
    -chardev socket,id=tpmc,path="$W/tpm-cmd.sock.ctrl" -tpmdev emulator,id=tpm0,chardev=tpmc \
    -device tpm-crb,tpmdev=tpm0 \
    -nic user,model=virtio-net-pci "${display[@]}" -display none -serial stdio -monitor unix:mon.sock,server,nowait -no-reboot \
    </dev/null > serial.log 2>&1 || true

# --- collect logs from the state volume (journal replayed on our copy).
mkdir -p logs
dd if=esp.img of=espfs.img bs=1M skip=1 status=none
mcopy -o -i espfs.img ::rotten-apple/state.img state-after.img
e2fsck -fy state-after.img >/dev/null 2>&1 || true
debugfs -R "rdump /log logs" state-after.img >/dev/null 2>&1 || true
cat logs/log/console/* > logs/guest.log 2>/dev/null || true
echo "workdir: $W"
rc=0
check() { if grep -aqE "$2" "${@:3}" 2>/dev/null; then echo "DESKTOP-VERIFY: PASS $1"; else echo "DESKTOP-VERIFY: FAIL $1"; rc=1; fi; }
if [[ $gputest -eq 1 ]]; then
    mcopy -o -i espfs.img ::rotten-apple/gpu-test.log logs/gpu-test.log || true
    cat logs/gpu-test.log || true
    check "the kernel was locked down"       'lockdown none \[integrity\]'  logs/gpu-test.log
    check "the report has Xen's IOMMU lines" '^\(XEN\).*(VT-d|IOMMU|iommu)' logs/gpu-test.log
    check "the slice was made and is ready to lend" 'RESULT: slice 0000:01:10.0 exists, held by pciback' logs/gpu-test.log
    check "it finished before the watchdog"  '^DONE'                       logs/gpu-test.log
    if grep -q TIMEOUT logs/gpu-test.log; then echo "DESKTOP-VERIFY: FAIL the watchdog fired"; rc=1; fi
    exit $rc
fi
if [[ $sleeptest -eq 1 ]]; then
    mcopy -o -i espfs.img ::rotten-apple/sleep-test.log logs/sleep-test.log || true
    cat logs/sleep-test.log || true
    check "it slept and woke without the PMC driver" 'RESULT without: slept' logs/sleep-test.log
    check "and with it"                      'RESULT with: slept'         logs/sleep-test.log
    check "the report has Xen's idle states" '^\(XEN\).*C[0-9]'           logs/sleep-test.log
    check "and the devices' states"          '^0000:00:.* D[0-3]'         logs/sleep-test.log
    check "it finished before the watchdog"  '^DONE'                      logs/sleep-test.log
    if grep -q TIMEOUT logs/sleep-test.log; then echo "DESKTOP-VERIFY: FAIL the watchdog fired"; rc=1; fi
    exit $rc
fi
if [[ $prompt -eq 1 ]]; then
    check "dom0 added the early drivers"        'early screen and keyboard drivers added' logs/log/init-*.log
    sed -i 's/\x1b\[[0-9;?]*[a-zA-Z]//g; s/\r//g' logs/guest.log
    check "the guest loaded them"               'Finished rotten-apple-early' logs/guest.log
    check "it tried the TPM's key first"        'Mounted run-systemd-cryptsetup-key' logs/guest.log
    check "then asked for the password"         '[Ee]nter passphrase'      logs/guest.log
    "$REPO/scripts/sim/find-text.py" passphrase prompt.ppm > logs/prompt.log 2>&1 || true; cat logs/prompt.log
    check "and dom0's panel showed that"        '^FOUND'                   logs/prompt.log
    check "typing on dom0's keyboard opened the disk" 'Finished .*Setup for simroot' logs/guest.log
    rm -f shot-*.ppm
    echo "what the panel showed: $W/prompt.ppm"
    exit $rc
fi
check "guest reached userspace"             'SIMGUEST up'              logs/guest.log
check "guest has keyboard and display"      'SIMGUEST READY'           logs/guest.log
check "keyboard connected in the presenter" 'vkbd: .*[Cc]onnected'     logs/log/presenter.log
if [[ $virtio -eq 0 ]]; then
    check "display connected in the presenter"  'CONNECTED — 1 connector'  logs/log/presenter.log
else
    check "the guest found our virtio-gpu"      'SIMGUEST DMESG .*features:' logs/guest.log
    python3 "$REPO/scripts/sim/compare-shot.py" groot/picture \
        "$(sed -n 's/.*SIMGUEST PICTURE .*stride=\([0-9]*\).*/\1/p' logs/guest.log | head -1)" $(ls -t shot-*.ppm) > logs/shot.log 2>&1 || true
    check "dom0's panel shows the guest's picture" '^MATCH' logs/shot.log; cat logs/shot.log
    if [[ $cards -eq 1 ]]; then :; # in hardware, which screenshots leave out
    elif [[ $two -eq 0 ]]; then
        check "and its pointer, with no trail"  '^POINTER'                logs/shot.log
    else
        check "its pointer is there, in hardware" 'scanout 0, x 600, y 400,' qemu.log
        check "and the second screen has its own" 'scanout 1, x 200, y 100,' qemu.log
    fi
    if [[ $two -eq 1 ]]; then
        check "the guest has two screens"       'SIMGUEST SCREENS 2'      logs/guest.log
        check "it notices one being unplugged"  'SIMGUEST SCREENS 1'      logs/guest.log
        sed -n '/SIMGUEST UNPLUGGED/,$p' logs/guest.log > logs/replug.log
        check "and plugged in again"            'SIMGUEST SCREENS 2'      logs/replug.log
        python3 "$REPO/scripts/sim/compare-shot.py" --second $(ls -t second-*.ppm) > logs/second.log 2>&1 || true
        check "the second shows its own picture" '^SECOND'    logs/second.log; cat logs/second.log
        python3 "$REPO/scripts/sim/compare-shot.py" --console back-0.ppm back-1.ppm > logs/back.log 2>&1 || true
        check "Super+Shift+Esc gives dom0 both screens back" '^CONSOLE'   logs/back.log; cat logs/back.log
        if grep -q '^SECOND' logs/second.log; then rm -f second-*.ppm; fi
    fi
    # Hundreds of megabytes: keep them only to look into a failure.
    if [[ $rc -eq 0 ]]; then rm -f shot-*.ppm; fi
    check "the guest outlives a killed presenter" 'SIMGUEST outlived its screen' logs/guest.log
    check "a presenter was there to kill"       'sim: killing presenter [0-9]+' logs/log/sim-kill.log
    check "nothing of that presenter is left"   '^sim: left: $'            logs/log/sim-kill.log
fi
if [[ $sound -eq 1 ]]; then
    check "dom0 found its sound card"           'sound cards: 2'           logs/log/init-*.log
    check "the guest played to the end"         'SIMGUEST PLAYED AGAIN'    logs/guest.log
    "$REPO/scripts/sim/tone.py" check logs/log/played.raw* > logs/tone.log 2>&1 || true
    check "it recorded at the same time"        'SIMGUEST RECORDED 9600'   logs/guest.log
    check "the microphone was opened for that"  'Record at 48000 Hz on plughw:1,0' logs/log/sound.log
    check "and closed again"                    'stopped recording'        logs/log/sound.log
    check "it plays on when the card is pulled" 'SIMGUEST PLAYED ON'       logs/guest.log
    check "on the other card"                   'Play at 48000 Hz on plughw:1,0' logs/log/sound.log
    check "dom0 played exactly that, and what the guest heard" '^TONES [34]'                logs/tone.log; cat logs/tone.log
    "$REPO/scripts/sim/tone.py" check played.wav > logs/heard.log 2>&1 || true
    check "and it came out of the sound card"   '^HEARD'                  logs/heard.log; cat logs/heard.log
    grep -a sound logs/log/sound.log || true
    # Players give up on a card that stands still for half a second.
    if grep -aq 'did not run us' logs/log/sound.log; then
        echo "NOTE: this machine was too busy to run the simulation in time; failed sound checks mean nothing, run it again"
    fi
fi
if [[ $sleep -eq 1 ]]; then
    check "dom0 can wake up again"              'wake module: loaded'      logs/log/init-*.log
    check "the closed lid sent it to sleep"     'slept ([6-9]|1[0-9]) s'   logs/log/sleep.log
    check "the power button woke it"            'woken by acpi'            logs/log/sleep.log
    check "the guest was asked to lock first"   'SIMGUEST ASKED TO lock-sessions' logs/guest.log
    if grep -q 'did not say' logs/log/sleep.log; then echo "DESKTOP-VERIFY: FAIL and said that it had"; rc=1; else echo "DESKTOP-VERIFY: PASS and said that it had"; fi
    check "it stood still meanwhile"            'SIMGUEST STOOD STILL'     logs/guest.log
    check "its network goes on"                 'SIMGUEST PING AFTER SLEEP rc=0' logs/guest.log
    check "and its mouse"                       'SIMGUEST MOVED AFTER SLEEP bytes=96' logs/guest.log
    cat logs/log/sleep.log logs/log/sim-lid.log || true
fi
if [[ $cards -eq 1 ]]; then
    check "the guest has the monitors of both cards" 'SIMGUEST SCREENS 2'  logs/guest.log
    python3 "$REPO/scripts/sim/compare-shot.py" --second $(ls -t second-*.ppm) > logs/second.log 2>&1 || true
    check "the one on the second card shows its own picture" '^SECOND'     logs/second.log; cat logs/second.log
    if grep -q '^SECOND' logs/second.log; then rm -f second-*.ppm; fi
fi
if [[ $desk -eq 1 ]]; then
    # Most of it in the second one's grey?
    grey() { python3 -c 'import sys; d = open(sys.argv[1], "rb").read()[-3000000:]; print("GREY" if d.count(100) > len(d) // 2 else "OTHER", d.count(100), len(d))' "$1" 2>&1; }
    grey d2.ppm > logs/d2.log; grey d1.ppm > logs/d1.log; grey d2-again.ppm > logs/d2-again.log; cat logs/d*.log
    check "a second desktop started from the cockpit, and has the panel" '^GREY' logs/d2.log
    check "Ctrl+Alt+1 brings the first back"    '^OTHER'                   logs/d1.log
    check "Ctrl+Alt+2 the second"               '^GREY'                    logs/d2-again.log
    "$REPO/scripts/sim/find-text.py" --anywhere 'Desktop 1 of 2' d1-note.ppm > logs/which.log 2>&1 || true; cat logs/which.log
    check "the panel says which one it is"      '^FOUND'                   logs/which.log
    check "the first got what was typed there"  'SIMGUEST GOT ITS KEY'     logs/guest.log
    check "and the second what was typed there" 'SIMSECOND GOT ITS KEY'    logs/guest.log
    if grep -aq 'GOT THE OTHER KEY' logs/guest.log; then echo "DESKTOP-VERIFY: FAIL neither got the other's"; rc=1; else echo "DESKTOP-VERIFY: PASS neither got the other's"; fi
    check "it reaches dom0"                     'SIMSECOND REACHES DOM0'   logs/guest.log
    check "and has an address of its own"       'SIMSECOND .*lease of 10.42.0.102 ' logs/guest.log
    check "but not the first guest"             'SIMSECOND PING FIRST rc=1' logs/guest.log
    check "nor dom0 under a false address"      'SIMSECOND SPOOFED 00:16:3e:01:02:03 rc=1' logs/guest.log
    check "the second has the pointer, too"     'SIMSECOND HAS .*Mouse' logs/guest.log
fi
if [[ $usb -eq 1 ]]; then
    check "the guest got the first stick by itself, at full speed" "SIMGUEST STICK sda speed=5000 sha=${sticks[0]}" logs/guest.log
    check "dom0 asked about the second"         'usb: asking about .*drive' logs/log/presenter.log
    "$REPO/scripts/sim/find-text.py" --anywhere 'plugged in. Use it here' ask.ppm > logs/ask.log 2>&1 || true; cat logs/ask.log
    check "on the panel"                        '^FOUND'                   logs/ask.log
    "$REPO/scripts/sim/find-text.py" --anywhere 'plugged in. Use it here' asked.ppm > logs/asked.log 2>&1 || true
    if grep -q '^FOUND' logs/asked.log; then echo "DESKTOP-VERIFY: FAIL the question goes away"; rc=1; else echo "DESKTOP-VERIFY: PASS the question goes away"; fi
    check "and yes gave it to the guest"        "SIMGUEST STICK sdb speed=480 sha=${sticks[1]}" logs/guest.log
    for i in 1 2; do
        if cmp -s <(tail -c 8M stick$i.img) <(head -c 8M groot/picture); then echo "DESKTOP-VERIFY: PASS what the guest wrote is on stick $i"; else echo "DESKTOP-VERIFY: FAIL what the guest wrote is on stick $i"; rc=1; fi
    done
    check "taking it back pulls it out"         'SIMGUEST SECOND GONE'     logs/guest.log
    "$REPO/scripts/sim/find-text.py" --anywhere 'manage this' manage.ppm > logs/manage-ask.log 2>&1 || true; cat logs/manage-ask.log
    check "the panel asks if the guest may manage" '^FOUND'                logs/manage-ask.log
    check "yes lets it"                         'SIMGUEST CALL usb.list: .*"port"' logs/guest.log
    check "but not end a guest it did not make" 'SIMGUEST CALL domain.kill: .*did not make' logs/guest.log
    check "dom0 keeps its sound card"           'stays here: sound'        logs/log/sim-usb.log
    "$REPO/scripts/sim/tone.py" check usb.wav > logs/usb-heard.log 2>&1 || true
    check "a USB sound card works in the guest" '^HEARD'                   logs/usb-heard.log; cat logs/usb-heard.log
    check "so does a keyboard plugged in later" 'SIMGUEST NEW KEYBOARD WORKS' logs/guest.log
    cat logs/log/usb.log logs/log/sim-usb.log || true
fi
if [[ $pass -eq 1 && $late -eq 0 ]]; then
    check "the cockpit gave the slice to the guest" 'attached to domain 1 at PCI 00:02.0' logs/log/passthrough.log
    check "the guest's driver turned on its interrupts" "guest's driver has turned on MSI-X" logs/log/passthrough.log
    check "the guest reached the network with it"  'SIMGUEST SLICE .* ping=0' logs/guest.log
    check "a whole device works too, with plain MSI" 'SIMGUEST USB QEMU USB Tablet irqs:.*PCI-MSI-' logs/guest.log
fi
if [[ $pass -eq 1 ]]; then
    check "both can be taken while it runs"        'SIMGUEST HOT both gone' logs/guest.log
    check "dom0 has them back"                     '^left: $'               logs/log/sim-hot.log
    check "the slice works when given again"       'SIMGUEST HOT SLICE ping=0' logs/guest.log
    check "the guest gets its turn with the card"  'SIMGUEST HOT the card is here and works' logs/guest.log
    check "dom0 says who has it"                   'SIMGUEST GPU STATUS .*has it for' logs/guest.log
    check "and gets it back"                       'SIMGUEST HOT the card is gone again' logs/guest.log
    cat logs/log/passthrough.log logs/log/sim-hot.log logs/log/manage.log || true
fi
check "a peer without the token gets nothing" 'stranger got 0 bytes'    logs/guest.log
check "the presenter refused that peer"      'evclone: refused 10.42'  logs/log/presenter.log
check "the guest's own client is accepted"   'evclone: client .* connected' logs/log/presenter.log
check "a dom0 mouse move reaches the guest"  'SIMGUEST MOUSE dev=event[0-9]+ bytes=96' logs/guest.log
check "dom0 unsealed and resealed the key"   'guest-unlock prepare: rc=0 status=ready resealed-from-install$' logs/log/init-*.log
check "the guest read exactly that key"      "SIMGUEST KEY disk=.* sha=$(sha256sum < blob/key | cut -c1-64)" logs/guest.log
if [[ $prompt -eq 0 && $gputest -eq 0 ]]; then
    check "the guest sees the battery and charger" 'SIMGUEST POWER .*BAT0: Battery Discharging 50 ' logs/guest.log
    check "and that the charger is pulled"         'SIMGUEST NOW .*BAT0: Battery Discharging 49 '      logs/guest.log
    cat logs/log/power.log; grep -ah 'SIMGUEST \(POWER\|NOW\)' logs/guest.log || true
fi
if [[ -n $end ]]; then
    check "the guest gets the power button"  'SIMGUEST POWER BUTTON PRESSED' logs/guest.log
    want=PowerOff; [[ $end == reboot ]] && want=Restart
    check "dom0 saw the desktop end ($end)"  "other guests: $want\$"  logs/log/cockpit-stderr.log
    if grep -aq 'DOM0 DID NOT FOLLOW' serial.log; then echo "DESKTOP-VERIFY: FAIL the computer followed"; rc=1; else echo "DESKTOP-VERIFY: PASS the computer followed"; fi
    grep -ah 'power: ' logs/log/cockpit-stderr.log || true
fi
grep -ahE 'guest-unlock' logs/log/init-*.log || true
grep -ahE 'SIMGUEST' logs/guest.log | tr -d '\r' || true
grep -ahE 'desktop: .* attach' logs/log/*.log || true
exit $rc
