# Desktops and devices

How guests share this machine's screen, keyboard, USB devices, graphics card and
management. Everything but the keys below also works from a shell on dom0.

## Several desktops

Put a profile for each further desktop in `/var/lib/rotten-apple/guests/NAME.toml`,
with `present_on_panel = true` under `[autostart]`. In the cockpit, `O` lists them and
Enter starts or shows one.

| Keys | |
|---|---|
| Ctrl+Alt+1 to 9 | bring that desktop to the front (only while there are several) |
| Super+Shift+Esc | back to the cockpit; the desktops keep running |

Screen, keyboard and pointer always go together to the one desktop in front.

## USB devices

When something is plugged in, the desktop in front is asked about it at the top of the
panel: Ctrl+Alt+Y yes, N no, A always. `U` in the cockpit, or `rotten-apple usb`, shows
who has what, and gives and takes back. dom0 keeps keyboards, mice, sound, and the
network adapters and disks that are in use.

## PCI devices

    rotten-apple pci                       # who has what
    rotten-apple pci give 0000:01:00.0 3   # to guest 3, while it runs
    rotten-apple pci take 0000:01:00.0     # the guest's driver lets go first

The guest needs `need_iommu = true` under `[capabilities_required]`, and our
`input-clone` service running inside. `take` fails while something in the guest uses
the device; `--force` takes it anyway.

## The second graphics card

In a guest: `rotten-apple gpu request --minutes 60` waits for its turn and returns when
the card is there, `gpu release` gives it back, `gpu status` shows who has it and who
waits. The minutes are only an estimate for the others; nothing is ended when they are
over. A guest that is gone loses its turn. If the search picks the wrong card, put its
address without the function (`0000:01:00`) in `/var/lib/rotten-apple/gpu-card`.

While dom0 has a driver for that card, monitors on it show the desktop too; they go
dark while the card is lent.

## Managing the machine from a guest

`sudo rotten-apple cockpit` in a guest shows dom0's machine. The first time, somebody at
the panel has to allow it (Ctrl+Alt+Y); `U` in dom0's cockpit ends it again. Every
request is signed with the guest's own key. Such a guest sees everything, but changes
only guests that it made, and can lend USB devices only to itself and to those.

## The guests' network

Guests reach dom0 and the network outside, not each other. dom0 drops what a guest
sends under another hardware address than its own, and gives each guest a fixed
address, `10.42.0.100` plus its number.

## Closing the lid

The laptop sleeps two seconds after its lid is closed. Desktops lock their
screens, all guests stand still, and after waking they go on where they were.
Opening the lid, the power button or a key wakes it. With a monitor plugged in
it stays awake, as Ubuntu does.

- `rotten-apple sleep now` does the same by hand, `sleep now --for 60` for a
  minute, and `sleep status` says whether this computer can sleep.
- `/var/lib/rotten-apple/log/sleep.log` has a line for each sleep: how long,
  what share of it in the hardware's deepest state, what the battery lost, and
  what woke it.
- dom0's kernel needs a small module of ours to wake up (`kmod/xen-wake`),
  built for each kernel with `scripts/secureboot/wake-module.sh`. Without it
  the laptop does not sleep, and a closed lid only darkens the panel.
- **Not measured yet:** how much battery this saves under Xen.
  `scripts/sleep-test.sh` finds out. Until then, no running laptop in a bag.
