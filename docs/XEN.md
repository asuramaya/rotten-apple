# XEN.md — the dom0 ⇄ guest contract for the pill family

Status: **dom0-half draft** (Ra, 2026-07-21). Co-authored with Alfred (guest
half via Tantra's `sutra_xen`). Grounded in rulings `4733c22a` (seam) as
amended by operator override `bc309afd` / decision `9e17401d` (RA owns the
sensor layer; no pill code in dom0).

This document is the **interface**, not the implementation. The pill seats
build against it; rotten-apple implements the dom0 side behind it. Where a
method is marked *contract-only*, the shape is frozen but the code is pending
— clients may code against it with fixtures today.

---

## 1. The architecture, in one paragraph

Under the hypervisor, a guest sees almost no hardware: no hwmon, no RAPL, no
fans, no `platform_profile`, a bare `vif` for a NIC, and a balloon-moved
`MemTotal`. rotten-apple's **own** middleware reads the hardware the guest
can't and exposes it through **one seam** — `host.telemetry` (read) and a
small set of privileged actuation methods (write) on **orchestratord**. Every
pill — phanspeed, coldspot, RAMstein, ByeByte, gestalt, kast — is a **peer
client** of that seam. None owns it. **No pill code ever runs in dom0**: dom0
is the trust root, and a pill living there would both pollute it and make
every other pill depend on it. phanspeed is not special — it reads
`host.telemetry` like RAMstein reads balloon truth, and its mission/policy
brain stays guest-side deciding what to *request*.

Result: **one seam, one owner (RA), N independent clients, zero cross-pill
dependency.**

---

## 2. Transport

The crossing is the existing orchestratord channel over the guest bridge
(`10.42.0.1`, the fabric), under the **connection-trust split** (`ffd1a2d`):

- **Reads are UNAUTHENTICATED** (ruling `4115d9ad`). `host.telemetry` is
  non-sensitive host truth; a guest may poll it freely, **before it holds a
  node key** — requiring a key to read fan RPM is friction with no security
  benefit, and a guest cannot harm anything by reading. This is the resolved
  answer to the earlier §2/§5 ambiguity, and it matches `sutra_xen`'s coded
  unauthenticated fetch. **Writes** (§4) require the node key.
  *(Future: a multi-tenant posture with untrusted agent microvms MAY gate
  telemetry per-envelope — `ssid` is the one mildly-sensitive field — but for
  the primary desktop guest, unauthenticated read stands.)*
- The family idiom is preserved **guest-side**: `sutra_xen` polls
  `host.telemetry`, caches it to a local atomic-rename `status.json`, and the
  pills read that file exactly as they read any other `status.json` today.
  Only the *source* of the bytes changed; the peercred + atomic-rename idiom
  is untouched. **Not** xenstore (racy, size-bounded), **not** 9p.

---

## 3. `host.telemetry` — the read seam (IMPLEMENTED)

JSON-RPC method `host.telemetry`, no params. Returns a single document.
Every field is **absence-tolerant**: a machine without fans/battery/wifi
reports `[]`/`null`, never an error (the census portability bar, `484f756`).
The canonical example — **the mock every pill suite tests against** — is
`docs/host-telemetry.example.json`; drift between it and this schema is a
diffable fact, not a bug report (Alfred's ask).

```jsonc
{
  "platform_profile": "performance",              // string | null
  "platform_profile_choices": ["cool","quiet","balanced","performance"],
  "package_temp_c": 68.05,                         // f32 | null (x86_pkg_temp)
  "cpu_power_w": 28.4,                             // f32 | null — actual RAPL package draw (phanspeed's headline)
  "cpu_energy_uj": 123456789,                      // u64 | null — raw intel-rapl:0 counter (self-derive across polls)
  "cpu_power_limit_w": 45.0,                       // f32 | null — RAPL PL1 (constraint_0_power_limit_uw)
  "turbo_enabled": true,                           // bool | null — READ-only; CONTROL is RA-local (§4)
  "epp": "balance_performance",                    // string | null — energy_performance_preference; same posture
  "fans": [                                        // [] on a fanless host
    { "label": "Processor Fan", "rpm": 2800 }
  ],
  "battery": {                                     // null on a desktop w/ no mains fact
    "capacity_pct": 72,                            // u32 | null
    "status": "Discharging",                       // Charging|Discharging|Full|… | null
    "power_w": 8.5,                                // f32 | null (power_now µW→W)
    "on_ac": false,                                // bool | null (mains `online`)
    "energy_now_wh": 42.1,                         // f32 | null (energy_now µWh→Wh)
    "energy_full_wh": 84.0,                        // f32 | null (energy_full µWh→Wh)
    "remaining_min": 297                           // u32 | null — Endure's break-even; derived when discharging
  },
  "wifis": [                                       // [] if no wireless radio — ARRAY (coldspot's multi-radio steer/bond)
    { "iface": "wlan0",
      "ssid": "MyNet",                             // string | null — coldspot's per-network policy KEYS on this
      "signal_dbm": -51,                           // i32 | null (/proc/net/wireless level)
      "link_quality": 61.0,                        // f32 | null
      "band_mhz": 5180,                            // u32 | null (iw link freq)
      "channel": 36,                               // u32 | null (derived from freq)
      "active": true }                             // bool — associated (has a data line)
  ],
  "gpus": [
    { "bdf": "0000:01:00.0", "sm_clock_mhz": 210, "max_sm_clock_mhz": 1710,
      "temp_c": 52, "util_pct": 100, "throttled": true,
      "power_w": 8.0,                              // f32 | null — nvidia-smi power.draw
      "runtime_status": "active" }                 // string | null — active|suspended (asleep ≠ throttled)
  ]
}
```

Per-consumer:
- **phanspeed** — `cpu_power_w` (headline), `cpu_power_limit_w`,
  `platform_profile*`, `turbo_enabled`, `epp`, `package_temp_c`, `fans`,
  `battery` (8.5 W / on-battery + `remaining_min` for Endure's break-even
  gauge), `gpus[]` (`power_w`, `throttled`, `runtime_status` distinguishing
  asleep from throttled).
- **coldspot** — `wifis[]` (the −51 dBm / quality relay AND `ssid` its policy
  keys on AND per-radio steer/bond; the guest has no radio at all).
- **RAMstein** — balloon totals are **guest-local sysfs**
  (`/sys/devices/system/xen_memory/xen_memory0`), read directly, **not** via
  this seam. No contract dependency; listed only so no one re-adds it here.
- **ByeByte** — `disk_backing` is **deferred** (see §7): thin-provisioning
  truth is a dom0 storage-backing fact that needs the storage-guest context.

Source of record: `rotten_apple_detect::telemetry::HostTelemetry` (sysfs
readers are `probe_at(root)`-testable; command parses — RAPL dual-sample,
`iw link`, nvidia-smi — are pure functions over captured output), shaped for
the wire in `orchestratord::dispatch::host_telemetry_json`.

---

## 4. Actuation — the write methods (CONTRACT-ONLY)

Telemetry is a read; some pills **write** (phanspeed sets fan curves, power
caps, `platform_profile`). dom0 accepts actuation from a guest, **doubly
gated**:

- **WHO** — the caller authenticates by its Ed25519 **node key** (untrusted
  transport requires a signed request; see §5). No key, no write.
- **WHETHER** — rotten-apple's **own policy envelope** decides at the
  hardware. This replaces phanspeed's former `pin_decision`: the *policy*
  lives in RA middleware now; the pill only decides what to *ask*.

Methods (privileged by construction — orchestratord's allow-list is
fail-closed, so anything not in the read set requires auth):

| method | params | effect |
|---|---|---|
| `power.platform_profile.set` | `{ "profile": "balanced" }` | set ACPI profile (must be in `*_choices`) |
| `power.fan.curve` | `{ "curve": [[temp_c,rpm],…] }` | set a fan curve (envelope-bounded) |
| `power.pin` / `power.unpin` | `{ "mission","ttl_s","owner" }` / `{}` | pin/unpin a power state (transport spec `ea54d904`) |

The policy envelope MAY refuse (e.g. GPU-passthrough create on battery, per
the phanspeed contract) — refusal is a first-class response, not an error.

**Turbo / EPP are deliberately NOT actuation rows** (ruling `4115d9ad`). They
are dom0 facts, exposed READ-only in §3 so a pill can *display* accurate host
state, but their CONTROL is RA-local policy — subsumed into
`power.platform_profile.set` + the envelope, never a direct guest lever. This
is the operator's forcing-function line: the pill sees turbo/EPP, it does not
set them. (Consequence for the family: the direct turbo/EPP *write* code is
removed from phanspeed; the *display* stays, now sourced from `host.telemetry`.)

---

## 5. Node-key provisioning (CONTRACT-ONLY)

dom0 owns both the TPM and the guest create, so **dom0 provisions the guest's
node identity**: at guest-create it mints the guest's Ed25519 key and
TPM-seals it (the path orchestratord already uses for its own node key),
dropping the sealed handle where `sutra_xen` reads it. **Timing**: minted at
create, *activated lazily* on the first actuation request. **Reads need no
key at all** (§2 ruling `4115d9ad`) — telemetry works from first boot; only
**writes** wait on the key. Full spec tracked in thread `3e7af071`
(guest-mode) — this contract only fixes *that dom0 mints it*.

---

## 6. Device lease — gestalt's camera (usbip, blessed)

usbip is the blessed bridge for a guest that needs a physical device dom0
owns (proven with the YubiKey seal transport). It is a **revocable lease**
under the envelope model, never a permanent grant: dom0 exports the device,
the guest attaches via `vhci-hcd`, and the grant is runtime-reversible.
**Caveat**: a UVC camera is isochronous/bandwidth-heavy where the YubiKey was
a trickle HID — usbip works but adds latency + CPU; **virtio-video** is the
eventual upgrade. `uinput` (gestalt's synthetic input) stays guest-local.

---

## 7. Open items (tracked, not blocking the guest half)

- `disk_backing` telemetry field — thin-provisioning / backing-store pressure
  for ByeByte. Deferred until the storage-guest / CITY profile lands (Thoth
  convergence, thread `90159a9b`); shape TBD, will extend §3.
- Actuation implementation — the write methods are contract-only; the sensor
  READ seam (§3) is implemented first, actuation second.
- **Suite residency**: phanspeed's test suite runs **guest-side against
  fixture telemetry** (the seam is mockable by construction — `probe_at` over
  a fixture root). The bare-metal boot is reserved for RA middleware's *own*
  hardware e2e (Ra's suite), not the pills'.

---

## 8. Division of labor

| | owner |
|---|---|
| `host.telemetry` schema + readers | **rotten-apple** (this doc §3) |
| actuation methods + policy envelope | **rotten-apple** (§4) |
| node-key minting + sealing | **rotten-apple** (§5) |
| device-lease verbs | **rotten-apple** (§6) |
| `sutra_xen` guest module (virt-detect, xen-surface readers, `status.json` cache) | **pill family** (Tantra) |
| each pill's client logic + mission brain | **pill family** (per-seat) |
