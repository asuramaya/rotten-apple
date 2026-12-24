//! Type-0 PCI config space (256 bytes — the full extent conf1 can
//! address: CONFIG_ADDRESS's register field is 6 bits, dword-aligned,
//! covering 0x00-0xFC) modeled as a writable-bits mask (wmask) per byte,
//! not a field-by-field special-cased register file (Ra XXXII, msg 1172,
//! R9/R10, citing QEMU `hw/pci/pci.c:1504-1557,1808-1822`): "a write only
//! affects writable bits" is the WHOLE mechanism. BAR sizing is NOT a
//! special case — it falls out for free the moment the wmask is
//! correct, because the guest's own write-all-ones-then-read-back probe
//! just sees whatever bits the wmask let through. No `is_this_a_sizing_
//! probe` branch exists here on purpose.
//!
//! Pure logic, no FFI, no I/O — this crate's established shape (see
//! `ioreq.rs`'s own module doc): a config-space model is exactly the
//! kind of state machine a bug hides in, so it needs to be fully
//! checkable without a domain before it's ever wired to one. This WAS
//! the foundation sitting ahead of any live traffic during E1; as of
//! Phase B, `probe.rs`'s `Devices` registers both PCI functions via
//! `map_pcidev_to_ioreq_server` and routes real `PciConfig`/`Copy`
//! ioreqs into `ConfigSpace`/`MsixState`/`CommonCfg` below — this module
//! is live, not merely pre-positioned, and stays pure/no-FFI on its own
//! merits (still fully checkable without a domain), not because nothing
//! calls it yet.
//!
//! `#![allow(dead_code)]`: every item here is exercised by this module's
//! own tests but has no call site in the live binary yet, for exactly
//! the reason above — matching `sys.rs`'s own precedent ("wide binding
//! surface; most unused at this stage").
#![allow(dead_code)]

const CONFIG_SPACE_SIZE: usize = 256;
const BAR_COUNT: usize = 6;
const BAR0_OFFSET: usize = 0x10;
const COMMAND_OFFSET: usize = 0x04;

/// One BAR's declared shape — fixed for the life of the device (BARs
/// don't change kind at runtime, only their programmed address).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarKind {
    /// Unimplemented — reads as 0, never writable.
    None,
    Io { size: u32 },
    Memory32 { size: u32, prefetchable: bool },
    /// Occupies THIS bar slot and the NEXT one (Ra XXXII: "64-bit BARs
    /// span both dwords") — the following slot in a `ConfigSpace::new`
    /// array must be [`BarKind::None`]; the high dword's storage is this
    /// BAR's, not a separate declaration.
    Memory64 { size: u64, prefetchable: bool },
}

/// Bits that are hard-wired (never writable, never masked away
/// regardless of the size-derived wmask) in a BAR's LOW dword: bit0 =
/// memory(0)/io(1), bits1-2 = type (00 = 32-bit memory, 10 = 64-bit
/// memory, meaningless for io), bit3 = prefetchable. The address bits
/// above these are what the wmask makes writable; these low bits are
/// declared by the device's shape, never programmed by the guest.
fn bar_low_fixed_bits(kind: BarKind) -> u32 {
    match kind {
        BarKind::None => 0,
        BarKind::Io { .. } => 0b0001,
        BarKind::Memory32 { prefetchable, .. } => u32::from(prefetchable) << 3,
        BarKind::Memory64 { prefetchable, .. } => (0b0100) | (u32::from(prefetchable) << 3),
    }
}

/// The writable-bits mask for a BAR's LOW dword: `!(size-1)` above the
/// hard-wired low bits, zero for [`BarKind::None`]. This one function IS
/// the entire sizing mechanism — see the module doc.
fn bar_low_wmask(kind: BarKind) -> u32 {
    match kind {
        BarKind::None => 0,
        BarKind::Io { size } => (!(size.wrapping_sub(1))) & 0xFFFF_FFFC,
        BarKind::Memory32 { size, .. } => (!(size.wrapping_sub(1))) & 0xFFFF_FFF0,
        BarKind::Memory64 { size, .. } => (!(size.wrapping_sub(1)) as u32) & 0xFFFF_FFF0,
    }
}

/// The writable-bits mask for a [`BarKind::Memory64`] BAR's HIGH dword
/// (the slot immediately after its declared one) — all 32 bits are
/// address bits up there; there is no reserved type/flag nibble in the
/// upper half the way there is in the low dword.
fn bar_high_wmask(size: u64) -> u32 {
    (!(size.wrapping_sub(1)) >> 32) as u32
}

fn write_u32_le(bytes: &mut [u8; CONFIG_SPACE_SIZE], offset: usize, value: u32) {
    bytes[offset] = (value & 0xFF) as u8;
    bytes[offset + 1] = ((value >> 8) & 0xFF) as u8;
    bytes[offset + 2] = ((value >> 16) & 0xFF) as u8;
    bytes[offset + 3] = ((value >> 24) & 0xFF) as u8;
}

/// Command register's decode-enable bits, read straight from the live
/// bytes — see [`ConfigSpace::decode_enabled`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeEnable {
    pub io: bool,
    pub memory: bool,
}

/// What a [`ConfigSpace::write`] actually changed — enough for a caller
/// to react (R10's "stop decoding the instant either bit clears", R9's
/// relocation ordering) without this module knowing anything about real
/// memory mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WriteEffect {
    pub decode_enable_changed: bool,
    pub bar_changed: bool,
}

pub struct ConfigSpace {
    bytes: [u8; CONFIG_SPACE_SIZE],
    wmask: [u8; CONFIG_SPACE_SIZE],
}

impl ConfigSpace {
    /// Build a fresh config space with the given BARs. Command's
    /// Memory/IO/Bus-Master Space Enable bits are always guest-writable;
    /// everything outside the BARs and Command defaults to wmask=0
    /// (read-only-as-whatever-was-there, i.e. 0 unless a caller pokes
    /// identity bytes in directly — vendor/device id etc. are the
    /// caller's concern, not this module's, per Ra's scope: BAR/Command
    /// wmask handling only).
    ///
    /// # Panics
    /// If a [`BarKind::Memory64`] BAR's following slot is not
    /// [`BarKind::None`] — a caller declaring the high slot separately
    /// is a programming error to catch immediately, not paper over.
    pub fn new(bars: [BarKind; BAR_COUNT]) -> Self {
        let mut wmask = [0u8; CONFIG_SPACE_SIZE];
        // Command: bit0 = I/O Space Enable, bit1 = Memory Space Enable,
        // bit2 = Bus Master Enable.
        wmask[COMMAND_OFFSET] = 0b0000_0111;

        let mut bytes = [0u8; CONFIG_SPACE_SIZE];

        let mut i = 0;
        while i < BAR_COUNT {
            match bars[i] {
                BarKind::Memory64 { size, .. } => {
                    assert!(i + 1 < BAR_COUNT, "a 64-bit BAR needs a following slot");
                    assert!(
                        matches!(bars[i + 1], BarKind::None),
                        "bar[{}] is Memory64; bar[{}] must be BarKind::None, not declared separately",
                        i, i + 1
                    );
                    write_u32_le(&mut wmask, BAR0_OFFSET + i * 4, bar_low_wmask(bars[i]));
                    write_u32_le(&mut wmask, BAR0_OFFSET + (i + 1) * 4, bar_high_wmask(size));
                    write_u32_le(&mut bytes, BAR0_OFFSET + i * 4, bar_low_fixed_bits(bars[i]));
                    i += 2;
                    continue;
                }
                other => {
                    write_u32_le(&mut wmask, BAR0_OFFSET + i * 4, bar_low_wmask(other));
                    write_u32_le(&mut bytes, BAR0_OFFSET + i * 4, bar_low_fixed_bits(other));
                }
            }
            i += 1;
        }

        Self { bytes, wmask }
    }

    /// Bake FIXED (never guest-writable) bytes into config space —
    /// vendor/device IDs, class code, capability list bytes, and so on.
    /// Private on purpose: everything written this way is a value the
    /// DEVICE'S OWN SHAPE determines, never something a guest write
    /// should be able to reach — `wmask` for these bytes stays 0, so a
    /// caller can only get at this through the specific builder methods
    /// below, never a generic "poke any byte" setter.
    fn set_fixed(&mut self, offset: usize, bytes: &[u8]) {
        self.bytes[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    /// Bake a function's identity (vendor/device ID, class code,
    /// revision, subsystem IDs, header type) into the standard type-0
    /// header fields — Phase B (Ra XXXII, msg 1178): `lspci` reads these
    /// to decide the device even exists and what it is.
    pub fn with_identity(mut self, id: &FunctionIdentity) -> Self {
        self.set_fixed(0x00, &id.vendor_id.to_le_bytes());
        self.set_fixed(0x02, &id.device_id.to_le_bytes());
        self.set_fixed(0x08, &[id.revision_id]);
        // Class code is 3 bytes at 0x09-0x0B (prog_if, subclass, base
        // class); id.class_code packs them as base<<16 | subclass<<8 |
        // prog_if, so the low 3 bytes of its little-endian form are
        // exactly (prog_if, subclass, base) in the right order.
        let class_bytes = id.class_code.to_le_bytes();
        self.set_fixed(0x09, &class_bytes[0..3]);
        self.set_fixed(0x0E, &[id.header_type]);
        self.set_fixed(0x2C, &id.subsystem_vendor_id.to_le_bytes());
        self.set_fixed(0x2E, &id.subsystem_id.to_le_bytes());
        self
    }

    /// Bake the capability list's bytes in at `start_offset`, point the
    /// Capabilities Pointer (0x34) at it, and set the Status register's
    /// Capabilities List bit (bit 4 of 0x06-0x07) — the three things
    /// that together make a capability list actually discoverable by a
    /// guest walking it the way Linux does (check Status bit 4, read
    /// Capabilities Pointer, follow `cap_next` until 0).
    pub fn with_capabilities(mut self, start_offset: u8, bytes: &[u8]) -> Self {
        self.set_fixed(start_offset as usize, bytes);
        self.set_fixed(0x34, &[start_offset]);
        let status = u16::from_le_bytes([self.bytes[0x06], self.bytes[0x07]]);
        self.set_fixed(0x06, &(status | 0x0010).to_le_bytes());
        self
    }

    /// Read `size` (1/2/4) bytes at `offset` — always whatever's
    /// currently stored; wmask only ever gates writes, never reads.
    pub fn read(&self, offset: u8, size: u32) -> u32 {
        let offset = offset as usize;
        let mut v = 0u32;
        for b in 0..size.min(4) as usize {
            let idx = (offset + b).min(CONFIG_SPACE_SIZE - 1);
            v |= u32::from(self.bytes[idx]) << (b * 8);
        }
        v
    }

    /// Write `size` (1/2/4) bytes of `value` at `offset` — ONLY the
    /// wmask-writable bits of each touched byte actually change. A
    /// guest's blind write-all-ones size probe is filtered through this
    /// SAME mask, which is the entire sizing mechanism (see module doc);
    /// there is no separate "is this a sizing write" code path.
    pub fn write(&mut self, offset: u8, size: u32, value: u32) -> WriteEffect {
        let before_command = self.bytes[COMMAND_OFFSET];
        let before_bars = self.bar_dwords();

        let offset = offset as usize;
        for b in 0..size.min(4) as usize {
            let idx = (offset + b).min(CONFIG_SPACE_SIZE - 1);
            let byte_val = ((value >> (b * 8)) & 0xFF) as u8;
            let mask = self.wmask[idx];
            self.bytes[idx] = (self.bytes[idx] & !mask) | (byte_val & mask);
        }

        WriteEffect {
            decode_enable_changed: (before_command & 0b11) != (self.bytes[COMMAND_OFFSET] & 0b11),
            bar_changed: before_bars != self.bar_dwords(),
        }
    }

    fn bar_dwords(&self) -> [u32; BAR_COUNT] {
        std::array::from_fn(|i| self.read((BAR0_OFFSET + i * 4) as u8, 4))
    }

    /// Command register's current decode-enable state, read live off
    /// `self.bytes` every call — never cached, so R10 ("stop decoding
    /// the instant either bit clears") always sees the true current
    /// value, not a snapshot that could go stale.
    pub fn decode_enabled(&self) -> DecodeEnable {
        let cmd = self.bytes[COMMAND_OFFSET];
        DecodeEnable { io: cmd & 0b01 != 0, memory: cmd & 0b10 != 0 }
    }
}

/// A function's fixed identity — everything `lspci` reads to decide the
/// device exists and what it is (Phase B, Ra XXXII msg 1178).
#[derive(Debug, Clone, Copy)]
pub struct FunctionIdentity {
    pub vendor_id: u16,
    pub device_id: u16,
    pub revision_id: u8,
    /// Packed as `(base_class << 16) | (subclass << 8) | prog_if` — the
    /// same order `lspci -n`'s class field prints in.
    pub class_code: u32,
    pub subsystem_vendor_id: u16,
    pub subsystem_id: u16,
    /// 0x00 for a normal (non-bridge, single-function) header — both
    /// Phase B functions use this.
    pub header_type: u8,
}

// ---------------------------------------------------------------------
// Capability list construction (Phase B, Ra XXXII msg 1178): four
// virtio-over-PCI capabilities (VIRTIO 1.x spec `struct virtio_pci_cap`
// / `struct virtio_pci_notify_cap`) plus one standard PCI MSI-X
// capability, chained by `cap_next` and discovered via the Capabilities
// Pointer (config offset 0x34) + Status register bit 4 — see
// `ConfigSpace::with_capabilities`.

const PCI_CAP_ID_VNDR: u8 = 0x09; // "vendor-specific" — every virtio cap uses this id
const PCI_CAP_ID_MSIX: u8 = 0x11;

const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

/// `struct virtio_pci_cap` — 16 bytes: cap_vndr(1)=0x09, cap_next(1),
/// cap_len(1)=16, cfg_type(1), bar(1), id(1, unused here), padding(2),
/// offset(4), length(4).
fn virtio_cap_bytes(cfg_type: u8, bar: u8, offset: u32, length: u32, cap_next: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0] = PCI_CAP_ID_VNDR;
    b[1] = cap_next;
    b[2] = 16;
    b[3] = cfg_type;
    b[4] = bar;
    b[8..12].copy_from_slice(&offset.to_le_bytes());
    b[12..16].copy_from_slice(&length.to_le_bytes());
    b
}

/// `struct virtio_pci_notify_cap` — a `virtio_pci_cap` (with cap_len
/// overridden to 20, its own real length) plus a trailing 4-byte
/// `notify_off_multiplier`.
fn virtio_notify_cap_bytes(bar: u8, offset: u32, length: u32, notify_off_multiplier: u32, cap_next: u8) -> [u8; 20] {
    let mut b = [0u8; 20];
    b[0..16].copy_from_slice(&virtio_cap_bytes(VIRTIO_PCI_CAP_NOTIFY_CFG, bar, offset, length, cap_next));
    b[2] = 20;
    b[16..20].copy_from_slice(&notify_off_multiplier.to_le_bytes());
    b
}

/// Standard PCI MSI-X capability — 12 bytes: cap_id(1)=0x11, cap_next(1),
/// message_control(2, bits[10:0]=table size-1, bit14=Function Mask,
/// bit15=Enable — both start clear), table_offset_bir(4, low 3 bits =
/// BAR index, rest = dword-aligned offset), pba_offset_bir(4, same
/// shape).
fn msix_cap_bytes(
    table_bar: u8, table_offset: u32,
    pba_bar: u8, pba_offset: u32,
    table_size_minus_1: u16, cap_next: u8,
) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[0] = PCI_CAP_ID_MSIX;
    b[1] = cap_next;
    b[2..4].copy_from_slice(&(table_size_minus_1 & 0x07FF).to_le_bytes());
    b[4..8].copy_from_slice(&((table_offset & !0x7) | u32::from(table_bar & 0x7)).to_le_bytes());
    b[8..12].copy_from_slice(&((pba_offset & !0x7) | u32::from(pba_bar & 0x7)).to_le_bytes());
    b
}

/// BAR0's internal layout (Phase B, Ra XXXII msg 1178) — 32 KiB MMIO,
/// windows dword-aligned and non-overlapping by construction (each is
/// exactly 0x1000 apart except the trailing PBA window).
pub const BAR0_SIZE: u32 = 0x8000;
pub const BAR0_COMMON_CFG_OFFSET: u64 = 0x0000;
pub const BAR0_ISR_CFG_OFFSET: u64 = 0x1000;
pub const BAR0_NOTIFY_CFG_OFFSET: u64 = 0x2000;
pub const BAR0_NOTIFY_OFF_MULTIPLIER: u32 = 4;
pub const BAR0_DEVICE_CFG_OFFSET: u64 = 0x3000;
pub const BAR0_MSIX_TABLE_OFFSET: u64 = 0x4000;
pub const BAR0_MSIX_PBA_OFFSET: u64 = 0x5000;

/// Config-change vector + one vector per virtqueue — virtio-input (spec
/// 5.8) declares exactly two: eventq (device->driver, index 0) and
/// statusq (driver->device, index 1, LED/force-feedback). Widened from
/// the Phase B/C1 placeholder of 2 (config + one queue) together with
/// [`NUM_QUEUES`] in the same commit, per Ra XXXIV's own confirmation of
/// this seat's earlier flag (msg 4812/1180) — the two counts are
/// coupled, so changing one without the other would be a half-correct
/// device. Nothing generates real interrupts on any vector yet (no vring
/// walk — that's later stage(s) of the T2 build), so which vector ends
/// up meaning what is not yet load-bearing.
pub const MSIX_VECTOR_COUNT: usize = 3;

const CAP_LIST_START: u8 = 0x40;

/// MSI-X Message Control: after the common, ISR, notify and device
/// capabilities (16 + 16 + 20 + 16 bytes), two bytes in. Checked by a test.
const MSIX_CONTROL_OFFSET: u8 = CAP_LIST_START + 68 + 2;

/// Assemble the five-capability chain in one pass, so the byte offsets
/// baked into `cap_next` fields and the LENGTHS used to compute them can
/// never drift apart (they're the same `u8` arithmetic, not two
/// separately-maintained numbers).
fn build_capability_list() -> Vec<u8> {
    let common_off = CAP_LIST_START;
    let common_len = 16u8;
    let isr_off = common_off + common_len;
    let isr_len = 16u8;
    let notify_off = isr_off + isr_len;
    let notify_len = 20u8;
    let device_off = notify_off + notify_len;
    let device_len = 16u8;
    let msix_off = device_off + device_len;
    let terminator = 0u8; // cap_next of the last entry — end of chain

    let mut bytes = Vec::new();
    bytes.extend_from_slice(&virtio_cap_bytes(
        VIRTIO_PCI_CAP_COMMON_CFG, 0, BAR0_COMMON_CFG_OFFSET as u32, 0x1000, isr_off,
    ));
    bytes.extend_from_slice(&virtio_cap_bytes(
        VIRTIO_PCI_CAP_ISR_CFG, 0, BAR0_ISR_CFG_OFFSET as u32, 0x1000, notify_off,
    ));
    bytes.extend_from_slice(&virtio_notify_cap_bytes(
        0, BAR0_NOTIFY_CFG_OFFSET as u32, 0x1000, BAR0_NOTIFY_OFF_MULTIPLIER, device_off,
    ));
    bytes.extend_from_slice(&virtio_cap_bytes(
        VIRTIO_PCI_CAP_DEVICE_CFG, 0, BAR0_DEVICE_CFG_OFFSET as u32, 0x1000, msix_off,
    ));
    bytes.extend_from_slice(&msix_cap_bytes(
        0, BAR0_MSIX_TABLE_OFFSET as u32, 0, BAR0_MSIX_PBA_OFFSET as u32,
        (MSIX_VECTOR_COUNT - 1) as u16, terminator,
    ));
    bytes
}

// ---------------------------------------------------------------------
// MSI-X state (R11, Ra XXXII msg 1178 — "in full"). A vector's message
// address/data only matter once it's actually sent; what R11 is really
// about is the MASK/PENDING state machine, which this models precisely:
//
//   raise() while masked         -> set PBA, do NOT send
//   set_masked(false) while PBA  -> clear PBA, DO send
//   reset()                      -> zero Table AND PBA, then RE-MASK all
//   Function Mask                -> ORs with the per-vector mask bit
//
// "ORs with" means effectively_masked = function_mask || vector.masked —
// unmasking a vector while Function Mask is still set must NOT send,
// exactly like unmasking while the vector's own bit is still set
// wouldn't.

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MsixVector {
    pub message_address: u64,
    pub message_data: u32,
    /// The vector's OWN mask bit (vector_control bit 0) — NOT the same
    /// as "effectively masked", which also accounts for Function Mask.
    pub masked: bool,
}

impl Default for MsixState {
    fn default() -> Self {
        Self::new(MSIX_VECTOR_COUNT)
    }
}

/// What happened as a result of raising an interrupt or changing a mask
/// bit — pure data, no hypercall inside this module (see the module
/// doc): whichever future code owns the real `inject_msi` call decides
/// what to do with a `Sent` outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsixOutcome {
    /// Not masked (by itself or Function Mask) — send this message now.
    Sent { address: u64, data: u32 },
    /// Masked — PBA is now set for this vector, nothing sent.
    Pending,
}

pub struct MsixState {
    vectors: Vec<MsixVector>,
    pending: Vec<bool>, // PBA, one bool per vector — simpler than real bitpacking at this scope
    function_mask: bool,
    pub enabled: bool,
}

impl MsixState {
    pub fn new(n_vectors: usize) -> Self {
        Self {
            vectors: vec![MsixVector { masked: true, ..Default::default() }; n_vectors],
            pending: vec![false; n_vectors],
            function_mask: false,
            enabled: false,
        }
    }

    /// Zero Table and PBA, then RE-MASK every vector — the exact order
    /// R11 specifies, not "clear everything" in some other order that
    /// happens to look equivalent (a reset that left a vector unmasked
    /// even briefly would be a real, if narrow, correctness gap).
    pub fn reset(&mut self) {
        for v in &mut self.vectors {
            *v = MsixVector { masked: true, ..Default::default() };
        }
        for p in &mut self.pending {
            *p = false;
        }
        self.function_mask = false;
        self.enabled = false;
    }

    fn effectively_masked(&self, vector: usize) -> bool {
        self.function_mask || self.vectors[vector].masked
    }

    /// A device-internal event wants to signal `vector` — called by
    /// whatever future code owns real event sources (not wired to
    /// anything yet in Phase B; no vring means nothing calls this today,
    /// but the state machine it drives is fully real and tested).
    pub fn raise(&mut self, vector: usize) -> MsixOutcome {
        if self.effectively_masked(vector) {
            self.pending[vector] = true;
            MsixOutcome::Pending
        } else {
            let v = self.vectors[vector];
            MsixOutcome::Sent { address: v.message_address, data: v.message_data }
        }
    }

    /// Guest wrote `vector`'s own mask bit. Unmasking with PBA already
    /// set sends immediately and clears it — UNLESS Function Mask is
    /// still set, in which case the OR still applies and nothing sends.
    pub fn set_masked(&mut self, vector: usize, masked: bool) -> Option<MsixOutcome> {
        self.vectors[vector].masked = masked;
        self.reconcile(vector)
    }

    /// Guest wrote Message Control's Function Mask bit — this can
    /// un-gate every vector at once, so it returns one outcome per
    /// vector that actually sent as a result.
    pub fn set_function_mask(&mut self, masked: bool) -> Vec<(usize, MsixOutcome)> {
        self.function_mask = masked;
        (0..self.vectors.len()).filter_map(|v| self.reconcile(v).map(|o| (v, o))).collect()
    }

    fn reconcile(&mut self, vector: usize) -> Option<MsixOutcome> {
        if !self.effectively_masked(vector) && self.pending[vector] {
            self.pending[vector] = false;
            let v = self.vectors[vector];
            Some(MsixOutcome::Sent { address: v.message_address, data: v.message_data })
        } else {
            None
        }
    }

    pub fn pending(&self, vector: usize) -> bool {
        self.pending[vector]
    }

    pub fn vector(&self, vector: usize) -> MsixVector {
        self.vectors[vector]
    }
}

// ---------------------------------------------------------------------
// COMMON_CFG (Ra XXXII msg 1180, Phase C1): the virtio 1.x device-status
// state machine, feature negotiation, and per-queue register bank that
// lives at BAR0+0x0000, inside VIRTIO_PCI_CAP_COMMON_CFG's declared
// window. Plain typed state, not a wmask model — that machinery is
// BAR-sizing-specific (see the module doc); every field below is either
// genuinely guest-writable or genuinely read-only, and `read()`/`write()`
// encode that directly through which offsets have a write arm, rather
// than through a byte mask.
//
// Three groups, and the scope fence (msg 1180) draws a hard line between
// them:
// - device_feature_select/device_feature/driver_feature_select/
//   driver_feature/device_status/config_generation: real, live state —
//   feature negotiation and the full status handshake actually work.
// - queue_select/queue_size/queue_msix_vector/queue_enable/
//   queue_notify_off: real, live PER-QUEUE state — selecting a different
//   queue actually changes what these read as.
// - queue_desc/queue_driver/queue_device: WRITE-ONLY STATE for now (msg
//   1180 point 1) — they store, round-trip, and reset correctly, but
//   nothing reads them to walk a real vring yet; that is C2's job.

pub const VIRTIO_MSI_NO_VECTOR: u16 = 0xFFFF;

/// The queue depth this crate reports before any driver negotiation —
/// arbitrary in Phase C1 (no vring is ever walked, see above), picked to
/// look like a plausible real device rather than 0. Whichever phase
/// actually allocates a vring should derive this from that allocation
/// instead of carrying this placeholder forward blind.
pub const QUEUE_SIZE_BIRTH: u16 = 256;

pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;
pub const VIRTIO_STATUS_DEVICE_NEEDS_RESET: u8 = 64;
pub const VIRTIO_STATUS_FAILED: u8 = 128;

/// The number of virtqueues `virtio_input_function` declares — TWO
/// (virtio spec 5.8): index 0 is eventq (device->driver), index 1 is
/// statusq (driver->device, LED/force-feedback). Widened from Phase
/// B/C1's placeholder of 1, together with [`MSIX_VECTOR_COUNT`] in the
/// same commit — see that constant's own doc for why they're coupled.
/// COMMON_CFG's machinery already worked for any `num_queues`; this is
/// purely a shape change, no new register logic needed.
pub const NUM_QUEUES: u16 = 2;

/// WHAT THIS DEVICE IS, as one 64-bit feature word — the single source
/// both transports read (Ra XXXVI's `lib.rs`, answering the stage (a)
/// escalation). Bit 32 is VIRTIO_F_VERSION_1 and it is the ONLY bit we
/// offer; `CommonCfg::device_feature_word` slices it for COMMON_CFG's
/// two 32-bit halves, and `vhostuser::InputBackend::features` hands the
/// same word to the vhost-user frontend.
///
/// Deliberately NOT offered: VIRTIO_F_RING_RESET (Ra XXXII msg 1180
/// point 2 — optional, real risk to commit to before queues exist) and
/// VIRTIO_RING_F_EVENT_IDX.
///
/// Anything a driver may accept must appear HERE, and nowhere else. Two
/// transports offering different features are not two doors onto one
/// device — they are two devices, and only one of them is the one we
/// ship. Note that vhost-user's `VHOST_USER_F_PROTOCOL_FEATURES` is
/// deliberately absent: it is a TRANSPORT bit with no meaning over PCI,
/// so `vhostuser` adds it to this word rather than it living here.
pub const DEVICE_FEATURES: u64 = 1 << 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QueueState {
    size: u16,
    msix_vector: u16,
    enable: u16,
    desc: u64,
    driver: u64,
    device: u64,
}

impl QueueState {
    fn birth() -> Self {
        Self {
            size: QUEUE_SIZE_BIRTH,
            msix_vector: VIRTIO_MSI_NO_VECTOR,
            enable: 0,
            desc: 0,
            driver: 0,
            device: 0,
        }
    }
}

/// Truncate `value` to `size` bytes — the read-side counterpart of every
/// merge helper below. An access width this module doesn't expect (not
/// 1/2/4) returns the value untruncated, same fallback `ioreq::read_lane`
/// already uses, rather than guessing.
fn field_read(value: u64, size: u32) -> u64 {
    match size {
        1 => value & 0xFF,
        2 => value & 0xFFFF,
        4 => value & 0xFFFF_FFFF,
        _ => value,
    }
}

fn field_write_u32(current: u32, size: u32, value: u64) -> u32 {
    let mask: u32 = match size {
        1 => 0xFF,
        2 => 0xFFFF,
        _ => 0xFFFF_FFFF,
    };
    (current & !mask) | ((value as u32) & mask)
}

fn field_write_u16(current: u16, size: u32, value: u64) -> u16 {
    let mask: u16 = if size == 1 { 0xFF } else { 0xFFFF };
    (current & !mask) | ((value as u16) & mask)
}

/// Merge a write into a 64-bit field's LOW dword, or replace the whole
/// field at once if the access is genuinely 8 bytes wide — real drivers
/// mostly do the former (spec 4.1.3.1 recommends touching each 32-bit
/// half separately), but nothing stops a caller from doing the latter.
fn merge_low_dword(current: u64, size: u32, value: u64) -> u64 {
    if size == 8 {
        value
    } else {
        u64::from(field_write_u32(current as u32, size, value)) | (current & 0xFFFF_FFFF_0000_0000)
    }
}

fn merge_high_dword(current: u64, size: u32, value: u64) -> u64 {
    (u64::from(field_write_u32((current >> 32) as u32, size, value)) << 32) | (current & 0xFFFF_FFFF)
}

/// The virtio 1.x COMMON_CFG register file — all 56 bytes (Ra XXXII msg
/// 1180). Byte offsets in `read()`/`write()` match `struct virtio_pci_
/// common_cfg` from the VIRTIO 1.x spec exactly (the same struct Linux's
/// `virtio_pci_modern.c` compiles against) — this IS the spec's fixed
/// wire format, not something discovered at runtime, the same way the
/// MSI-X table entry's field offsets (+0/+4/+8/+12) are a fixed struct
/// the T1 test already hardcodes rather than looking up.
pub struct CommonCfg {
    device_feature_select: u32,
    driver_feature_select: u32,
    /// Indexed by `driver_feature_select & 1` — what the DRIVER has
    /// written into each 32-bit half of the 64-bit feature space so far.
    driver_feature: [u32; 2],
    config_msix_vector: u16,
    num_queues: u16,
    device_status: u8,
    /// Counts the changes we make to DEVICE_CFG
    /// ([`PciFunction::config_event`]).
    config_generation: u8,
    queue_select: u16,
    queues: Vec<QueueState>,
    isr_status: u8,
    last_notified_queue: Option<u16>,
    /// What this device offers, VERSION_1 included.
    features: u64,
}

impl CommonCfg {
    pub fn new(num_queues: u16) -> Self {
        Self::with_features(num_queues, DEVICE_FEATURES)
    }

    pub fn with_features(num_queues: u16, features: u64) -> Self {
        Self {
            features,
            device_feature_select: 0,
            driver_feature_select: 0,
            driver_feature: [0, 0],
            config_msix_vector: VIRTIO_MSI_NO_VECTOR,
            num_queues,
            device_status: 0,
            config_generation: 0,
            queue_select: 0,
            queues: vec![QueueState::birth(); num_queues as usize],
            isr_status: 0,
            last_notified_queue: None,
        }
    }

    pub fn device_status(&self) -> u8 {
        self.device_status
    }

    /// Tell the driver the device has given up; it must reset us.
    pub fn set_needs_reset(&mut self) {
        self.device_status |= VIRTIO_STATUS_DEVICE_NEEDS_RESET;
    }

    /// The driver's rings, for each queue it enabled.
    pub fn layouts(&self) -> Vec<Option<crate::virtqueue::QueueLayout>> {
        self.queues.iter().map(|q| (q.enable != 0).then_some(crate::virtqueue::QueueLayout {
            size: q.size, desc: q.desc, avail: q.driver, used: q.device,
        })).collect()
    }

    /// The MSI-X vector the driver chose for `queue`, if any.
    pub fn queue_vector(&self, queue: usize) -> Option<usize> {
        let v = self.queues.get(queue)?.msix_vector;
        (v != VIRTIO_MSI_NO_VECTOR).then_some(v as usize)
    }

    /// The MSI-X vector the driver chose for configuration changes, if any.
    pub fn config_vector(&self) -> Option<usize> {
        let v = self.config_msix_vector;
        (v != VIRTIO_MSI_NO_VECTOR).then_some(v as usize)
    }

    fn current_queue(&self) -> Option<&QueueState> {
        self.queues.get(self.queue_select as usize)
    }

    fn current_queue_mut(&mut self) -> Option<&mut QueueState> {
        self.queues.get_mut(self.queue_select as usize)
    }

    /// Bits 32-63 of the 64-bit feature space, the only word we ever
    /// offer anything in: bit 0 of it (global bit 32) is
    /// VIRTIO_F_VERSION_1, and NOTHING else — explicitly not bit 8
    /// (global bit 40, VIRTIO_F_RING_RESET; Ra XXXII msg 1180 point 2:
    /// optional, real risk to commit to before queues exist). Bits 0-31
    /// (select=0) offer nothing at all.
    fn device_feature_word(&self) -> u32 {
        match self.device_feature_select {
            0 => self.features as u32,
            1 => (self.features >> 32) as u32,
            // The spec defines no word beyond 1; answer 0 rather than
            // wrapping back to a word we do offer.
            _ => 0,
        }
    }

    /// Only bits we actually offered may end up ACCEPTED — anything else
    /// in `driver_feature` is a driver bug (Ra XXXII msg 1180 point 2,
    /// the spec's own FEATURES_OK validation requirement).
    fn accepted_features_are_a_subset_of_offered(&self) -> bool {
        let offered_low = self.features as u32;
        let offered_high = (self.features >> 32) as u32;
        (self.driver_feature[0] & !offered_low) == 0 && (self.driver_feature[1] & !offered_high) == 0
    }

    /// R12 in full (Ra XXXII msg 1180 point 3): a `device_status` write
    /// of 0 resets EVERYTHING this register file owns back to its birth
    /// values, not just the status byte — otherwise a re-init would
    /// silently inherit stale queue geometry from before the reset.
    fn reset(&mut self) {
        self.device_feature_select = 0;
        self.driver_feature_select = 0;
        self.driver_feature = [0, 0];
        self.config_msix_vector = VIRTIO_MSI_NO_VECTOR;
        self.device_status = 0;
        self.queue_select = 0;
        for q in &mut self.queues {
            *q = QueueState::birth();
        }
        self.isr_status = 0;
        self.last_notified_queue = None;
    }

    /// `device_status`'s write path is where R12's reset and the
    /// FEATURES_OK validation both live — everything else in this
    /// register file is plain storage.
    fn write_device_status(&mut self, new_status: u8) {
        if new_status == 0 {
            self.reset();
            return;
        }
        let features_ok_before = self.device_status & VIRTIO_STATUS_FEATURES_OK != 0;
        self.device_status = new_status;
        let features_ok_now = self.device_status & VIRTIO_STATUS_FEATURES_OK != 0;
        if features_ok_now && !features_ok_before && !self.accepted_features_are_a_subset_of_offered() {
            // Spec step 6's whole purpose: the driver accepted something
            // we never offered — refuse by clearing the bit straight
            // back off, so the driver's own mandatory re-read sees the
            // refusal.
            self.device_status &= !VIRTIO_STATUS_FEATURES_OK;
        }
    }

    /// Read `size` bytes at `offset` (relative to this register file's
    /// own base, i.e. BAR0+0x0000). `_` covers both the reserved tail of
    /// the capability's declared 0x1000 window (0x38..0x1000) and any
    /// genuinely unrecognized offset — both correctly answered as
    /// unclaimed (all-ones), the same convention as the rest of this
    /// module.
    pub fn read(&self, offset: u64, size: u32) -> u64 {
        let q = self.current_queue();
        match offset {
            0x00 => field_read(u64::from(self.device_feature_select), size),
            0x04 => field_read(u64::from(self.device_feature_word()), size),
            0x08 => field_read(u64::from(self.driver_feature_select), size),
            0x0C => field_read(u64::from(self.driver_feature[(self.driver_feature_select & 1) as usize]), size),
            0x10 => field_read(u64::from(self.config_msix_vector), size),
            0x12 => field_read(u64::from(self.num_queues), size),
            0x14 => field_read(u64::from(self.device_status), size),
            0x15 => field_read(u64::from(self.config_generation), size),
            0x16 => field_read(u64::from(self.queue_select), size),
            0x18 => field_read(u64::from(q.map_or(0, |q| q.size)), size),
            0x1A => field_read(u64::from(q.map_or(VIRTIO_MSI_NO_VECTOR, |q| q.msix_vector)), size),
            0x1C => field_read(u64::from(q.map_or(0, |q| q.enable)), size),
            // notify_off: fixed 1:1 with the queue's own index — see
            // `PciFunction`'s NOTIFY_CFG doc for why that's the whole
            // mechanism, not a lookup.
            0x1E => field_read(u64::from(self.queue_select), size),
            0x20 if size == 8 => q.map_or(0, |q| q.desc),
            0x20 => field_read(q.map_or(0, |q| q.desc) & 0xFFFF_FFFF, size),
            0x24 => field_read(q.map_or(0, |q| q.desc) >> 32, size),
            0x28 if size == 8 => q.map_or(0, |q| q.driver),
            0x28 => field_read(q.map_or(0, |q| q.driver) & 0xFFFF_FFFF, size),
            0x2C => field_read(q.map_or(0, |q| q.driver) >> 32, size),
            0x30 if size == 8 => q.map_or(0, |q| q.device),
            0x30 => field_read(q.map_or(0, |q| q.device) & 0xFFFF_FFFF, size),
            0x34 => field_read(q.map_or(0, |q| q.device) >> 32, size),
            _ => crate::ioreq::all_ones_response(size),
        }
    }

    /// Write `size` bytes of `value` at `offset` — the register-file
    /// counterpart to `read()`. Read-only fields (device_feature,
    /// num_queues, config_generation, queue_notify_off) simply have no
    /// arm here, so a write to their bytes is silently ignored — the
    /// "plain state, no wmask" shape Ra asked for (msg 1180's design-
    /// continuity note), just enforced by dispatch instead of a byte
    /// mask. A `queue_select` beyond `num_queues` makes every per-queue
    /// arm below a no-op (`current_queue_mut()` returns `None`) rather
    /// than indexing out of bounds.
    pub fn write(&mut self, offset: u64, size: u32, value: u64) {
        match offset {
            0x00 => self.device_feature_select = field_write_u32(self.device_feature_select, size, value),
            0x08 => self.driver_feature_select = field_write_u32(self.driver_feature_select, size, value),
            0x0C => {
                let idx = (self.driver_feature_select & 1) as usize;
                self.driver_feature[idx] = field_write_u32(self.driver_feature[idx], size, value);
            }
            0x10 => self.config_msix_vector = field_write_u16(self.config_msix_vector, size, value),
            0x14 => self.write_device_status(value as u8),
            0x16 => self.queue_select = field_write_u16(self.queue_select, size, value),
            0x18 => {
                if let Some(q) = self.current_queue_mut() {
                    q.size = field_write_u16(q.size, size, value);
                }
            }
            0x1A => {
                if let Some(q) = self.current_queue_mut() {
                    q.msix_vector = field_write_u16(q.msix_vector, size, value);
                }
            }
            0x1C => {
                if let Some(q) = self.current_queue_mut() {
                    q.enable = field_write_u16(q.enable, size, value) & 1;
                }
            }
            0x20 => {
                if let Some(q) = self.current_queue_mut() {
                    q.desc = merge_low_dword(q.desc, size, value);
                }
            }
            0x24 => {
                if let Some(q) = self.current_queue_mut() {
                    q.desc = merge_high_dword(q.desc, size, value);
                }
            }
            0x28 => {
                if let Some(q) = self.current_queue_mut() {
                    q.driver = merge_low_dword(q.driver, size, value);
                }
            }
            0x2C => {
                if let Some(q) = self.current_queue_mut() {
                    q.driver = merge_high_dword(q.driver, size, value);
                }
            }
            0x30 => {
                if let Some(q) = self.current_queue_mut() {
                    q.device = merge_low_dword(q.device, size, value);
                }
            }
            0x34 => {
                if let Some(q) = self.current_queue_mut() {
                    q.device = merge_high_dword(q.device, size, value);
                }
            }
            _ => {} // read-only fields and the reserved tail of the window
        }
    }

    /// Read-then-clear the ISR status byte (spec 4.1.4.5: reading it
    /// clears every bit) — the whole byte, regardless of `size` (a real
    /// driver only ever reads this as one byte; `field_read` degrades
    /// any other width the same harmless way the rest of this module
    /// already does for an unusual access width).
    fn isr_read_and_clear(&mut self, size: u32) -> u64 {
        let v = self.isr_status;
        self.isr_status = 0;
        field_read(u64::from(v), size)
    }

    /// NOTIFY_CFG's whole job in this phase (Ra XXXII msg 1180 point 4):
    /// accept the write, remember which queue it named, do nothing else.
    /// The spec says the VALUE written IS the queue's own index,
    /// regardless of which byte offset within the notify window the
    /// driver's `queue_notify_off * notify_off_multiplier` arithmetic
    /// landed on — so this doesn't need to know the offset at all.
    fn notify(&mut self, value: u64) {
        self.last_notified_queue = Some(value as u16);
    }

    /// Test/future-event-source hook — see `Devices::raise_input_vector`
    /// for the identical reasoning: nothing in this phase has a real
    /// event source that sets ISR status (no vring, no DEVICE_CFG
    /// writer), but the read-to-clear MECHANISM above still needs to be
    /// exercised through the real dispatch path, not by reaching into
    /// this struct's private field. `#[allow(dead_code)]` for the same
    /// reason as that precedent.
    #[allow(dead_code)]
    pub fn raise_isr(&mut self, bits: u8) {
        self.isr_status |= bits;
    }

    /// Same reasoning as `raise_isr` — lets a test (or a future caller)
    /// observe NOTIFY_CFG's recorded state without reaching into a
    /// private field.
    #[allow(dead_code)]
    pub fn last_notified_queue(&self) -> Option<u16> {
        self.last_notified_queue
    }
}

/// One PCI function: its config space, its MSI-X state, and its
/// COMMON_CFG register file. Bundled together because BAR0's MMIO
/// dispatch needs all three — config space to know whether Memory Space
/// is even enabled, MSI-X state to answer the table/PBA windows, COMMON_
/// CFG for everything else a virtio driver touches inside BAR0.
pub struct PciFunction {
    pub config: ConfigSpace,
    pub msix: MsixState,
    pub common_cfg: CommonCfg,
    /// The device-specific config window; empty reads as unclaimed.
    pub device_cfg: Vec<u8>,
}

impl PciFunction {
    /// A config-space write, including the MSI-X enable and mask bits.
    pub fn config_write(&mut self, offset: u8, size: u32, value: u32) -> Vec<MsixOutcome> {
        self.config.write(offset, size, value);
        if self.msix.vectors.is_empty() {
            return Vec::new();
        }
        let control = self.config.read(MSIX_CONTROL_OFFSET, 2);
        self.msix.enabled = control & 0x8000 != 0;
        self.msix.set_function_mask(control & 0x4000 != 0).into_iter().map(|(_, o)| o).collect()
    }

    /// Set `bits` in the first word of DEVICE_CFG, virtio-gpu's `events_read`.
    /// The driver clears them through the second. The caller interrupts it.
    pub fn config_event(&mut self, bits: u8) {
        if let Some(b) = self.device_cfg.first_mut() { *b |= bits; }
        self.common_cfg.config_generation = self.common_cfg.config_generation.wrapping_add(1);
    }

    /// Read `size` bytes at `bar_offset` (an offset WITHIN BAR0, already
    /// translated from the guest-physical address by the caller).
    /// COMMON_CFG and ISR_CFG are real as of Phase C1 (Ra XXXII msg
    /// 1180); DEVICE_CFG stays a deliberate stub — virtio-input's
    /// select/subsel config window is Phase D's job, explicitly out of
    /// this phase's scope fence — so it still reads as all-ones, same as
    /// an unclaimed region. NOTIFY_CFG has no defined read semantics in
    /// the spec either, so it falls into the same all-ones catch-all.
    pub fn mmio_read(&mut self, bar_offset: u64, size: u32) -> u64 {
        if (BAR0_COMMON_CFG_OFFSET..BAR0_ISR_CFG_OFFSET).contains(&bar_offset) {
            self.common_cfg.read(bar_offset - BAR0_COMMON_CFG_OFFSET, size)
        } else if bar_offset == BAR0_ISR_CFG_OFFSET {
            self.common_cfg.isr_read_and_clear(size)
        } else if (BAR0_DEVICE_CFG_OFFSET..BAR0_MSIX_TABLE_OFFSET).contains(&bar_offset) && !self.device_cfg.is_empty() {
            let at = (bar_offset - BAR0_DEVICE_CFG_OFFSET) as usize;
            (0..size.min(8) as usize)
                .fold(0, |v, i| v | u64::from(self.device_cfg.get(at + i).copied().unwrap_or(0)) << (8 * i))
        } else if (BAR0_MSIX_TABLE_OFFSET..BAR0_MSIX_PBA_OFFSET).contains(&bar_offset) {
            self.msix_table_read(bar_offset - BAR0_MSIX_TABLE_OFFSET, size)
        } else if bar_offset >= BAR0_MSIX_PBA_OFFSET {
            self.msix_pba_read(bar_offset - BAR0_MSIX_PBA_OFFSET, size)
        } else {
            crate::ioreq::all_ones_response(size)
        }
    }

    /// Write `size` bytes of `value` at `bar_offset`. Returns the
    /// outcomes of any vector this write actually unmasked with a
    /// pending interrupt (see [`MsixState::set_masked`]) — empty for
    /// every other kind of write, including the still-stubbed DEVICE_CFG
    /// range.
    pub fn mmio_write(&mut self, bar_offset: u64, size: u32, value: u64) -> Vec<MsixOutcome> {
        if (BAR0_COMMON_CFG_OFFSET..BAR0_ISR_CFG_OFFSET).contains(&bar_offset) {
            self.common_cfg.write(bar_offset - BAR0_COMMON_CFG_OFFSET, size, value);
            Vec::new()
        } else if (BAR0_NOTIFY_CFG_OFFSET..BAR0_DEVICE_CFG_OFFSET).contains(&bar_offset) {
            self.common_cfg.notify(value);
            Vec::new()
        } else if (BAR0_MSIX_TABLE_OFFSET..BAR0_MSIX_PBA_OFFSET).contains(&bar_offset) {
            self.msix_table_write(bar_offset - BAR0_MSIX_TABLE_OFFSET, size, value)
        } else {
            // Of DEVICE_CFG only virtio-gpu's `events_clear` is writable.
            if bar_offset == BAR0_DEVICE_CFG_OFFSET + 4 && let Some(b) = self.device_cfg.first_mut() {
                *b &= !(value as u8);
            }
            // PBA is read-only from the guest's side (it reflects OUR
            // state, the guest never sets pending bits itself).
            Vec::new()
        }
    }

    fn msix_table_read(&self, offset_in_table: u64, size: u32) -> u64 {
        let vector = (offset_in_table / 16) as usize;
        let field_offset = offset_in_table % 16;
        if vector >= self.msix.vectors.len() {
            return crate::ioreq::all_ones_response(size);
        }
        let v = self.msix.vector(vector);
        let vector_control: u32 = u32::from(v.masked);
        let word = match field_offset {
            0 => (v.message_address & 0xFFFF_FFFF) as u32,
            4 => (v.message_address >> 32) as u32,
            8 => v.message_data,
            12 => vector_control,
            _ => return crate::ioreq::all_ones_response(size), // mid-field access; not modeled
        };
        crate::ioreq::read_lane(word, 0, size)
    }

    // `size` isn't part of the field logic below — every field here is
    // read/written as a plain 4-byte register regardless of the guest's
    // access width, same as the rest of this table's fields.
    fn msix_table_write(&mut self, offset_in_table: u64, _size: u32, value: u64) -> Vec<MsixOutcome> {
        let vector = (offset_in_table / 16) as usize;
        let field_offset = offset_in_table % 16;
        if vector >= self.msix.vectors.len() {
            return Vec::new();
        }
        match field_offset {
            0 => {
                let mut v = self.msix.vector(vector);
                v.message_address = (v.message_address & 0xFFFF_FFFF_0000_0000) | (value & 0xFFFF_FFFF);
                self.msix.vectors[vector] = v;
                Vec::new()
            }
            4 => {
                let mut v = self.msix.vector(vector);
                v.message_address = (v.message_address & 0xFFFF_FFFF) | ((value & 0xFFFF_FFFF) << 32);
                self.msix.vectors[vector] = v;
                Vec::new()
            }
            8 => {
                self.msix.vectors[vector].message_data = value as u32;
                Vec::new()
            }
            12 => {
                let masked = value & 0x1 != 0;
                self.msix.set_masked(vector, masked).into_iter().collect()
            }
            _ => Vec::new(),
        }
    }

    fn msix_pba_read(&self, offset_in_pba: u64, size: u32) -> u64 {
        // One bit per vector, packed into 32-bit words — word `w` covers
        // vectors [32w, 32w+31].
        let word_index = (offset_in_pba / 4) as usize;
        let mut word: u32 = 0;
        for bit in 0..32 {
            let vector = word_index * 32 + bit;
            if vector < self.msix.pending.len() && self.msix.pending[vector] {
                word |= 1 << bit;
            }
        }
        crate::ioreq::read_lane(word, 0, size)
    }
}

/// `00:00.0` — a minimal PCI host bridge: class 0x0600, no BARs, no
/// capabilities (Ra XXXII msg 1178: "class 0x0600, minimal"). This is
/// CONVENTION, not a verified kernel requirement — Ra's own correction,
/// msg 1180: `pci_scan_slot` handles each slot independently as far as
/// either of us has checked, so 00:01.0 would likely be found with or
/// without a device at slot 0. Kept anyway because it's what every real
/// machine looks like and costs nothing; if someone needs to know
/// whether it can be deleted, the answer is "probably, but neither of us
/// has verified it," not "no."
pub fn host_bridge_function() -> PciFunction {
    let identity = FunctionIdentity {
        vendor_id: 0x1AF4, // virtio's own PCI vendor ID — this bridge is ours, not a real chipset's
        device_id: 0x0000,
        revision_id: 0x01,
        class_code: 0x06_00_00, // base=0x06 (bridge), subclass=0x00 (host bridge), prog_if=0x00
        subsystem_vendor_id: 0x1AF4,
        subsystem_id: 0x0000,
        header_type: 0x00,
    };
    let config = ConfigSpace::new([BarKind::None; BAR_COUNT]).with_identity(&identity);
    PciFunction { config, msix: MsixState::new(0), common_cfg: CommonCfg::new(0), device_cfg: Vec::new() }
}

/// `00:01.0` — virtio-input (Ra XXXII msg 1178): vendor 0x1AF4, device
/// 0x1040+18=0x1052 (the virtio 1.0 device-id convention: 0x1040 + the
/// virtio device-type number; 18 is virtio-input's), class 0x0980
/// (input, other). `bar0_base` is the guest-physical address BAR0
/// answers at — derived from `HVM_BELOW_4G_MMIO_START`, never a literal
/// (see `probe.rs`'s registration site for why).
pub fn virtio_input_function(bar0_base: u32) -> PciFunction {
    // base=0x09 (input device), subclass=0x80 (other), prog_if=0x00
    virtio_function(18, 0x09_80_00, bar0_base, NUM_QUEUES, DEVICE_FEATURES, Vec::new())
}

/// The virtio-gpu function: class 0x0380, "display, other".
pub fn virtio_gpu_function(bar0_base: u32, features: u64, config: &[u8]) -> PciFunction {
    virtio_function(crate::gpu::VIRTIO_ID_GPU, 0x03_80_00, bar0_base, NUM_QUEUES, DEVICE_FEATURES | features, config.to_vec())
}

/// The virtio-snd function: class 0x0401, "multimedia, audio".
pub fn virtio_sound_function(bar0_base: u32, config: &[u8]) -> PciFunction {
    virtio_function(crate::sound::VIRTIO_ID_SOUND, 0x04_01_00, bar0_base, crate::sound::QUEUES, DEVICE_FEATURES, config.to_vec())
}

/// A USB 3 controller, [`crate::xhci`]. The identity is QEMU's generic one,
/// which its owners gave out for this: no driver has special cases for it.
pub fn usb_function(bar0_base: u32) -> PciFunction {
    let identity = FunctionIdentity {
        vendor_id: 0x1B36, device_id: 0x000D, revision_id: 1, class_code: 0x0C_03_30,
        subsystem_vendor_id: 0x1AF4, subsystem_id: 0x1100, header_type: 0,
    };
    let mut bars = [BarKind::None; BAR_COUNT];
    bars[0] = BarKind::Memory32 { size: crate::xhci::BAR_SIZE, prefetchable: false };
    let mut config = ConfigSpace::new(bars).with_identity(&identity);
    config.write(BAR0_OFFSET as u8, 4, bar0_base);
    // Where every other device of ours has it, so that it works the same.
    let msix = msix_cap_bytes(0, crate::xhci::MSIX_TABLE as u32, 0, crate::xhci::MSIX_PBA as u32, 0, 0);
    let mut config = config.with_capabilities(MSIX_CONTROL_OFFSET - 2, &msix);
    config.wmask[MSIX_CONTROL_OFFSET as usize + 1] = 0xC0;
    config.set_fixed(0x60, &[0x30]); // USB 3.0
    PciFunction { config, msix: MsixState::new(1), common_cfg: CommonCfg::new(0), device_cfg: Vec::new() }
}

/// Every device we present has three vectors. A driver that would like one
/// per queue and cannot have that uses one for all queues.
fn virtio_function(virtio_id: u16, class_code: u32, bar0_base: u32, queues: u16, features: u64, device_cfg: Vec<u8>) -> PciFunction {
    let identity = FunctionIdentity {
        vendor_id: 0x1AF4,
        device_id: 0x1040 + virtio_id,
        revision_id: 0x01,
        class_code,
        subsystem_vendor_id: 0x1AF4,
        subsystem_id: virtio_id, // the virtio device-type number itself, per convention
        header_type: 0x00,
    };
    let mut bars = [BarKind::None; BAR_COUNT];
    bars[0] = BarKind::Memory32 { size: BAR0_SIZE, prefetchable: false };
    let mut config = ConfigSpace::new(bars).with_identity(&identity);
    // Program BAR0 to its derived base immediately: a PVH guest has no
    // firmware to do it, so the device starts already placed.
    config.write(BAR0_OFFSET as u8, 4, bar0_base);
    let mut config = config.with_capabilities(CAP_LIST_START, &build_capability_list());
    config.wmask[MSIX_CONTROL_OFFSET as usize + 1] = 0xC0; // Enable, Function Mask
    PciFunction {
        config,
        msix: MsixState::new(MSIX_VECTOR_COUNT),
        common_cfg: CommonCfg::with_features(queues, features),
        device_cfg,
    }
}

/// An abstract memory-mapping action — this module has no real address
/// space to map/unmap (no vring, no MMIO backing yet; see the module
/// doc), so [`bar_relocation_order`] returns DATA describing the correct
/// order, for whichever future code does the real `mmap`/`munmap`-
/// equivalent to apply verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocationAction {
    Map { base: u64, size: u64 },
    Unmap { base: u64, size: u64 },
}

/// The correct order to apply a BAR address change: map the NEW range
/// before unmapping the OLD one, NEVER the reverse (Ra XXXII, msg 1172,
/// R9). An unclaimed access in the gap between the two routes to Xen's
/// own null_handler (`emulate.c:85-124,334-342` — all-ones reads,
/// dropped writes) either way, so the window itself is benign; there is
/// simply no reason to get the order wrong when getting it right costs
/// nothing. Returns actions only for transitions that actually matter:
/// nothing to unmap if decode was off before, nothing to map if decode
/// is off now, nothing at all if the base and enable state didn't
/// actually change.
pub fn bar_relocation_order(
    size: u64,
    old_base: u64,
    old_decode_enabled: bool,
    new_base: u64,
    new_decode_enabled: bool,
) -> Vec<RelocationAction> {
    if old_base == new_base && old_decode_enabled == new_decode_enabled {
        return Vec::new();
    }
    let mut actions = Vec::new();
    if new_decode_enabled {
        actions.push(RelocationAction::Map { base: new_base, size });
    }
    if old_decode_enabled {
        actions.push(RelocationAction::Unmap { base: old_base, size });
    }
    actions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msix_control_is_where_the_capability_says() {
        let mut f = virtio_gpu_function(0xF000_0000, 2, &[1, 0, 0, 0, 5]);
        assert_eq!(f.config.read(MSIX_CONTROL_OFFSET - 2, 1), u32::from(PCI_CAP_ID_MSIX));
        assert_eq!(f.config.read(0, 4), 0x1050_1AF4);
        // Linux: enable with everything masked, then unmask the function.
        f.msix.raise(1);
        assert!(f.config_write(MSIX_CONTROL_OFFSET, 2, 0xC002).is_empty());
        assert!(f.msix.enabled);
        assert_eq!(f.config.read(MSIX_CONTROL_OFFSET, 2), 0xC002, "the table size is not writable");
        f.msix.set_masked(1, false);
        assert_eq!(f.config_write(MSIX_CONTROL_OFFSET, 2, 0x8000).len(), 1, "the held interrupt goes out");
        assert_eq!(f.mmio_read(BAR0_DEVICE_CFG_OFFSET + 4, 4), 5);
        assert_eq!(f.mmio_read(BAR0_DEVICE_CFG_OFFSET, 4), 1);
        assert_eq!(f.mmio_read(BAR0_COMMON_CFG_OFFSET + 4, 4), 2, "offers its own features");
    }

    #[test]
    fn an_event_stays_until_the_driver_clears_it() {
        let mut f = virtio_gpu_function(0xF000_0000, 2, &[0; 16]);
        assert_eq!(f.common_cfg.config_vector(), None);
        f.mmio_write(BAR0_COMMON_CFG_OFFSET + 0x10, 2, 0);
        assert_eq!(f.common_cfg.config_vector(), Some(0));
        f.config_event(1);
        assert_eq!(f.mmio_read(BAR0_COMMON_CFG_OFFSET + 0x15, 1), 1);
        f.mmio_write(BAR0_DEVICE_CFG_OFFSET, 4, 0); // read-only
        assert_eq!(f.mmio_read(BAR0_DEVICE_CFG_OFFSET, 4), 1);
        f.mmio_write(BAR0_DEVICE_CFG_OFFSET + 4, 4, 1);
        assert_eq!((f.mmio_read(BAR0_DEVICE_CFG_OFFSET, 4), f.mmio_read(BAR0_DEVICE_CFG_OFFSET + 4, 4)), (0, 0));
    }

    #[test]
    fn unimplemented_bars_read_as_zero_and_reject_every_write() {
        let mut cs = ConfigSpace::new([BarKind::None; BAR_COUNT]);
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0);
        cs.write(BAR0_OFFSET as u8, 4, 0xFFFF_FFFF);
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0, "wmask=0 must reject every bit");
    }

    #[test]
    fn memory32_bar_sizing_falls_out_of_the_wmask_with_no_special_case() {
        let mut bars = [BarKind::None; BAR_COUNT];
        bars[0] = BarKind::Memory32 { size: 0x1000, prefetchable: false }; // 4 KiB
        let mut cs = ConfigSpace::new(bars);

        // Declared shape is visible immediately: memory (bit0=0),
        // 32-bit (bits1-2=00), not prefetchable (bit3=0) — all zero here.
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0);

        // The guest's classic size probe: write all-ones, read back.
        cs.write(BAR0_OFFSET as u8, 4, 0xFFFF_FFFF);
        let readback = cs.read(BAR0_OFFSET as u8, 4);
        // size=0x1000 -> low 12 bits fixed at 0, bits 3-0 also fixed
        // (type/flag, not size-related) -> only bits 31-12 writable.
        assert_eq!(readback, 0xFFFF_F000);
    }

    #[test]
    fn memory32_bar_prefetchable_bit_is_fixed_not_programmed() {
        let mut bars = [BarKind::None; BAR_COUNT];
        bars[0] = BarKind::Memory32 { size: 0x1000, prefetchable: true };
        let mut cs = ConfigSpace::new(bars);
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0b1000, "prefetchable bit set from the start");
        cs.write(BAR0_OFFSET as u8, 4, 0); // guest tries to clear it
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0b1000, "not writable, must not change");
    }

    #[test]
    fn io_bar_sizing_masks_the_two_reserved_low_bits_not_four() {
        let mut bars = [BarKind::None; BAR_COUNT];
        bars[0] = BarKind::Io { size: 0x20 }; // 32 bytes
        let mut cs = ConfigSpace::new(bars);
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0b01, "io indicator bit set from the start");
        cs.write(BAR0_OFFSET as u8, 4, 0xFFFF_FFFF);
        // size=0x20 -> low 5 bits size-determined, but only bits 0-1 are
        // the reserved io type bits; bits 2-4 ARE part of the writable
        // address space once masked by size, so only bits 4-0 clear.
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0xFFFF_FFE1);
    }

    #[test]
    fn memory64_bar_spans_both_dwords_with_the_high_half_fully_writable() {
        let mut bars = [BarKind::None; BAR_COUNT];
        bars[0] = BarKind::Memory64 { size: 0x2_0000_0000, prefetchable: true }; // 8 GiB
        bars[1] = BarKind::None; // consumed by bars[0], must stay None
        let mut cs = ConfigSpace::new(bars);

        // Low dword: memory(0) + 64-bit(10) + prefetchable(1) = 0b1100.
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0b1100);
        assert_eq!(cs.read((BAR0_OFFSET + 4) as u8, 4), 0, "high dword starts at 0");

        cs.write(BAR0_OFFSET as u8, 4, 0xFFFF_FFFF);
        cs.write((BAR0_OFFSET + 4) as u8, 4, 0xFFFF_FFFF);
        // size = 8 GiB = 0x2_0000_0000 -> alignment requires bits 0-32
        // of the 64-bit address to be zero. All 32 of those bits live in
        // the low dword (entirely size-masked to 0 except the fixed type
        // bits); bit 32 is the low bit of the HIGH dword — the only
        // address bit up there still masked off. Everything above it
        // (bits 33-63) is genuinely free, hence "fully writable" isn't
        // quite literal at 8 GiB — a size where NO high-dword bit is
        // constrained (e.g. 4 GiB) would look identical to size=0 here,
        // which is why this test picks a size that actually clips one.
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0b1100);
        assert_eq!(cs.read((BAR0_OFFSET + 4) as u8, 4), 0xFFFF_FFFE);
    }

    #[test]
    #[should_panic(expected = "must be BarKind::None")]
    fn declaring_both_slots_of_a_64_bit_bar_separately_panics_immediately() {
        let mut bars = [BarKind::None; BAR_COUNT];
        bars[0] = BarKind::Memory64 { size: 0x1000, prefetchable: false };
        bars[1] = BarKind::Memory32 { size: 0x1000, prefetchable: false }; // wrong
        let _ = ConfigSpace::new(bars);
    }

    #[test]
    fn narrow_writes_at_a_sub_dword_offset_only_touch_their_own_byte() {
        let mut bars = [BarKind::None; BAR_COUNT];
        bars[0] = BarKind::Memory32 { size: 0x1000, prefetchable: false };
        let mut cs = ConfigSpace::new(bars);
        cs.write(BAR0_OFFSET as u8, 4, 0xFFFF_FFFF);
        let full = cs.read(BAR0_OFFSET as u8, 4);
        // A single byte write at offset+2 must only affect that byte's
        // bits of the already-set BAR, not clobber the whole dword.
        cs.write((BAR0_OFFSET + 2) as u8, 1, 0x00);
        let after = cs.read(BAR0_OFFSET as u8, 4);
        assert_eq!(after, full & !0x00FF_0000);
    }

    #[test]
    fn command_register_enable_bits_are_writable_and_read_live() {
        let mut cs = ConfigSpace::new([BarKind::None; BAR_COUNT]);
        assert_eq!(cs.decode_enabled(), DecodeEnable { io: false, memory: false });
        cs.write(COMMAND_OFFSET as u8, 2, 0b011);
        assert_eq!(cs.decode_enabled(), DecodeEnable { io: true, memory: true });
        cs.write(COMMAND_OFFSET as u8, 2, 0b000);
        assert_eq!(cs.decode_enabled(), DecodeEnable { io: false, memory: false });
    }

    #[test]
    fn write_effect_reports_decode_enable_and_bar_changes_independently() {
        let mut bars = [BarKind::None; BAR_COUNT];
        bars[0] = BarKind::Memory32 { size: 0x1000, prefetchable: false };
        let mut cs = ConfigSpace::new(bars);

        let effect = cs.write(COMMAND_OFFSET as u8, 2, 0b10);
        assert!(effect.decode_enable_changed);
        assert!(!effect.bar_changed);

        let effect = cs.write(BAR0_OFFSET as u8, 4, 0xABCD_E000);
        assert!(!effect.decode_enable_changed);
        assert!(effect.bar_changed);

        let effect = cs.write(BAR0_OFFSET as u8, 4, 0xABCD_E000);
        assert!(!effect.bar_changed, "writing the same value again is not a change");
    }

    #[test]
    fn bar_relocation_order_always_maps_before_unmapping() {
        let actions = bar_relocation_order(0x1000, 0x1000, true, 0x2000, true);
        assert_eq!(actions, vec![
            RelocationAction::Map { base: 0x2000, size: 0x1000 },
            RelocationAction::Unmap { base: 0x1000, size: 0x1000 },
        ]);
    }

    #[test]
    fn bar_relocation_order_from_disabled_only_maps_nothing_to_unmap() {
        let actions = bar_relocation_order(0x1000, 0, false, 0x2000, true);
        assert_eq!(actions, vec![RelocationAction::Map { base: 0x2000, size: 0x1000 }]);
    }

    #[test]
    fn bar_relocation_order_to_disabled_only_unmaps_nothing_to_map() {
        let actions = bar_relocation_order(0x1000, 0x1000, true, 0x2000, false);
        assert_eq!(actions, vec![RelocationAction::Unmap { base: 0x1000, size: 0x1000 }]);
    }

    #[test]
    fn bar_relocation_order_is_empty_when_nothing_actually_changed() {
        let actions = bar_relocation_order(0x1000, 0x1000, true, 0x1000, true);
        assert_eq!(actions, Vec::new());
    }
}
