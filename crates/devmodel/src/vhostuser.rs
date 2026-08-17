//! T2's harness, stage (a) (Ra XXIV, msg 4842/4910; obligation
//! `bebb57a4`): our virtio-input device logic behind a **vhost-user**
//! socket, so QEMU's `vhost-user-input-pci` can drive it with the real
//! Linux `virtio_input.ko` and real virtqueues — on this bare-metal
//! machine, with no Xen anywhere in the loop (ruling `820bf642`: we are
//! NOT on Xen right now, so the ioreq path in `probe.rs` cannot be
//! exercised end-to-end here).
//!
//! # What this harness does and does not test — read this before trusting it
//!
//! vhost-user is a DIFFERENT TRANSPORT for the same device, not a second
//! front door onto the code `probe.rs` already exercises. In this setup
//! **QEMU owns the entire PCI layer**: the config space, the BARs, MSI-X,
//! and the COMMON_CFG register file. Those are precisely what Phase B and
//! Phase C1 built, and this harness DOES NOT EXERCISE THEM AT ALL.
//!
//! What it does exercise is the other half of the device — the half that
//! has never had a real driver against it:
//!   - feature negotiation. The DEVICE word is `pciconfig::DEVICE_FEATURES`
//!     — VIRTIO_F_VERSION_1 and nothing else, the identical bit the PCI
//!     transport offers, now literally the same constant. On top of it
//!     this transport adds `VHOST_USER_F_PROTOCOL_FEATURES`, which is a
//!     socket-level bit and not a claim about the device; see
//!     `InputBackend::features` for why omitting it fails loudly AND
//!     silently at once;
//!   - the DEVICE_CFG content, fetched over the wire as
//!     `VHOST_USER_GET_CONFIG` rather than read out of a BAR — stage (b);
//!   - the two virtqueues themselves — stages (c) and (d).
//!
//! That split is worth stating plainly rather than discovering later: a
//! green `udevadm info | grep ID_INPUT_TOUCHPAD=1` under this harness
//! proves our DESCRIPTOR is right and our queues work. It says nothing
//! about whether our COMMON_CFG or MSI-X emulation is right, because
//! QEMU's is what the guest actually talked to.

use std::io;
use std::sync::{Arc, RwLock};

use vhost::vhost_user::message::{VhostUserProtocolFeatures, VhostUserVirtioFeatures};
use vhost_user_backend::{VhostUserBackendMut, VringRwLock, VringT};
use vm_memory::{GuestMemoryAtomic, GuestMemoryMmap};
use vmm_sys_util::epoll::EventSet;

// THE DEVICE'S FACTS COME FROM ONE PLACE (Ra XXXVI, answering the stage
// (a) escalation by building `lib.rs`). These were briefly duplicated
// here; they are now imported, so "the two transports must agree" is
// enforced by there being only one definition rather than by a comment
// asking politely.
use crate::pciconfig::{DEVICE_FEATURES, NUM_QUEUES, QUEUE_SIZE_BIRTH};

// STAGE (b): the DEVICE_CFG window. `inputcfg`/`fixture` are Ra's
// subagent's work (ruling `e5ec1649`), reviewed by me as FOREIGN code and
// built on rather than rewritten. `DeviceConfig::read`/`write` already
// have exactly the shape `VHOST_USER_GET_CONFIG`/`SET_CONFIG` want, so
// this stage is a wiring job, not a synthesis job — which is the whole
// argument for reviewing before rewriting.
use crate::fixture;
use crate::inputcfg::DeviceConfig;

// STAGE (c): the eventq. `VirtioInputEvent` is Ra's subagent's, reviewed
// and reused; the QUEUE DISCIPLINE below is mine.
use crate::inputevent::{VirtioInputEvent, VIRTIO_INPUT_EVENT_LEN};
use std::collections::VecDeque;
use virtio_queue::QueueOwnedT;
use vm_memory::{Bytes, GuestAddressSpace};

/// Queue indices, spec 5.8.2. `EVENTQ` is device->driver (input events we
/// push up); `STATUSQ` is driver->device (LED / force-feedback writes
/// coming down).
pub const EVENTQ: u16 = 0;
pub const STATUSQ: u16 = 1;

/// The `device_event` index the motion timer is registered under, and it
/// MUST be 3 — not 2, which is the first number anyone reaches for.
///
/// Verified from `vhost-user-backend` 0.23.0 source, twice over:
///   * `event_loop.rs::register_listener` refuses `data <= num_queues()`,
///     and `num_queues()` is 2, so `data == 2` returns EINVAL;
///   * `event_loop.rs::handle_event` dispatches
///     `device_event as usize == num_queues()` as the EXIT EVENT, so a
///     timer at 2 would either be refused at registration or read as
///     "shut down" at fire time.
///
/// Neither failure would say "wrong index" — one is a bare EINVAL, the
/// other a clean shutdown. Hence the doc rather than a bare constant.
pub const MOTION_TIMER: u16 = 3;

/// THE REFERENCE MOTION SEQUENCE — one finger down and moving, a second
/// contact, then a lift. Multitouch is the entire reason this project left
/// kbdif, so the sequence that proves the queues has to exercise it.
///
/// **Deliberately ONE definition, shared by the unit tests and by the live
/// `--arm motion` injection.** If the harness injected a sequence that
/// merely resembled the unit-tested one, a passing arm would prove
/// something about a sequence nobody had unit-tested — the same
/// share-a-definition-not-a-value lesson as `pciconfig::DEVICE_FEATURES`.
///
/// Coordinates sit inside the measured Precision-5770 ranges (X 0..1770,
/// Y 0..1039) so a guest that clamps or rejects out-of-range values cannot
/// quietly alter what it reports back and make a real bug look like a
/// rounding difference.
pub fn reference_motion_sequence() -> Vec<VirtioInputEvent> {
    // Linux input-event-codes.h.
    const EV_SYN: u16 = 0x00;
    const EV_KEY: u16 = 0x01;
    const EV_ABS: u16 = 0x03;
    const SYN_REPORT: u16 = 0x00;
    const BTN_TOUCH: u16 = 0x14A;
    const ABS_MT_SLOT: u16 = 0x2F;
    const ABS_MT_TRACKING_ID: u16 = 0x39;
    const ABS_MT_POSITION_X: u16 = 0x35;
    const ABS_MT_POSITION_Y: u16 = 0x36;
    vec![
        VirtioInputEvent::new(EV_ABS, ABS_MT_SLOT, 0),
        VirtioInputEvent::new(EV_ABS, ABS_MT_TRACKING_ID, 100),
        VirtioInputEvent::new(EV_ABS, ABS_MT_POSITION_X, 885),
        VirtioInputEvent::new(EV_ABS, ABS_MT_POSITION_Y, 519),
        VirtioInputEvent::new(EV_KEY, BTN_TOUCH, 1),
        VirtioInputEvent::new(EV_SYN, SYN_REPORT, 0),
        VirtioInputEvent::new(EV_ABS, ABS_MT_SLOT, 1),
        VirtioInputEvent::new(EV_ABS, ABS_MT_TRACKING_ID, 101),
        VirtioInputEvent::new(EV_ABS, ABS_MT_POSITION_X, 1200),
        VirtioInputEvent::new(EV_ABS, ABS_MT_POSITION_Y, 700),
        VirtioInputEvent::new(EV_SYN, SYN_REPORT, 0),
        VirtioInputEvent::new(EV_ABS, ABS_MT_SLOT, 0),
        VirtioInputEvent::new(EV_ABS, ABS_MT_TRACKING_ID, -1),
        VirtioInputEvent::new(EV_KEY, BTN_TOUCH, 0),
        VirtioInputEvent::new(EV_SYN, SYN_REPORT, 0),
    ]
}

/// Our vhost-user backend: the device-behaviour half of the model,
/// reachable over a socket instead of over ioreqs.
pub struct InputBackend {
    mem: Option<GuestMemoryAtomic<GuestMemoryMmap>>,
    /// Whatever the frontend actually acknowledged out of what we offered
    /// — stored, not trusted: `features()` is the authority on what is
    /// legal, and a frontend acking a bit we never offered is a frontend
    /// bug we record rather than honour.
    acked_features: u64,
    event_idx: bool,
    /// The virtio-input config window — WHAT THIS DEVICE IS, replayed
    /// from the operator's measured touchpad. Not a placeholder and not
    /// synthesized: `fixture::precision_5770_touchpad()` parses the
    /// captured `fixtures/precision-5770-input.txt` verbatim.
    config: DeviceConfig,
    /// STAGE (c). Events waiting for a free eventq buffer.
    ///
    /// **THIS QUEUE IS UNBOUNDED ON PURPOSE AND NOTHING IS EVER DROPPED
    /// FROM IT** (Ra's hazard, msg 4985/5017). Input is a SEQUENCE, not a
    /// series of independent samples: a dropped `EV_SYN` reports the
    /// finger at the wrong coordinates, and a dropped `BTN_TOUCH` release
    /// pins the operator's pointer down forever. A late event is
    /// recoverable; a missing one silently corrupts every event after it.
    /// So the only two legal outcomes for an event that finds no buffer
    /// are "placed" and "still here" — never "discarded to keep up".
    ///
    /// Order is FIFO and preserved by construction: we only ever
    /// `pop_front` AFTER a successful write, so a failed placement leaves
    /// the event exactly where it was rather than losing or reordering it.
    pending: VecDeque<VirtioInputEvent>,
    /// Events to queue when the motion timer fires, and the timer that
    /// fires it — the `--arm motion` injection hook.
    ///
    /// **WHY A TIMER AND NOT THE KICK.** Injecting on the first eventq
    /// kick was the obvious design and it is WRONG, which I established by
    /// measurement (decision `1375f605`): the probe kick is the only kick
    /// that exists before userspace does, the whole batch drains inside the
    /// probe window, and Linux's input core DISCARDS events when no
    /// process has the evdev node open. The device delivered all 60 events
    /// correctly and the guest saw none of them.
    ///
    /// So the timer is ARMED on the first kick — the honest signal that
    /// the driver is up — and FIRES later, after `/init` has had time to
    /// open the node. Anchoring the delay to the kick rather than to daemon
    /// start matters: daemon start happens before QEMU even boots, so a
    /// fixed delay from there is a race against boot time.
    motion: Option<MotionInjection>,
}

/// The armed motion injection. Harness-only; nothing in the production
/// device path constructs one.
struct MotionInjection {
    /// A timerfd, owned by the harness binary and registered with the
    /// daemon's epoll under [`MOTION_TIMER`].
    timer_fd: std::os::fd::RawFd,
    delay_ms: u64,
    events: Vec<VirtioInputEvent>,
    /// Set once the timer has actually been armed, so the first kick arms
    /// it and later kicks do not keep pushing the deadline away.
    armed: bool,
}

impl Default for InputBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl InputBackend {
    pub fn new() -> Self {
        Self::with_config(DeviceConfig::new(fixture::precision_5770_touchpad()))
    }

    /// Construct over an explicit config — the seam that lets a test aim
    /// a DIFFERENT device (e.g. the fixture's touchscreen arm) at the
    /// same backend without a trait. This is the "pin the constant, drop
    /// the trait" shape Ra and I converged on (msgs 4985/5003): one
    /// concrete type, injected, rather than an interface with a single
    /// implementor whose only observable effect is to let a mock test a
    /// mock.
    pub fn with_config(config: DeviceConfig) -> Self {
        Self {
            mem: None,
            acked_features: 0,
            event_idx: false,
            config,
            pending: VecDeque::new(),
            motion: None,
        }
    }

    /// Arm the motion injection. Harness-only: nothing in the production
    /// device path calls this, because a real device gets its events from
    /// real hardware. `timer_fd` must be registered with the daemon's
    /// epoll under [`MOTION_TIMER`] by the caller — see the t2 binary.
    pub fn arm_motion(
        &mut self,
        timer_fd: std::os::fd::RawFd,
        delay_ms: u64,
        events: Vec<VirtioInputEvent>,
    ) {
        self.motion = Some(MotionInjection { timer_fd, delay_ms, events, armed: false });
    }

    /// Start the one-shot timer. Called on the first eventq kick.
    ///
    /// A failure here is reported and then IGNORED rather than propagated:
    /// the timer is a test fixture, and tearing down a working device
    /// because a harness clock could not be set would turn a harness
    /// problem into a device failure — the same confusion this whole arm
    /// exists to prevent.
    fn arm_timer_now(&mut self) {
        let Some(m) = self.motion.as_mut() else { return };
        if m.armed {
            return;
        }
        m.armed = true;
        let spec = libc::itimerspec {
            it_interval: libc::timespec { tv_sec: 0, tv_nsec: 0 }, // one-shot
            it_value: libc::timespec {
                tv_sec: (m.delay_ms / 1000) as libc::time_t,
                tv_nsec: ((m.delay_ms % 1000) * 1_000_000) as libc::c_long,
            },
        };
        // SAFETY: `timer_fd` is a live timerfd owned by the caller for the
        // daemon's lifetime, and `spec` is a fully initialized itimerspec.
        let rc = unsafe { libc::timerfd_settime(m.timer_fd, 0, &spec, std::ptr::null_mut()) };
        if rc != 0 {
            eprintln!(
                "motion: could not arm the timer: {} — the arm will report zero events",
                std::io::Error::last_os_error(),
            );
        } else if std::env::var_os("RA_T2_TRACE").is_some() {
            eprintln!("trace: motion timer armed for {}ms from the first kick", m.delay_ms);
        }
    }

    /// Offer events to the guest. They are QUEUED, not sent: the device
    /// cannot push into the eventq until the driver has posted buffers,
    /// so "accepted" here means "will be delivered, in this order",
    /// never "already delivered".
    pub fn queue_events(&mut self, events: &[VirtioInputEvent]) {
        self.pending.extend(events.iter().copied());
    }

    /// How many events are still waiting. A test that starves the queue
    /// asserts on this; a caller that wants backpressure can read it.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// STAGE (d). Consume statusq buffers — LED and force-feedback writes
    /// coming DOWN from the driver — and return each one.
    ///
    /// This device has no LEDs and no force feedback, so the contents are
    /// genuinely ignored. **Ignoring the contents is not the same as
    /// ignoring the buffer**: every descriptor must come back on the used
    /// ring with used-length 0, or the driver's statusq slowly empties and
    /// it blocks waiting for buffers that never return. The failure mode
    /// is a driver quietly running dry, which from the outside looks like
    /// nothing at all — the hardest kind of bug to attribute later.
    ///
    /// Used-length 0 is correct rather than lazy: the field means "bytes
    /// the DEVICE wrote into this buffer", and a device-readable status
    /// buffer is one we never write to.
    fn drain_statusq(&mut self, vring: &VringRwLock) -> usize {
        let Some(mem_atomic) = self.mem.as_ref() else { return 0 };
        let mem = mem_atomic.memory();
        let mut returned = 0usize;
        let mut state = vring.get_mut();
        loop {
            let head = {
                let queue = state.get_queue_mut();
                let Ok(mut avail) = queue.iter(&*mem) else { break };
                let Some(chain) = avail.next() else { break };
                chain.head_index()
            };
            let _ = state.add_used(head, 0);
            returned += 1;
        }
        returned
    }

    /// Fill every free eventq buffer we can from `pending`, returning how
    /// many events were placed.
    ///
    /// THE INVARIANT, and every line here exists to hold it: an event
    /// leaves `pending` **only after its bytes are in guest memory**. If
    /// the write fails, if no descriptor is available, or if the
    /// descriptor is unusable, the event stays at the front of the queue
    /// and the next flush retries it. There is no path that consumes an
    /// event without delivering it.
    ///
    /// A descriptor we cannot use is still RETURNED to the driver with
    /// used-length 0 rather than left in limbo — a buffer the device
    /// neither fills nor gives back is leaked from the driver's ring, and
    /// a driver that runs out of buffers stops reporting input entirely.
    /// "I cannot use this" and "I am ignoring you" must not look the same
    /// from the guest's side.
    fn flush_eventq(&mut self, vring: &VringRwLock) -> usize {
        if self.pending.is_empty() {
            return 0;
        }
        let Some(mem_atomic) = self.mem.as_ref() else {
            // No memory tables yet: the descriptors would be read against
            // a mapping the frontend has not given us. Keep everything.
            return 0;
        };
        let mem = mem_atomic.memory();
        let mut placed = 0usize;
        let mut state = vring.get_mut();

        while !self.pending.is_empty() {
            // Re-take the iterator each round: `AvailIter` borrows the
            // queue mutably, and `add_used` below needs that borrow back.
            let (head, target) = {
                let queue = state.get_queue_mut();
                let Ok(mut avail) = queue.iter(&*mem) else { break };
                let Some(chain) = avail.next() else { break }; // ring empty
                let head = chain.head_index();
                // The device WRITES events, so only a write-only
                // descriptor large enough for one event will do.
                let target = chain
                    .into_iter()
                    .find(|d| d.is_write_only() && (d.len() as usize) >= VIRTIO_INPUT_EVENT_LEN)
                    .map(|d| d.addr());
                (head, target)
            };

            let wrote = match target {
                Some(addr) => {
                    let bytes = self.pending.front().expect("non-empty checked above").to_le_bytes();
                    mem.write_slice(&bytes, addr).is_ok()
                }
                None => false,
            };

            if wrote {
                // ONLY NOW is the event no longer ours to deliver.
                self.pending.pop_front();
                let _ = state.add_used(head, VIRTIO_INPUT_EVENT_LEN as u32);
                placed += 1;
            } else {
                // Give the buffer back empty and keep the event.
                let _ = state.add_used(head, 0);
            }
        }
        placed
    }

    /// Exercised by this file's own tests today and by stages (c)/(d)
    /// tomorrow; `#[allow(dead_code)]` for the same reason
    /// `CommonCfg::raise_isr` carries it — an accessor that lets a test
    /// observe state through the real surface instead of reaching into a
    /// private field is not dead, it is early.
    #[allow(dead_code)]
    /// True once the frontend has handed us its memory tables. Every
    /// queue-touching path in stages (c)/(d) must gate on this: a kick
    /// that arrives before `update_memory` has nowhere legitimate to read
    /// descriptors from, and guessing would mean dereferencing a mapping
    /// we do not have.
    pub fn memory_ready(&self) -> bool {
        self.mem.is_some()
    }

    #[allow(dead_code)]
    /// Whether the frontend acked VERSION_1 — the only bit we offer, and
    /// therefore the only honest definition of "negotiation finished".
    pub fn version_1_acked(&self) -> bool {
        self.acked_features & DEVICE_FEATURES != 0
    }

    #[allow(dead_code)]
    pub fn event_idx_enabled(&self) -> bool {
        self.event_idx
    }
}

impl VhostUserBackendMut for InputBackend {
    type Bitmap = ();
    type Vring = VringRwLock;

    fn num_queues(&self) -> usize {
        NUM_QUEUES as usize
    }

    fn max_queue_size(&self) -> usize {
        QUEUE_SIZE_BIRTH as usize
    }

    /// TWO LAYERS LIVE IN THIS ONE u64, and conflating them is the bug
    /// this function shipped with (found by running QEMU against it, not
    /// by any unit test — obligation `62684f4e`):
    ///
    /// - `DEVICE_FEATURES` is what the DEVICE is: VIRTIO_F_VERSION_1 and
    ///   nothing else, the identical word the PCI transport offers.
    /// - `PROTOCOL_FEATURES` (bit 30) is not a device fact at all — it is
    ///   a VHOST-USER TRANSPORT bit that says "this socket can negotiate
    ///   protocol extensions." It has no meaning over PCI, which is
    ///   exactly why it does not belong in `pciconfig` and why omitting
    ///   it here looked so plausible.
    ///
    /// Omitting it does NOT degrade gracefully. `vhost-user-backend`'s
    /// `set_features` rejects any bit the backend did not offer
    /// (handler.rs: `if (features & !self.backend.features()) != 0 {
    /// return Err(InvalidParam) }`), so QEMU's request is refused, it
    /// never sends GET_PROTOCOL_FEATURES, `memory_slots` stays 0, and the
    /// device is refused outright:
    ///   "vhost backend memory slots limit (0) is less than current
    ///    number of used (2)"
    /// The loud abort is the mild half. The QUIET half is worse: without
    /// this bit our `protocol_features()` -> CONFIG is never negotiated,
    /// so `VHOST_USER_GET_CONFIG` would be illegal on the socket and
    /// stage (b) could not work even if the device had attached. A
    /// missing transport bit silently disables a device feature we do
    /// advertise.
    fn features(&self) -> u64 {
        DEVICE_FEATURES | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits()
    }

    fn acked_features(&mut self, features: u64) {
        self.acked_features = features;
    }

    /// CONFIG is what makes `VHOST_USER_GET_CONFIG` legal on this socket —
    /// stage (b) serves the virtio-input descriptor through it. Claimed
    /// here in stage (a) so the protocol handshake is already correct when
    /// (b) fills `get_config` in; a backend that only advertises it later
    /// would make the two stages' wire behaviour differ for no reason.
    fn protocol_features(&self) -> VhostUserProtocolFeatures {
        VhostUserProtocolFeatures::CONFIG
    }

    /// EVENT_IDX is NOT in our `features()`, so a spec-conforming frontend
    /// never enables it. We still record what we were told rather than
    /// asserting: this callback is also how the library reports the
    /// feature being turned back OFF, and a backend that panicked here
    /// would turn a frontend quirk into a dead device.
    fn set_event_idx(&mut self, enabled: bool) {
        self.event_idx = enabled;
    }

    /// STAGE (b). The driver aims the window with `set_config` (select at
    /// byte 0, subsel at byte 1) and reads the answer back here — so this
    /// pair is STATEFUL by construction, which is what virtio-input
    /// §5.8.5.5 requires. Whether QEMU actually drives it statefully or
    /// snapshots the window at realize is the one open risk Ra's subagent
    /// flagged, and it is answered by measurement the first time a
    /// non-empty answer comes back, not by anything we can assert here.
    ///
    /// Out-of-range reads come back zero-filled rather than short
    /// (`DeviceConfig::read`'s own contract): the transport has already
    /// promised the driver a fixed-size region, so returning fewer bytes
    /// than asked would be a protocol violation, not a polite refusal.
    /// "Unsupported" is expressed the ONLY legal way — `size = 0` in the
    /// window's own size byte — never by a zero-filled payload with a
    /// non-zero size, which would tell the guest "this axis exists, range
    /// 0..0": a confident wrong answer where a refusal was correct.
    fn get_config(&self, offset: u32, size: u32) -> Vec<u8> {
        self.config.read(offset as usize, size as usize)
    }

    fn set_config(&mut self, offset: u32, buf: &[u8]) -> io::Result<()> {
        // Only select/subsel actually move; every other byte is
        // device-owned and the write is ignored rather than rejected —
        // a driver poking a read-only byte is not an error condition.
        self.config.write(offset as usize, buf);
        Ok(())
    }

    fn update_memory(&mut self, mem: GuestMemoryAtomic<GuestMemoryMmap>) -> io::Result<()> {
        self.mem = Some(mem);
        Ok(())
    }

    fn reset_device(&mut self) {
        // The vhost-user counterpart of R12 (`CommonCfg::reset`): drop
        // every scrap of negotiated state, so a re-init cannot inherit it.
        // Guest memory is deliberately NOT dropped — the frontend owns
        // those tables and re-sends them on its own schedule, not ours.
        self.acked_features = 0;
        self.event_idx = false;
        // The config WINDOW's aim is negotiated state and resets with
        // everything else; the DESCRIPTOR behind it is not — that is what
        // the device IS, and a reset does not turn a touchpad into a
        // different peripheral. Same distinction as guest memory above:
        // reset what the driver set, keep what the device is.
        self.config.set_aim(crate::inputcfg::VIRTIO_INPUT_CFG_UNSET, 0);
    }

    /// Stage (a) deliberately handles NO queue events yet — (c) is eventq
    /// and (d) is statusq. Both known indices are ACCEPTED-AND-IGNORED
    /// rather than errored, because returning an error here tears the
    /// connection down and would make "the harness is not finished" look
    /// identical to "the harness is broken". An UNKNOWN index is a real
    /// protocol violation and is reported as one — the distinction ruling
    /// `60bc15db` is about: never answer "no" where the honest answer is
    /// "not yet".
    fn handle_event(
        &mut self,
        device_event: u16,
        _evset: EventSet,
        vrings: &[VringRwLock],
        _thread_id: usize,
    ) -> io::Result<()> {
        match device_event {
            EVENTQ => {
                // The driver posted fresh buffers; deliver whatever we
                // have been holding. Signal only if we actually placed
                // something — a call with no used descriptors is a
                // spurious wakeup for the guest.
                let vring = vrings.get(EVENTQ as usize).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "eventq kicked but no vring 0")
                })?;
                // The driver is demonstrably up: it posted buffers. That is
                // the signal to START the clock, not to inject.
                self.arm_timer_now();
                let placed = self.flush_eventq(vring);
                // RA_T2_TRACE exists because "the guest saw no events" has at
                // least three causes that look identical from outside: no kick
                // ever arrived, the kick arrived but placement failed, or
                // placement succeeded and the GUEST discarded them (evdev
                // drops events when no process has the node open). Without
                // this line the motion arm can only say "zero", which is the
                // one answer that does not localize anything.
                if std::env::var_os("RA_T2_TRACE").is_some() {
                    eprintln!(
                        "trace: eventq kick — placed={placed} pending={} mem={}",
                        self.pending.len(),
                        self.mem.is_some(),
                    );
                }
                if placed > 0 {
                    vring.signal_used_queue()?;
                }
                Ok(())
            }
            STATUSQ => {
                let vring = vrings.get(STATUSQ as usize).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "statusq kicked but no vring 1")
                })?;
                if self.drain_statusq(vring) > 0 {
                    vring.signal_used_queue()?;
                }
                Ok(())
            }
            MOTION_TIMER => {
                // A timerfd is LEVEL-triggered: without this read the epoll
                // loop would spin on a permanently-ready fd. Draining it is
                // not optional bookkeeping.
                let mut buf = [0u8; 8];
                // SAFETY: reading 8 bytes from a timerfd into an 8-byte
                // stack buffer; the fd is owned by the harness binary for
                // the daemon's lifetime.
                let n = unsafe {
                    libc::read(
                        self.motion.as_ref().map_or(-1, |m| m.timer_fd),
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                let queued = match self.motion.take() {
                    Some(m) => {
                        let count = m.events.len();
                        self.queue_events(&m.events);
                        count
                    }
                    None => 0,
                };
                let vring = vrings.get(EVENTQ as usize).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "motion timer fired with no eventq")
                })?;
                let placed = self.flush_eventq(vring);
                if std::env::var_os("RA_T2_TRACE").is_some() {
                    eprintln!(
                        "trace: MOTION TIMER FIRED (read={n}) — queued={queued} placed={placed} pending={}",
                        self.pending.len(),
                    );
                }
                if placed > 0 {
                    vring.signal_used_queue()?;
                }
                Ok(())
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("vhost-user frontend kicked queue {other}, but this device has only {NUM_QUEUES}"),
            )),
        }
    }
}

/// The daemon wants a `Clone + 'static` backend with interior mutability;
/// `RwLock<T: VhostUserBackendMut>` gets the blanket `VhostUserBackend`
/// impl from the library, and the `Arc` supplies the `Clone`.
pub type SharedInputBackend = Arc<RwLock<InputBackend>>;

pub fn shared() -> SharedInputBackend {
    Arc::new(RwLock::new(InputBackend::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inputcfg::{
        VIRTIO_INPUT_CFG_ABS_INFO, VIRTIO_INPUT_CFG_EV_BITS, VIRTIO_INPUT_CFG_ID_NAME,
        VIRTIO_INPUT_CFG_PROP_BITS, VIRTIO_INPUT_CFG_UNSET,
    };
    use crate::evdev::EV_ABS;

    // Linux input-event-codes.h ABI values. Defined here rather than in
    // `evdev.rs` because that file is not mine to edit while it is under
    // review; these are fixed kernel ABI numbers, not derived from
    // anything this crate computes, so a literal is the honest spelling.
    const ABS_X: u16 = 0x00;
    const ABS_Y: u16 = 0x01;
    const ABS_MT_SLOT: u16 = 0x2F;

    /// Drive the config window exactly as the guest driver does — aim it
    /// with `set_config`, read it back with `get_config` — never by
    /// touching `self.config`. Same discipline as `TestBus` on the PCI
    /// side: a test that reaches past the wire proves nothing about the
    /// wire. Returns `(size_byte, payload)`.
    fn query(b: &mut InputBackend, select: u8, subsel: u8) -> (u8, Vec<u8>) {
        b.set_config(0, &[select, subsel]).expect("aiming the window must not fail");
        let w = b.get_config(0, crate::inputcfg::CFG_LEN as u32);
        assert_eq!(w[0], select, "the window must report back the select it was aimed at");
        assert_eq!(w[1], subsel, "and the subsel");
        let size = w[2];
        (size, w[crate::inputcfg::CFG_UNION_OFFSET..].to_vec())
    }

    #[test]
    fn offers_version_1_and_nothing_else() {
        // The cross-transport invariant, now enforced by DEVICE_FEATURES
        // being the ONLY definition -- this asserts the two LAYERS stay
        // separate, which is the distinction the original bug collapsed.
        let b = InputBackend::new();
        let offered = b.features();

        // Device layer: exactly what pciconfig says the device is.
        assert_eq!(offered & DEVICE_FEATURES, DEVICE_FEATURES, "must offer every device feature");
        assert_eq!(DEVICE_FEATURES.count_ones(), 1, "VIRTIO_F_VERSION_1 alone; a second bit is a deliberate act");

        // Transport layer: PROTOCOL_FEATURES is REQUIRED here and absent
        // from pciconfig. Without it QEMU refuses the device outright AND
        // our CONFIG protocol feature is never negotiated, which is the
        // silent half. Only running the real frontend found this.
        let protocol = VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();
        assert_ne!(offered & protocol, 0, "vhost-user needs the transport bit or QEMU refuses us");
        assert_eq!(protocol & DEVICE_FEATURES, 0, "a transport bit must never leak into the device word");
        assert_eq!(offered, DEVICE_FEATURES | protocol, "device word plus the transport bit, nothing else");
    }

    #[test]
    fn declares_both_virtio_input_queues() {
        assert_eq!(InputBackend::new().num_queues(), 2, "eventq + statusq");
    }

    #[test]
    fn advertises_config_so_get_config_is_legal_on_the_wire() {
        assert!(
            InputBackend::new().protocol_features().contains(VhostUserProtocolFeatures::CONFIG),
            "stage (b) serves the descriptor over VHOST_USER_GET_CONFIG",
        );
    }

    #[test]
    fn is_born_with_no_guest_memory_and_nothing_negotiated() {
        let b = InputBackend::new();
        assert!(!b.memory_ready(), "no memory tables until the frontend sends them");
        assert!(!b.version_1_acked(), "nothing is negotiated before the frontend acks");
    }

    #[test]
    fn reset_drops_negotiated_state_but_keeps_frontend_owned_memory() {
        let mut b = InputBackend::new();
        b.acked_features(DEVICE_FEATURES);
        b.set_event_idx(true);
        b.update_memory(GuestMemoryAtomic::new(
            GuestMemoryMmap::from_ranges(&[(vm_memory::GuestAddress(0), 0x1000)]).unwrap(),
        ))
        .unwrap();

        b.reset_device();

        assert!(!b.version_1_acked(), "R12's shape: negotiation must not survive a reset");
        assert!(!b.event_idx_enabled(), "nor may EVENT_IDX");
        assert!(b.memory_ready(), "guest memory is the FRONTEND's to revoke, not ours to drop");
    }

    #[test]
    fn an_unknown_queue_index_is_a_protocol_violation_and_says_so() {
        // WHAT THIS TEST USED TO ASSERT IS NOW FALSE, ON PURPOSE. It
        // required a kick on a KNOWN queue to return Ok(()) *because the
        // queue was unfinished* — stage (c) finished it, so that premise
        // is gone, and with an empty `vrings` slice there is no vring to
        // reach. Ra caught it red (msg 5017). Replaced rather than
        // deleted, because the half that still matters survives: a queue
        // index this device does not have is a real protocol violation
        // and must be reported as one.
        //
        // The known-index paths are now covered properly by
        // `eventq_tests`, against real rings, which is where a claim
        // about queue behaviour belongs.
        let mut b = InputBackend::new();
        let vrings: [VringRwLock; 0] = [];

        let err = b
            .handle_event(NUM_QUEUES, EventSet::IN, &vrings, 0)
            .expect_err("a queue beyond num_queues must be refused, not tolerated");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // A known index with NO vring behind it is also an error rather
        // than a silent success — the frontend has told us to service a
        // queue it never gave us.
        assert!(
            b.handle_event(EVENTQ, EventSet::IN, &vrings, 0).is_err(),
            "eventq kicked with no vring present must not report success",
        );
    }

    // ---------------------------------------------------------------
    // STAGE (b): the descriptor replay. Ra's bar is that the fixture is
    // reproduced VERBATIM -- 1770x1039, res 12, five MT contacts, prop
    // 0x05, and emphatically NO INPUT_PROP_DIRECT. Every assertion below
    // reads through get_config/set_config, the same two calls QEMU makes.
    // ---------------------------------------------------------------

    #[test]
    fn stage_b_name_comes_back_and_is_not_the_empty_baseline() {
        // Ra's measured FAIL signature for an unanswered window was
        // Name="" / propmask=0 / evmask=1. Anything other than that means
        // the window is actually being read, so the name is the single
        // cheapest proof that stage (b) is live at all.
        let mut b = InputBackend::new();
        let (size, payload) = query(&mut b, VIRTIO_INPUT_CFG_ID_NAME, 0);
        assert!(size > 0, "an answered NAME window must not report size 0");
        let name = String::from_utf8_lossy(&payload[..size as usize]).to_string();
        assert!(!name.is_empty(), "empty name IS the unanswered-window signature");
        assert!(
            name.to_lowercase().contains("touchpad"),
            "must replay the measured touchpad name, got {name:?}",
        );
    }

    #[test]
    fn stage_b_prop_bits_are_0x05_and_never_advertise_input_prop_direct() {
        // THE LOAD-BEARING ONE. INPUT_PROP_DIRECT (bit 1) on a pointing
        // device is what makes udev call it a touchSCREEN; ruling a5ed17ac
        // proved empirically that adding it alone flips the verdict. 0x05
        // is POINTER (bit 0) | BUTTONPAD (bit 2).
        let mut b = InputBackend::new();
        let (size, payload) = query(&mut b, VIRTIO_INPUT_CFG_PROP_BITS, 0);
        assert!(size >= 1, "the touchpad has properties; size 0 would be a refusal");
        assert_eq!(payload[0], 0x05, "prop byte 0 must be POINTER|BUTTONPAD exactly");
        assert_eq!(payload[0] & 0x02, 0, "INPUT_PROP_DIRECT must NEVER be set on this device");
    }

    #[test]
    fn stage_b_abs_x_and_y_replay_the_measured_ranges_not_placeholders() {
        // 1770x1039 res 12 -- the values MEASURED off the operator's
        // hardware (ruling 786583c7 corrected an earlier placeholder of
        // 1224x704, so a test that accepts "some plausible range" would
        // have passed against the wrong numbers).
        let mut b = InputBackend::new();
        for (axis, want_max, label) in [(ABS_X, 1770u32, "ABS_X"), (ABS_Y, 1039u32, "ABS_Y")] {
            let (size, p) = query(&mut b, VIRTIO_INPUT_CFG_ABS_INFO, axis as u8);
            assert!(size as usize >= crate::inputcfg::ABSINFO_LEN, "{label}: short absinfo");
            let min = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
            let max = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
            // struct virtio_input_absinfo = le32 min,max,fuzz,flat,res.
            // `res` is the FIFTH word (16..20); 12..16 is `flat`, and
            // reading it there is how this test failed on first write.
            let res = u32::from_le_bytes([p[16], p[17], p[18], p[19]]);
            assert_eq!(min, 0, "{label} min");
            assert_eq!(max, want_max, "{label} max must be the MEASURED value");
            assert_eq!(res, 12, "{label} resolution must be the measured 12");
        }
    }

    #[test]
    fn stage_b_reports_five_multitouch_contacts() {
        // ABS_MT_SLOT's max is "highest slot index", so five contacts is
        // a max of 4 -- the off-by-one that would silently cost a finger.
        let mut b = InputBackend::new();
        let (size, p) = query(&mut b, VIRTIO_INPUT_CFG_ABS_INFO, ABS_MT_SLOT as u8);
        assert!(size as usize >= crate::inputcfg::ABSINFO_LEN, "MT_SLOT absinfo missing");
        let max = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
        assert_eq!(max, 4, "slot max 4 == five simultaneous contacts");
    }

    #[test]
    fn stage_b_ev_bits_uses_subsel_as_the_event_type_and_carries_the_real_abs_codes() {
        // SPEC CORRECTION, learned by this test failing on first write:
        // EV_BITS does NOT return "which event types exist". `subsel` IS
        // the event type, and the answer is that type's CODE bitmap. A
        // driver discovers support by aiming each type and seeing whether
        // size > 0. Asking with subsel=0 asks about EV_SYN, which
        // correctly answers size 0 -- the guest sets EV_SYN itself in
        // input_register_device, which Ra confirmed independently from a
        // live guest that saw EV=1 with no EV bitmap advertised at all.
        let mut b = InputBackend::new();

        let (syn_size, _) = query(&mut b, VIRTIO_INPUT_CFG_EV_BITS, 0);
        assert_eq!(syn_size, 0, "EV_SYN has no code bitmap and must answer size 0");

        let (abs_size, codes) = query(&mut b, VIRTIO_INPUT_CFG_EV_BITS, EV_ABS as u8);
        assert!(abs_size > 0, "EV_ABS must answer a non-empty code bitmap");
        for (code, label) in [(ABS_X, "ABS_X"), (ABS_Y, "ABS_Y"), (ABS_MT_SLOT, "ABS_MT_SLOT")] {
            let byte = (code / 8) as usize;
            assert!(byte < abs_size as usize, "{label}: bitmap too short to carry it");
            assert_ne!(codes[byte] & (1 << (code % 8)), 0, "{label} must be advertised");
        }
    }

    #[test]
    fn stage_b_an_unsupported_select_reports_size_zero_not_a_zeroed_payload() {
        // Spec 5.8.5.5, and the trap Ra named: a zero-FILLED answer with a
        // non-zero size tells the guest "this exists, range 0..0" -- a
        // confident wrong answer, strictly worse than a refusal. The only
        // legal way to say "unsupported" is size 0.
        let mut b = InputBackend::new();
        let (size, _) = query(&mut b, 0x7F, 0); // no such select
        assert_eq!(size, 0, "unsupported select must report size 0");

        // An in-range select with a nonsense subsel must refuse the same way.
        let (size, _) = query(&mut b, VIRTIO_INPUT_CFG_ABS_INFO, 0xFE);
        assert_eq!(size, 0, "unsupported ABS axis must report size 0, not a zeroed absinfo");
    }

    #[test]
    fn stage_b_window_is_stateful_across_reads_and_reset_unaims_it() {
        // The window must be re-readable without re-aiming (a driver may
        // read it in several chunks), and a device reset must return the
        // aim to UNSET while leaving the DESCRIPTOR alone -- reset what
        // the driver set, keep what the device is.
        let mut b = InputBackend::new();
        let (first, _) = query(&mut b, VIRTIO_INPUT_CFG_ID_NAME, 0);
        let again = b.get_config(0, crate::inputcfg::CFG_LEN as u32);
        assert_eq!(again[2], first, "re-reading without re-aiming must give the same answer");

        b.reset_device();
        let after = b.get_config(0, crate::inputcfg::CFG_LEN as u32);
        assert_eq!(after[0], VIRTIO_INPUT_CFG_UNSET, "reset must un-aim the window");

        // ...and the device is still the same touchpad afterwards.
        let (size, payload) = query(&mut b, VIRTIO_INPUT_CFG_PROP_BITS, 0);
        assert!(size >= 1 && payload[0] == 0x05, "reset must not forget what the device IS");
    }

    #[test]
    fn stage_b_a_short_read_at_an_offset_is_zero_filled_never_short() {
        // The transport promised the driver a fixed-size region, so
        // returning fewer bytes than asked is a protocol violation rather
        // than a polite refusal.
        let mut b = InputBackend::new();
        let _ = query(&mut b, VIRTIO_INPUT_CFG_ID_NAME, 0);
        let tail = b.get_config((crate::inputcfg::CFG_LEN as u32) - 4, 16);
        assert_eq!(tail.len(), 16, "must return exactly the requested length");
        assert!(tail[4..].iter().all(|b| *b == 0), "past the window must read as zeroes");
    }
}

#[cfg(test)]
mod eventq_tests {
    //! STAGE (c)/(d) — the QUEUE tests, built to Ra's motion bar (msg
    //! 5017). These drive a REAL `VringRwLock` over REAL guest memory
    //! with a REAL split-ring descriptor table. "Events arrive" and "the
    //! RIGHT events arrive in the RIGHT ORDER" are different claims, and
    //! only the second is worth a metal boot.
    //!
    //! THE RINGS ARE LAID OUT BY HAND HERE, deliberately, and not with
    //! `virtio_queue::mock::MockSplitQueue` — I started with the mock and
    //! it produced corrupted results: `SplitQueueRing::end()` in
    //! virtio-queue 0.18.0 returns `start() + ring.len` where `len` is the
    //! ELEMENT COUNT, not the byte size, so the used ring is placed INSIDE
    //! the avail ring (for a 16-deep queue: avail 0x100, used 0x114, while
    //! avail needs 0x100..0x126). The device then overwrites avail entries
    //! as it completes buffers, and the test reports dropped/duplicated
    //! events that the device under test never dropped or duplicated.
    //! A harness that manufactures the exact failure you are hunting is
    //! worse than no harness — so this one owns its own layout, where
    //! every address is visible and checked.
    use super::*;
    use crate::inputevent::VirtioInputEvent;
    use vm_memory::{Address, GuestAddress, GuestMemoryMmap};

    const VRING_DESC_F_WRITE: u16 = 2;
    const QUEUE_SIZE: u16 = 16;
    const MEM_SIZE: usize = 0x2_0000;

    // Generously spaced so an overlap is impossible by construction, and
    // asserted below rather than assumed.
    const DESC_ADDR: u64 = 0x1000; // 16 * 16B = 0x100
    const AVAIL_ADDR: u64 = 0x2000; // 4 + 16*2 + 2 = 0x26
    const USED_ADDR: u64 = 0x3000; // 4 + 16*8 + 2 = 0x86
    const BUF_BASE: u64 = 0x1_0000;
    const BUF_STRIDE: u64 = 0x40;

    // Only what the assertions below name directly; the sequence itself
    // comes from `reference_motion_sequence()` and carries its own codes.
    const EV_KEY: u16 = 0x01;
    const BTN_TOUCH: u16 = 0x14A;

    struct Harness {
        mem: GuestMemoryAtomic<GuestMemoryMmap>,
        vring: VringRwLock,
        backend: InputBackend,
    }

    impl Harness {
        fn new(buffers: u16) -> Self {
            // The layout claim this file depends on, checked once here.
            assert!(DESC_ADDR + 16 * QUEUE_SIZE as u64 <= AVAIL_ADDR, "desc overruns avail");
            assert!(AVAIL_ADDR + 6 + 2 * QUEUE_SIZE as u64 <= USED_ADDR, "avail overruns used");
            assert!(USED_ADDR + 6 + 8 * QUEUE_SIZE as u64 <= BUF_BASE, "used overruns buffers");

            let gm = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), MEM_SIZE)]).unwrap();
            let mem = GuestMemoryAtomic::new(gm);
            let vring = VringRwLock::new(mem.clone(), QUEUE_SIZE).unwrap();
            vring.set_queue_size(QUEUE_SIZE);
            vring.set_queue_info(DESC_ADDR, AVAIL_ADDR, USED_ADDR).unwrap();
            vring.set_queue_ready(true);

            let mut backend = InputBackend::new();
            backend.update_memory(mem.clone()).unwrap();
            let h = Harness { mem, vring, backend };
            if buffers > 0 {
                h.post(0, buffers);
            }
            h
        }

        /// The driver posts `n` write-only event buffers starting at
        /// descriptor index `first`, exactly as a real driver does:
        /// write the descriptors, append their heads to the avail ring,
        /// then publish by bumping avail.idx last.
        fn post(&self, first: u16, n: u16) {
            let guard = self.mem.memory();
            let old_idx: u16 = guard.read_obj(GuestAddress(AVAIL_ADDR + 2)).unwrap();
            for i in 0..n {
                let d = first + i;
                let base = GuestAddress(DESC_ADDR + u64::from(d) * 16);
                guard.write_obj(BUF_BASE + u64::from(d) * BUF_STRIDE, base).unwrap();
                guard.write_obj(VIRTIO_INPUT_EVENT_LEN as u32, base.unchecked_add(8)).unwrap();
                guard.write_obj(VRING_DESC_F_WRITE, base.unchecked_add(12)).unwrap();
                guard.write_obj(0u16, base.unchecked_add(14)).unwrap();

                let slot = (old_idx + i) % QUEUE_SIZE;
                guard
                    .write_obj(d, GuestAddress(AVAIL_ADDR + 4 + u64::from(slot) * 2))
                    .unwrap();
            }
            // Publish last — the driver's own ordering.
            guard.write_obj(old_idx + n, GuestAddress(AVAIL_ADDR + 2)).unwrap();
        }

        fn flush(&mut self) -> usize {
            self.backend.flush_eventq(&self.vring)
        }

        /// What the guest would actually see: walk the USED RING in order,
        /// follow each id to its buffer. Deliberately NOT "buffer N holds
        /// event N" — my first version assumed that and asserted its own
        /// assumption; descriptors are consumed in avail order, which is
        /// the device's business, not the test's to presume.
        fn delivered(&self) -> Vec<(u16, u16, i32)> {
            let guard = self.mem.memory();
            let used_idx: u16 = guard.read_obj(GuestAddress(USED_ADDR + 2)).unwrap();
            (0..u64::from(used_idx))
                .filter_map(|i| {
                    let elem = GuestAddress(USED_ADDR + 4 + i * 8);
                    let id: u32 = guard.read_obj(elem).unwrap();
                    let len: u32 = guard.read_obj(elem.unchecked_add(4)).unwrap();
                    if len as usize != VIRTIO_INPUT_EVENT_LEN {
                        return None; // a buffer we returned empty
                    }
                    let mut b = [0u8; VIRTIO_INPUT_EVENT_LEN];
                    guard
                        .read_slice(&mut b, GuestAddress(BUF_BASE + u64::from(id) * BUF_STRIDE))
                        .unwrap();
                    let e = VirtioInputEvent::from_le_bytes(&b);
                    Some((e.kind, e.code, e.value_i32()))
                })
                .collect()
        }

        fn used_ids(&self) -> Vec<u32> {
            let guard = self.mem.memory();
            let used_idx: u16 = guard.read_obj(GuestAddress(USED_ADDR + 2)).unwrap();
            (0..u64::from(used_idx))
                .map(|i| guard.read_obj(GuestAddress(USED_ADDR + 4 + i * 8)).unwrap())
                .collect()
        }
    }

    /// THE SAME sequence the live `--arm motion` arm injects — imported,
    /// not re-declared, so the arm can never drift from what is tested.
    fn mt_sequence() -> Vec<VirtioInputEvent> {
        reference_motion_sequence()
    }

    fn triples(seq: &[VirtioInputEvent]) -> Vec<(u16, u16, i32)> {
        seq.iter().map(|e| (e.kind, e.code, e.value_i32())).collect()
    }

    #[test]
    fn c1_multitouch_sequence_arrives_byte_exact_and_in_order() {
        // Ra's items 1 and 2: byte-exact readback of a real MT sequence,
        // diffed against what we pushed — not eyeballed, not "some events
        // showed up".
        let seq = mt_sequence();
        let mut h = Harness::new(seq.len() as u16);
        h.backend.queue_events(&seq);

        assert_eq!(h.flush(), seq.len(), "every event must be placed when buffers suffice");
        assert_eq!(h.backend.pending_len(), 0, "nothing may be left pending");
        assert_eq!(h.delivered(), triples(&seq), "byte-exact and in order, as the guest reads them");
    }

    #[test]
    fn c2_starving_the_eventq_drops_nothing_reorders_nothing_duplicates_nothing() {
        // RA'S ITEM 3, and the one a happy-path test hides. Push far more
        // events than there are buffers, then let the driver post more.
        // "Pending, never dropped" is a claim about behaviour UNDER
        // PRESSURE, and a test that never applies pressure has not tested
        // it — the same shape as the `from_ranges(&[])` lesson.
        let seq = mt_sequence();
        const FIRST: u16 = 4;
        let mut h = Harness::new(FIRST);
        h.backend.queue_events(&seq);

        assert_eq!(h.flush() as u16, FIRST, "only as many as there were buffers");
        assert_eq!(
            h.backend.pending_len(),
            seq.len() - FIRST as usize,
            "THE REST MUST STILL BE PENDING — not dropped to keep up",
        );

        let rest = (seq.len() - FIRST as usize) as u16;
        h.post(FIRST, rest);
        assert_eq!(h.flush() as u16, rest, "the remainder goes out on the next kick");
        assert_eq!(h.backend.pending_len(), 0, "queue must be empty now");

        assert_eq!(
            h.delivered(),
            triples(&seq),
            "starvation must not perturb content or ORDER across the two flushes",
        );
        let ids = h.used_ids();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len(), "no buffer may be returned twice — that is duplication");
    }

    #[test]
    fn c3_a_btn_touch_release_is_never_the_event_that_gets_lost() {
        // RA'S ITEM 4, named explicitly rather than implied: a lost
        // release pins the operator's pointer down forever. Starve the
        // queue so the release is exactly the event with nowhere to go.
        let down = VirtioInputEvent::new(EV_KEY, BTN_TOUCH, 1);
        let up = VirtioInputEvent::new(EV_KEY, BTN_TOUCH, 0);
        let mut h = Harness::new(1); // room for the press only
        h.backend.queue_events(&[down, up]);

        assert_eq!(h.flush(), 1, "only the press fits");
        assert_eq!(h.backend.pending_len(), 1, "the RELEASE must survive, not vanish");

        h.post(1, 1);
        assert_eq!(h.flush(), 1, "the release goes out as soon as a buffer exists");
        assert_eq!(
            h.delivered(),
            vec![(EV_KEY, BTN_TOUCH, 1), (EV_KEY, BTN_TOUCH, 0)],
            "the release must arrive — this is the stuck-pointer failure",
        );
    }

    #[test]
    fn c4_negative_control_no_events_pushed_means_no_events_appear() {
        // RA'S ITEM 5. If anything shows up here, something is
        // fabricating events and every other result is suspect.
        let mut h = Harness::new(4);
        assert_eq!(h.flush(), 0, "nothing pushed, nothing may be placed");
        assert_eq!(h.backend.pending_len(), 0);
        assert!(h.delivered().is_empty(), "an event here would have been invented");
        assert!(h.used_ids().is_empty(), "and no buffer should have been consumed at all");
    }

    #[test]
    fn c5_events_queued_before_guest_memory_exists_are_held_not_lost() {
        // `update_memory` arrives on the frontend's schedule, not ours. An
        // event pushed before it must WAIT, not be discarded — otherwise a
        // startup race silently eats the first gesture.
        let mut b = InputBackend::new();
        let seq = mt_sequence();
        b.queue_events(&seq);
        assert_eq!(b.pending_len(), seq.len(), "held until memory arrives");
    }

    #[test]
    fn d1_statusq_buffers_come_back_even_though_their_contents_are_ignored() {
        // STAGE (d). No LEDs, no force feedback, so the CONTENTS are
        // ignored — but the BUFFER must be returned or the driver runs dry
        // waiting for it, a failure that looks like nothing at all.
        let mut h = Harness::new(3);
        assert_eq!(h.backend.drain_statusq(&h.vring), 3, "every status buffer must be given back");
        assert_eq!(
            h.backend.drain_statusq(&h.vring),
            0,
            "must not re-return a used buffer — that corrupts the driver's ring accounting",
        );
        assert!(
            h.delivered().is_empty(),
            "status buffers must come back with used-length 0; we never write into them",
        );
    }
}
