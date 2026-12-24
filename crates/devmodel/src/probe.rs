//! The unsafe FFI shell — E1's actual ioreq-server sequence (msg 1165).
//! Most of what's here is orchestration against a live domain and stays
//! untested per Ra XXXII's own original instruction — a fake dom0/Xen
//! handle would just assert that a mock agrees with itself. The one
//! exception is [`UncompletedIoreq`]: its completion/Drop-fallback logic
//! only ever touches a raw `*mut sys::ioreq`, and `complete_slot`
//! doesn't care whether that pointer came from a real mapped page or a
//! plain heap allocation — so its tests exercise the REAL completion
//! code path against a fake slot, not a rewritten mock of it (see
//! `uncompleted_ioreq_tests`).
//!
//! Structure: three RAII guards (`Handles`, `IoreqServer`, `MappedPage`)
//! so a failure during SETUP — before the fork described below —
//! unwinds through normal `Drop`, in the reverse order they were
//! acquired ("clean teardown on SIGINT/SIGTERM... a leaked ioreq server
//! on a live domain is a mess I do not want to debug later" — msg 1165).
//!
//! **Two processes, not one, once setup finishes (Ra XXXIV, msg
//! 3641/thread `dbac6d21`).** Xen's `wait_for_io()` has no timeout, and
//! `ioreq_server_disable()` does not wake blocked waiters — so if the
//! process servicing requests dies with one outstanding (`SIGKILL`, OOM,
//! a segfault), NO in-process code runs at all, and R1's `catch_unwind`
//! plus `UncompletedIoreq`'s `Drop` guard — both real, both correct —
//! are defeated by construction, because Drop only runs on a normal
//! unwind within the SAME process. `run()` forks once setup is complete.
//! The server has to be enabled before that, because Xen only publishes
//! the event channel ports then, so start this against a guest that is
//! still paused: until the fork there is no reaper. The
//! worker (child) gets `PR_SET_PDEATHSIG(SIGTERM)`, maps its own page,
//! and services requests exactly as this file always has; the reaper
//! does nothing but `waitpid()`, and on ANY worker exit — clean or not —
//! walks every per-vcpu slot, completes anything still outstanding
//! through the REAL `complete_slot` path (R3/R4 hold across the process
//! boundary too), notifies the matching evtchn, and only then lets its
//! own `server`/`page`/`handles` drop, tearing the whole thing down
//! exactly once. See `fork_and_reap`'s own doc for why the WORKER must
//! `std::process::exit` rather than ever `return` from `run()` normally.

use crate::ioreq::{self, DecodedIoreq, RawIoreqFields};
use crate::pciconfig;
use crate::sys;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

/// Set by the SIGINT/SIGTERM handler — async-signal-safe (one atomic
/// store, nothing else). The event loop polls this every wakeup instead
/// of blocking forever on a single evtchn fd, so a Ctrl-C is noticed
/// within one poll timeout, not only on the next hypervisor event.
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn on_shutdown_signal(_sig: std::os::raw::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGINT, on_shutdown_signal as *const () as usize);
        libc::signal(libc::SIGTERM, on_shutdown_signal as *const () as usize);
    }
}

/// `errno` as of the last failing libc/Xen call, rendered the way this
/// codebase renders every other syscall failure (see submit.rs / key_
/// bridge.rs) — `strerror`-shaped, not a bare number.
fn last_os_error() -> std::io::Error {
    std::io::Error::last_os_error()
}

/// The three library handles E1 needs, RAII-closed in Drop. `xch` (libxc)
/// is optional in principle — it exists only to read the domain's vcpu
/// count — but E1 cannot proceed without it, so failure to open it is
/// fatal same as the other two.
pub(crate) struct Handles {
    pub(crate) dmod: *mut sys::xendevicemodel_handle,
    fmem: *mut sys::xenforeignmemory_handle,
    pub(crate) xce: *mut sys::xenevtchn_handle,
    pub(crate) xch: *mut sys::xc_interface,
}

impl Handles {
    pub(crate) fn open() -> Result<Self, String> {
        // SAFETY: logger=NULL is explicitly sanctioned (msg 1165: "logger
        // may be NULL") — none of these three return anything beyond a
        // plain errno on failure, unlike libxl's opaque-error-via-logger-
        // only pattern (see backend-xen/src/ctx.rs), so nothing is lost
        // by skipping the xtl logger dance here.
        let dmod = unsafe { sys::xendevicemodel_open(ptr::null_mut(), 0) };
        if dmod.is_null() {
            return Err(format!("xendevicemodel_open: {}", last_os_error()));
        }
        let fmem = unsafe { sys::xenforeignmemory_open(ptr::null_mut(), 0) };
        if fmem.is_null() {
            let e = format!("xenforeignmemory_open: {}", last_os_error());
            unsafe { sys::xendevicemodel_close(dmod) };
            return Err(e);
        }
        let xce = unsafe { sys::xenevtchn_open(ptr::null_mut(), 0) };
        if xce.is_null() {
            let e = format!("xenevtchn_open: {}", last_os_error());
            unsafe {
                sys::xenforeignmemory_close(fmem);
                sys::xendevicemodel_close(dmod);
            }
            return Err(e);
        }
        let xch = unsafe { sys::xc_interface_open(ptr::null_mut(), ptr::null_mut(), 0) };
        if xch.is_null() {
            let e = format!("xc_interface_open: {}", last_os_error());
            unsafe {
                sys::xenevtchn_close(xce);
                sys::xenforeignmemory_close(fmem);
                sys::xendevicemodel_close(dmod);
            }
            return Err(e);
        }
        Ok(Self { dmod, fmem, xce, xch })
    }

    /// `max_vcpu_id` for `domid` — the highest vcpu index the ioreq page
    /// holds a slot for. Fails loudly if the domain doesn't exist: this
    /// IS the "safe to run when the domid does not exist" requirement —
    /// it's the very first domain-specific call E1 makes.
    pub(crate) fn max_vcpu_id(&self, domid: u32) -> Result<u32, String> {
        let mut info: sys::xc_domaininfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe { sys::xc_domain_getinfo_single(self.xch, domid, &mut info) };
        if rc != 0 {
            return Err(format!(
                "xc_domain_getinfo_single(domid={domid}): {} — does that domain exist?",
                last_os_error()
            ));
        }
        Ok(info.max_vcpu_id)
    }

    /// Does the domain exist, and is it not being destroyed?
    pub(crate) fn is_alive(&self, domid: u32) -> bool {
        const DYING: u32 = 1; // XEN_DOMINF_dying
        // SAFETY: a live handle and a valid out-pointer.
        unsafe {
            let mut info: sys::xc_domaininfo_t = std::mem::zeroed();
            sys::xc_domain_getinfo_single(self.xch, domid, &mut info) == 0 && info.flags & DYING == 0
        }
    }

    /// Wait up to `timeout_ms` for an event channel; returns its port, already
    /// unmasked. None on a timeout or a signal.
    pub(crate) fn next_event(&self, timeout_ms: i32) -> Result<Option<sys::evtchn_port_t>, String> {
        // SAFETY: a live handle throughout, and a valid pollfd.
        unsafe {
            let mut pfd = libc::pollfd { fd: sys::xenevtchn_fd(self.xce), events: libc::POLLIN, revents: 0 };
            let n = libc::poll(&mut pfd, 1, timeout_ms);
            if n < 0 {
                let e = last_os_error();
                return if e.kind() == std::io::ErrorKind::Interrupted { Ok(None) } else { Err(format!("poll: {e}")) };
            }
            if n == 0 || pfd.revents & libc::POLLIN == 0 {
                return Ok(None);
            }
            let port = sys::xenevtchn_pending(self.xce);
            if port < 0 {
                return Err(format!("xenevtchn_pending: {}", last_os_error()));
            }
            sys::xenevtchn_unmask(self.xce, port as sys::evtchn_port_t);
            Ok(Some(port as sys::evtchn_port_t))
        }
    }
}

impl Drop for Handles {
    fn drop(&mut self) {
        // SAFETY: each handle was either never opened (fn returned Err
        // before reaching here, guard never constructed) or opened
        // successfully above — every close below is on a live handle.
        unsafe {
            sys::xc_interface_close(self.xch);
            sys::xenevtchn_close(self.xce);
            sys::xenforeignmemory_close(self.fmem);
            sys::xendevicemodel_close(self.dmod);
        }
    }
}

/// The created ioreq server — Drop disables it and destroys it, in that
/// order, so dom0 never leaves an enabled-but-being-torn-down server
/// dangling (msg 1165: "a leaked ioreq server on a live domain is a mess
/// I do not want to debug later").
pub(crate) struct IoreqServer<'a> {
    handles: &'a Handles,
    domid: u32,
    pub(crate) id: sys::ioservid_t,
    enabled: bool,
}

impl<'a> IoreqServer<'a> {
    /// The one call msg 1165 singles out: "if THIS fails, my source read
    /// was wrong. Stop, report, do not work around it." No retry, no
    /// fallback — the caller surfaces this verbatim.
    pub(crate) fn create(handles: &'a Handles, domid: u32) -> Result<Self, String> {
        let mut id: sys::ioservid_t = 0;
        let rc = unsafe {
            sys::xendevicemodel_create_ioreq_server(
                handles.dmod,
                domid as sys::domid_t,
                sys::HVM_IOREQSRV_BUFIOREQ_OFF as std::os::raw::c_int,
                &mut id,
            )
        };
        if rc != 0 {
            return Err(format!(
                "xendevicemodel_create_ioreq_server: {} — the plan's §2.5 source \
                 read said this cannot fail for a PVH domain. It did. Stop here; \
                 this is the finding, not a bug to work around.",
                last_os_error()
            ));
        }
        Ok(Self { handles, domid, id, enabled: false })
    }

    pub(crate) fn map_port_range(&self, start: u16, end: u16) -> Result<(), String> {
        let rc = unsafe {
            sys::xendevicemodel_map_io_range_to_ioreq_server(
                self.handles.dmod,
                self.domid as sys::domid_t,
                self.id,
                sys::XEN_DMOP_IO_RANGE_PORT as std::os::raw::c_int,
                u64::from(start),
                u64::from(end),
            )
        };
        if rc != 0 {
            return Err(format!(
                "xendevicemodel_map_io_range_to_ioreq_server(0x{start:X}..=0x{end:X}): {}",
                last_os_error()
            ));
        }
        Ok(())
    }

    /// Register a memory (MMIO) range with the ioreq server — same
    /// underlying hypercall as `map_port_range`, `is_mmio=1` instead of
    /// 0. `end` is INCLUSIVE, matching the header's own convention.
    pub(crate) fn map_mmio_range(&self, base: u64, size: u64) -> Result<(), String> {
        let end = base + size - 1;
        let rc = unsafe {
            sys::xendevicemodel_map_io_range_to_ioreq_server(
                self.handles.dmod,
                self.domid as sys::domid_t,
                self.id,
                sys::XEN_DMOP_IO_RANGE_MEMORY as std::os::raw::c_int,
                base,
                end,
            )
        };
        if rc != 0 {
            return Err(format!(
                "xendevicemodel_map_io_range_to_ioreq_server(MEMORY, 0x{base:X}..=0x{end:X}): {}",
                last_os_error()
            ));
        }
        Ok(())
    }

    /// Register a PCI function with the ioreq server — the ONLY path by
    /// which config-data cycles (CF8-enabled 0xCFC accesses) reach us at
    /// all (Ra XXXII, msg 1169/1171, read against Xen source): they
    /// arrive as `IOREQ_TYPE_PCI_CONFIG` with `addr = (sbdf << 32) |
    /// reg`, pre-decoded by Xen, matched against exactly the functions
    /// registered here.
    pub(crate) fn map_pcidev(&self, segment: u16, bus: u8, device: u8, function: u8) -> Result<(), String> {
        let rc = unsafe {
            sys::xendevicemodel_map_pcidev_to_ioreq_server(
                self.handles.dmod,
                self.domid as sys::domid_t,
                self.id,
                segment, bus, device, function,
            )
        };
        if rc != 0 {
            return Err(format!(
                "xendevicemodel_map_pcidev_to_ioreq_server({segment:04x}:{bus:02x}:{device:02x}.{function}): {}",
                last_os_error()
            ));
        }
        Ok(())
    }

    fn enable(&mut self) -> Result<(), String> {
        let rc = unsafe {
            sys::xendevicemodel_set_ioreq_server_state(
                self.handles.dmod,
                self.domid as sys::domid_t,
                self.id,
                1,
            )
        };
        if rc != 0 {
            return Err(format!("xendevicemodel_set_ioreq_server_state(1): {}", last_os_error()));
        }
        self.enabled = true;
        Ok(())
    }

    /// Enable the server, then bind one event channel per vCPU, as (local
    /// port, vcpu). In that order: Xen writes each `vp_eport` into the page
    /// only when the server is enabled (4.20 xen/common/ioreq.c). Binding
    /// first read port 0 and failed with EINVAL (nested Xen, 2026-12-22).
    pub(crate) fn enable_and_bind(
        &mut self, page: &MappedPage, max_vcpu_id: u32,
    ) -> Result<Vec<(sys::evtchn_port_t, u32)>, String> {
        self.enable()?;
        (0..=max_vcpu_id).map(|vcpu| {
            let remote = read_slot(page.slot(vcpu)).vp_eport as sys::evtchn_port_t;
            // SAFETY: a live handle.
            let local = unsafe { sys::xenevtchn_bind_interdomain(self.handles.xce, self.domid, remote) };
            if local < 0 {
                return Err(format!("bind event channel {remote} of vcpu {vcpu}: {}", last_os_error()));
            }
            Ok((local as sys::evtchn_port_t, vcpu))
        }).collect()
    }

    /// Send it no more accesses. Those already waiting stay ours to answer.
    pub(crate) fn disable(&mut self) {
        // SAFETY: a live handle and our own server.
        unsafe { sys::xendevicemodel_set_ioreq_server_state(self.handles.dmod, self.domid as sys::domid_t, self.id, 0) };
        self.enabled = false;
    }

    /// Take over a server created earlier, to be removed on drop.
    pub(crate) fn adopt(handles: &'a Handles, domid: u32, id: sys::ioservid_t) -> Self {
        Self { handles, domid, id, enabled: true }
    }
}

impl Drop for IoreqServer<'_> {
    fn drop(&mut self) {
        // SAFETY: self.id came from a successful create_ioreq_server;
        // disabling an already-disabled server or destroying it after is
        // documented as safe (the state calls are idempotent no-ops on
        // repeat), and self.handles outlives self (borrowed, not owned).
        if self.enabled {
            unsafe {
                sys::xendevicemodel_set_ioreq_server_state(
                    self.handles.dmod,
                    self.domid as sys::domid_t,
                    self.id,
                    0,
                );
            }
        }
        unsafe {
            sys::xendevicemodel_destroy_ioreq_server(
                self.handles.dmod,
                self.domid as sys::domid_t,
                self.id,
            );
        }
    }
}

/// The foreign-mapped ioreq page. `shared_iopage.vcpu_ioreq` is declared
/// `[ioreq; 1]` in the public header, but the mapped page actually holds
/// one `struct ioreq` per vcpu slot back to back — the `[1]` is a
/// flexible-array-in-disguise (every C device model, including QEMU,
/// indexes past its nominal bound the same way). Going through bindgen's
/// fixed-size-1 array type for `vcpu > 0` would be Rust-UB (out-of-bounds
/// on a `[T; 1]`), so this type exposes ONLY raw-pointer slot access —
/// nothing here ever indexes the bindgen array field directly.
///
/// Mapped as a Xen *resource*, not by guest frame number. The page is then
/// never part of the guest's own memory, and it can still be mapped once the
/// server is enabled, which the worker needs: Linux marks these mappings
/// `VM_DONTCOPY`, so a forked child does not inherit them and must map its
/// own. (Reading the parent's mapping in the child was a segfault.)
/// Do not call `get_ioreq_server_info` for the frame as well: Xen refuses the
/// resource mapping after that.
pub(crate) struct MappedPage {
    fmem: *mut sys::xenforeignmemory_handle,
    res: *mut sys::xenforeignmemory_resource_handle,
    addr: *mut std::os::raw::c_void,
}

/// `XENMEM_resource_ioreq_server_frame_ioreq(0)`: a function-like macro, which
/// bindgen cannot translate. Frame 0 is the buffered page, which we turn off.
const IOREQ_FRAME: std::os::raw::c_ulong = 1;

impl MappedPage {
    pub(crate) fn map(handles: &Handles, domid: u32, id: sys::ioservid_t) -> Result<Self, String> {
        let mut addr = ptr::null_mut();
        // SAFETY: a live handle and a valid out-pointer.
        let res = unsafe {
            sys::xenforeignmemory_map_resource(
                handles.fmem,
                domid as sys::domid_t,
                sys::XENMEM_resource_ioreq_server,
                u32::from(id),
                IOREQ_FRAME,
                1,
                &mut addr,
                libc::PROT_READ | libc::PROT_WRITE,
                0,
            )
        };
        if res.is_null() {
            return Err(format!("map the ioreq page of server {id}: {}", last_os_error()));
        }
        Ok(Self { fmem: handles.fmem, res, addr })
    }

    /// Raw pointer to vcpu `i`'s `struct ioreq` slot — see the type doc
    /// for why this is pointer arithmetic and not `[i]` on the bindgen
    /// field. `shared_iopage` has exactly one field (`vcpu_ioreq`) at
    /// offset 0, so the page's base address IS `&vcpu_ioreq[0]`.
    pub(crate) fn slot(&self, vcpu: u32) -> *mut sys::ioreq {
        (self.addr as *mut sys::ioreq).wrapping_add(vcpu as usize)
    }
}

impl Drop for MappedPage {
    fn drop(&mut self) {
        // SAFETY: self.res came from a successful map_resource against
        // self.fmem, which outlives this call.
        unsafe {
            sys::xenforeignmemory_unmap_resource(self.fmem, self.res);
        }
    }
}

/// A snapshot of one vcpu's ioreq slot, taken with `read_volatile` — the
/// hypervisor may rewrite this memory between our reads, and an ordinary
/// load would let the compiler assume otherwise.
fn read_slot(ptr: *mut sys::ioreq) -> RawIoreqFields {
    // SAFETY: ptr is a valid, live `struct ioreq` slot for the lifetime
    // of the enclosing MappedPage; read_volatile matches how every other
    // ioreq-consuming device model treats this shared page (never a
    // plain load — the far side writes to it asynchronously).
    let snapshot = unsafe { ptr::read_volatile(ptr) };
    RawIoreqFields {
        addr: snapshot.addr,
        data: snapshot.data,
        count: snapshot.count,
        size: snapshot.size,
        vp_eport: snapshot.vp_eport,
        state: snapshot.state(),
        data_is_ptr: snapshot.data_is_ptr(),
        dir: snapshot.dir(),
        df: snapshot.df(),
        type_: snapshot.type_,
    }
}

/// Write `data` and flip `state` to STATE_IORESP_READY — the completion
/// half of msg 1165 step 8. Two separate VOLATILE writes, data first,
/// with a release fence between: the guest/hypervisor only consumes
/// `data` once it observes `state == STATE_IORESP_READY`, so ordering
/// (not just eventual visibility) matters, same convention every other
/// ioreq-consuming device model uses (QEMU's xen-hvm.c: write data,
/// `xen_wmb()`, then write state).
///
/// Both writes go through `ptr::write_volatile`, NOT a plain `(*ptr).x =
/// v` field assignment — this page is genuinely externally-observed
/// shared memory, and a plain store through a raw pointer is not
/// formally guaranteed to survive optimization or reordering the way
/// `read_slot`'s `read_volatile` already assumed on the read side. The
/// state write reconstructs the whole bitfield byte from `decoded`'s
/// already-captured flag bits (`data_is_ptr`/`dir`/`df`) rather than a
/// read-modify-write against the live page — we are the only party that
/// ever advances `state` forward, so there is nothing to merge with.
fn complete_slot(ptr: *mut sys::ioreq, decoded: &DecodedIoreq, data: u64) {
    unsafe {
        ptr::write_volatile(ptr::addr_of_mut!((*ptr).data), data);
        std::sync::atomic::fence(Ordering::Release);
        let bitfield = sys::ioreq::new_bitfield_1(
            sys::STATE_IORESP_READY as u8,
            decoded.data_is_ptr as u8,
            decoded.dir as u8,
            decoded.df as u8,
            0,
        );
        ptr::write_volatile(ptr::addr_of_mut!((*ptr)._bitfield_1), bitfield);
    }
}

/// Ownership token for ONE ioreq slot's obligation to be completed
/// EXACTLY once — Ra XXXII's R3/R4 (msg 1172) made this a type-level
/// requirement, not a runtime convention: `ioreq_t` carries no nonce or
/// sequence number, and Xen's only integrity check (`state < prev_state`
/// → `domain_crash`) lives INSIDE `wait_for_io`'s loop, so a duplicate
/// completion could be silently accepted as the answer to a DIFFERENT,
/// LATER request — no crash, no log. `complete()` consumes `self`, so
/// Rust's own move semantics make a double-completion a COMPILE ERROR
/// ("use of moved value"), not a bug to avoid by convention.
///
/// `Drop` is the SECOND, independent enforcement: if `complete()` is
/// never called (an early `continue`, a panic that unwinds past this
/// value before reaching it, any future bug), dropping this value still
/// writes a safe fallback completion — the same R1 invariant
/// (`safety::sentinel_response`) applied at the type's boundary instead
/// of only at one call site. The two mechanisms are deliberately
/// redundant: `safety::dispatch_with_panic_safety` catches a panic
/// inside a specific handler call and lets the loop continue; this
/// `Drop` catches EVERYTHING else, including panics nobody thought to
/// wrap and forgotten completions.
struct UncompletedIoreq {
    slot: *mut sys::ioreq,
    decoded: DecodedIoreq,
    completed: bool,
}

impl UncompletedIoreq {
    /// # Safety
    /// `slot` must point at a live `struct ioreq` for at least the
    /// lifetime of this value, and `decoded` must be `read_slot(slot)`'s
    /// own output (or an equivalent snapshot) — `complete()`/`Drop` both
    /// trust `decoded`'s flag bits when reconstructing the state
    /// bitfield (see `complete_slot`'s own doc).
    unsafe fn new(slot: *mut sys::ioreq, decoded: DecodedIoreq) -> Self {
        Self { slot, decoded, completed: false }
    }

    /// Complete this ioreq with `response`, consuming the obligation.
    /// Always writes `STATE_IORESP_READY` — NEVER `STATE_IOREQ_NONE` as
    /// a "done" shortcut (Ra XXXII, R3/R4: that shortcut is a silent-
    /// corruption trapdoor, not just a style preference — a READY->NONE
    /// jump satisfies `wait_for_io`'s loop exit condition BEFORE its
    /// monotonicity check runs, so `data` keeps its unset default and
    /// the guest silently receives all-ones with no crash and no log).
    fn complete(mut self, response: u64) {
        // Ra XXXII, msg 1176: `complete_slot` is pointer stores, so it
        // won't panic in practice — but IF anything fallible is ever
        // added inside it, `self.completed = true` MUST move to before
        // that call, not after. Ordering it after means a mid-panic here
        // leaves `completed` false, and Drop would then write a SECOND
        // completion on top of whatever the fallible step already
        // wrote. The Drop backstop is deliberately kept even with this
        // risk (better a possible double-write than a possible
        // zero-write) — just don't let this ordering rot silently if
        // `complete_slot` ever grows a reason to fail.
        complete_slot(self.slot, &self.decoded, response);
        self.completed = true;
    }
}

impl Drop for UncompletedIoreq {
    fn drop(&mut self) {
        if !self.completed {
            let response = crate::safety::sentinel_response(
                self.decoded.dir, self.decoded.size, self.decoded.data,
            );
            complete_slot(self.slot, &self.decoded, response);
        }
    }
}

pub struct RunConfig {
    pub domid: u32,
    /// See `main.rs`'s `DEFAULT_MAX_SECONDS` doc — the worker tears
    /// itself down after this long rather than outliving the operator's
    /// attention.
    pub max_seconds: u64,
    pub log: Box<dyn FnMut(&str)>,
}

// ---------------------------------------------------------------------
// The fork-reaper (Ra XXXIV, msg 3641/thread `dbac6d21`). See `probe.rs`'s
// module doc for WHY; this section is HOW.

/// How the child (worker) actually ended, as `waitpid`'s status word
/// decodes it — deliberately not just "did it succeed": `SIGKILL`/OOM/a
/// segfault all land in `Signaled`, and that is the exact case this
/// whole mechanism exists for, so the reaper's own log line needs to be
/// able to say which one happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildExit {
    Exited(i32),
    Signaled(i32),
}

/// Which role THIS process now has, the instant after `fork_and_reap`
/// returns — Rust's ownership model doesn't span processes, so there is
/// no single value representing "the child"; each process gets its own
/// answer to "which one am I", and `run()` branches on it.
enum ForkRole {
    /// This process is the reaper (the parent). Reaping already
    /// happened by the time this variant exists — there is nothing left
    /// to do but report and let this process's own `server`/`page`/
    /// `handles` drop normally, which is the ONLY place teardown happens
    /// (see `fork_and_reap`'s doc for why the worker must never do this
    /// too).
    Reaper { child_exit: ChildExit, completed_vcpus: Vec<u32> },
    /// This process is the worker (the child). Proceed to the
    /// event loop.
    Worker,
}

/// What one pass over the slots found and did — `completed` and
/// `to_notify` are DELIBERATELY separate sets, not one (Ra XXXIV, ruling
/// `4da57197`, read against `xen/common/ioreq.c`'s
/// `wait_on_xen_event_channel` and `xen/include/xen/event.h`'s blocking
/// condition): a vCPU's wait re-reads the shared page's state up until
/// it sets `_VPF_blocked_in_xen`; PAST that point nothing re-evaluates
/// the condition until an event-channel notify arrives. So a slot the
/// WORKER already completed correctly but died before notifying can
/// still strand a vCPU that crossed into the blocked state in the
/// window between the write and the notify. The fix is NOT to re-answer
/// it — that would violate R4 (exactly-once) and overwrite the worker's
/// real data with an all-ones sentinel, corruption strictly worse than
/// the stranding it would "fix". The fix is to notify defensively: a
/// spurious notify on a vCPU that was never actually blocked just sets
/// a pending bit nobody is waiting on.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ReapOutcome {
    /// vcpus this pass actually completed — were `STATE_IOREQ_READY` or
    /// `STATE_IOREQ_INPROCESS`.
    completed: Vec<u32>,
    /// vcpus to notify: every `completed` one, PLUS any vcpu already at
    /// `STATE_IORESP_READY` (see this struct's own doc for why).
    /// `STATE_IOREQ_NONE` (nothing ever posted) needs neither.
    pub(crate) to_notify: Vec<u32>,
}

/// Walk every slot `0..=max_vcpu_id` via `slot_for` and complete any that
/// are still `STATE_IOREQ_READY` or `STATE_IOREQ_INPROCESS` with a safe
/// sentinel, through the exact same `complete_slot` primitive normal
/// dispatch uses — R3/R4 (never write `STATE_IOREQ_NONE`, exactly once)
/// hold here too, across whatever boundary put this slot in that state.
/// A slot already at `STATE_IORESP_READY` is notified but NEVER
/// re-completed (see [`ReapOutcome`]'s doc); `STATE_IOREQ_NONE` (nothing
/// posted) needs neither. See [`ReapOutcome`] for what's returned.
///
/// `slot_for` is a closure rather than `&MappedPage` directly — the same
/// raw-pointer polymorphism `dispatch_one_ioreq_with` already uses —
/// specifically so this can be driven against a heap-allocated or
/// `mmap`'d fake slot in tests with zero Xen FFI, not just a real mapped
/// page.
pub(crate) fn reap_pending_slots(
    max_vcpu_id: u32,
    slot_for: impl Fn(u32) -> *mut sys::ioreq,
    log: &mut dyn FnMut(&str),
) -> ReapOutcome {
    let mut outcome = ReapOutcome::default();
    for vcpu in 0..=max_vcpu_id {
        let slot = slot_for(vcpu);
        let raw = read_slot(slot);
        let state = ioreq::IoreqState::from_raw(raw.state);
        match state {
            ioreq::IoreqState::Ready | ioreq::IoreqState::InProcess => {
                let decoded = ioreq::decode(raw);
                let response = crate::safety::sentinel_response(decoded.dir, decoded.size, decoded.data);
                complete_slot(slot, &decoded, response);
                log(&format!("reaper: completed vcpu {vcpu}'s outstanding ioreq (was {state:?})"));
                outcome.completed.push(vcpu);
                outcome.to_notify.push(vcpu);
            }
            ioreq::IoreqState::RespReady => {
                // Already answered correctly by the worker before it
                // died — but possibly never notified. Notify
                // defensively; do NOT re-complete (ReapOutcome's doc).
                log(&format!(
                    "reaper: vcpu {vcpu} already IORESP_READY — notifying defensively, not re-completing"
                ));
                outcome.to_notify.push(vcpu);
            }
            ioreq::IoreqState::None | ioreq::IoreqState::Unknown(_) => {}
        }
    }
    outcome
}

/// Has every vCPU taken its answer?
pub(crate) fn nothing_pending(max_vcpu_id: u32, slot_for: impl Fn(u32) -> *mut sys::ioreq) -> bool {
    (0..=max_vcpu_id).all(|v| ioreq::IoreqState::from_raw(read_slot(slot_for(v)).state) == ioreq::IoreqState::None)
}

/// Fork a reaper/worker pair and, in the reaper, block until the worker
/// exits and reap it — the testable core, generic over `slot_for`
/// (see [`reap_pending_slots`]) and `notify` (called once per vcpu
/// [`reap_pending_slots`] actually completed) so a test can drive the
/// REAL `fork`/`waitpid`/`PR_SET_PDEATHSIG` plumbing against a fake
/// shared page with zero Xen FFI. [`fork_and_reap`] is the thin
/// production shim that supplies real ones.
///
/// # Why the worker must `std::process::exit`, never `return`
/// The CHILD branch below returns [`ForkRole::Worker`] and nothing
/// else — it does NOT touch `server`/`page`/`handles`. That is
/// deliberate: this function cannot stop the caller from later letting
/// those drop normally, so the CONTRACT is on `run()`'s worker
/// continuation instead — it must call `std::process::exit` (which runs
/// no destructors for variables still in scope) rather than ever
/// `return`ing from `run()`. If the worker returned normally instead,
/// its own copy of the guards would drop IN THE CHILD, disabling and
/// destroying the server from a process the parent has no way to know
/// already did that — and the parent would then try to do it AGAIN once
/// `waitpid` below returns. Keeping teardown in exactly one process, on
/// every exit path, is what avoids that question ever coming up.
///
/// # Safety of forking here specifically
/// This runs after all setup (handles opened, server created, page
/// mapped, server enabled, evtchns bound) and before anything is serviced. `fork()`'s own hazards (only the calling thread survives
/// in the child; a lock another thread held at fork time can deadlock
/// the child on its first use) do not apply to production use here: this
/// binary is single-threaded start to finish, `install_signal_handlers`
/// notwithstanding (a signal handler is not a thread).
fn fork_and_reap_with(
    slot_for: impl Fn(u32) -> *mut sys::ioreq,
    max_vcpu_id: u32,
    mut notify: impl FnMut(u32),
    log: &mut dyn FnMut(&str),
) -> Result<ForkRole, String> {
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!("fork: {}", last_os_error()));
    }
    if pid == 0 {
        // CHILD (worker). SAFETY: PR_SET_PDEATHSIG takes no pointer
        // arguments and is documented safe to call unconditionally; a
        // dead parent then delivers SIGTERM to us, which re-uses the
        // EXACT SAME clean-shutdown path SIGINT/SIGTERM already trigger
        // (`on_shutdown_signal`/`SHUTDOWN`) — no new signal-handling
        // logic needed for "the reaper itself died" specifically.
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM as libc::c_ulong, 0, 0, 0);
        }
        return Ok(ForkRole::Worker);
    }

    // PARENT (reaper). Keep this path the smallest, dullest code in the
    // crate on purpose — no logging loop, no allocation beyond one Vec
    // sized by vcpu count — because it is the code that must not fail
    // (Ra XXXIV's own framing: "it is the code that must not fail").
    let mut status: libc::c_int = 0;
    let wait_rc = loop {
        // SAFETY: pid came from the fork() call immediately above in
        // this same process; waitpid on our own direct child with a
        // valid out-pointer is always safe to call.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc < 0 && last_os_error().kind() == std::io::ErrorKind::Interrupted {
            // The reaper installed the SAME SIGINT/SIGTERM handler the
            // worker did (signal dispositions survive fork), so an
            // interactive Ctrl-C hits BOTH processes directly, not just
            // the worker — EINTR here does not mean the worker died, it
            // means retry. Treating it as fatal would return an error
            // from `run()` WITHOUT ever reaping, defeating this whole
            // mechanism on the single most ordinary shutdown path there
            // is.
            continue;
        }
        break rc;
    };
    if wait_rc < 0 {
        return Err(format!("waitpid(child={pid}): {}", last_os_error()));
    }
    let child_exit = if libc::WIFSIGNALED(status) {
        ChildExit::Signaled(libc::WTERMSIG(status))
    } else {
        ChildExit::Exited(libc::WEXITSTATUS(status))
    };
    log(&format!("reaper: worker (pid {pid}) exited: {child_exit:?} — reaping any outstanding ioreq"));

    let outcome = reap_pending_slots(max_vcpu_id, slot_for, log);
    for &vcpu in &outcome.to_notify {
        notify(vcpu);
    }

    Ok(ForkRole::Reaper { child_exit, completed_vcpus: outcome.completed })
}

/// Production wrapper over [`fork_and_reap_with`]: real slots off `page`,
/// real evtchn notify through `handles.xce` for whichever bound port
/// matches a completed vcpu.
fn fork_and_reap(
    handles: &Handles,
    page: &MappedPage,
    bound: &[(sys::evtchn_port_t, u32)],
    max_vcpu_id: u32,
    log: &mut dyn FnMut(&str),
) -> Result<ForkRole, String> {
    fork_and_reap_with(
        |vcpu| page.slot(vcpu),
        max_vcpu_id,
        |vcpu| {
            if let Some(&(port, _)) = bound.iter().find(|(_, v)| *v == vcpu) {
                // SAFETY: `port` came from this same process's own
                // earlier successful `xenevtchn_bind_interdomain` call,
                // before the fork; `handles.xce`'s fd is still open in
                // this process (the reaper never closes it early).
                let _ = unsafe { sys::xenevtchn_notify(handles.xce, port) };
            }
        },
        log,
    )
}

/// Run E1 end to end: open handles, create+configure the ioreq server,
/// map the page, bind one evtchn per vcpu, enable, then log ioreqs until
/// SIGINT/SIGTERM. Returns Ok(()) on a clean shutdown, Err(String) on any
/// setup failure (msg 1165's "which step failed if any").
///
/// **CONFIG_DATA (0xCFC-0xCFF) traffic in `devmodel.log` depends on CF8's
/// enable bit, and its ABSENCE is not automatically a negative result**
/// (Ra XXXII, msg 1169 then corrected in msg 1171, both read against Xen
/// RELEASE-4.20.0 source — `xen/arch/x86/hvm/ioreq.c`'s
/// `arch_ioreq_server_get_type_addr`): with the enable bit SET, a
/// 0xCFC-aligned access retypes to `XEN_DMOP_IO_RANGE_PCI` (SBDF-keyed)
/// and only reaches a device registered via `map_pcidev_to_ioreq_server`
/// (not done here — see `IoreqType::PciConfig`'s handling in
/// `format_ioreq`); with it CLEAR, the same access arrives as an
/// ordinary `IOREQ_TYPE_PIO` ioreq this registration DOES catch (see the
/// port-range comment below). So: CF8 traffic in the log always proves
/// Xen routes PVH PIO to an ioreq server (E1's actual claim). Silence on
/// CFC specifically while the guest is doing real device enumeration
/// (enable bit set) means "a bus with no registered devices," which is
/// the expected E1 result — it does NOT mean "Xen doesn't route for
/// PVH." But a CFC access WITH the enable bit clear WILL show up here,
/// and should.
pub fn run(mut cfg: RunConfig) -> Result<(), String> {
    install_signal_handlers();

    let handles = Handles::open()?;
    (cfg.log)("opened xendevicemodel/xenforeignmemory/xenevtchn/xenctrl handles");

    let max_vcpu_id = handles.max_vcpu_id(cfg.domid)?;
    (cfg.log)(&format!("domid {} has max_vcpu_id={max_vcpu_id}", cfg.domid));

    let mut server = IoreqServer::create(&handles, cfg.domid)?;
    (cfg.log)(&format!("created ioreq server id={}", server.id));

    let page = MappedPage::map(&handles, cfg.domid, server.id)?;
    (cfg.log)("mapped ioreq page");

    // The FULL 0xCF8..=0xCFF span, on purpose — this looks redundant with
    // (eventual) SBDF device registration and is NOT (Ra XXXII corrected
    // an overstatement of their own in msg 1171, after msg 1169's initial
    // read of xen/arch/x86/hvm/ioreq.c's arch_ioreq_server_get_type_addr):
    //
    //   CF8 enable bit SET   -> a 0xCFC-aligned access RETYPES to
    //                           XEN_DMOP_IO_RANGE_PCI (SBDF-keyed) —
    //                           only reachable via a device registered
    //                           through map_pcidev_to_ioreq_server.
    //   CF8 enable bit CLEAR -> that same access arrives as an ORDINARY
    //                           IOREQ_TYPE_PIO ioreq at the raw port —
    //                           THIS registration is what catches it.
    //
    // Both paths are real; do not "simplify" either one away. CONFIG_
    // ADDRESS itself (0xCF8-0xCFB) is plain PIO regardless of the enable
    // bit — Xen's hvm_access_cf8() snoops it but explicitly falls through
    // to "the catch all emulator" (us), which is why we answer it from
    // our own latch rather than all-ones (see run()'s doc).
    server.map_port_range(
        ioreq::CONF1_CONFIG_ADDRESS_PORT_START,
        ioreq::CONF1_CONFIG_DATA_PORT_END,
    )?;
    (cfg.log)(&format!(
        "registered PIO range 0x{:X}..=0x{:X} (CONFIG_ADDRESS always PIO; CONFIG_DATA \
         PIO only while CF8's enable bit is clear — otherwise it retypes to a PCI-range \
         ioreq this registration can't see, see run()'s doc)",
        ioreq::CONF1_CONFIG_ADDRESS_PORT_START,
        ioreq::CONF1_CONFIG_DATA_PORT_END,
    ));

    // Phase B (Ra XXXII, msg 1178): register the two functions we
    // present. Per ruling 30a46fe1 this is the ONLY path a config-data
    // cycle can reach us through once CF8's enable bit is set — see the
    // registration doc above. Everything else (any other device/
    // function number) never reaches us at all: Xen answers all-ones on
    // our behalf, exactly the "no device" shape a guest already expects,
    // so there is nothing to register or serve for those.
    server.map_pcidev(0, 0, 0, 0)?; // 00:00.0 — host bridge
    server.map_pcidev(0, 0, 1, 0)?; // 00:01.0 — virtio-input
    (cfg.log)("registered PCI functions 00:00.0 (host bridge) and 00:01.0 (virtio-input)");

    // BAR0's base is DERIVED from Xen's own public ABI constant, never a
    // literal in our source (ruling 2103335a) — HVM_BELOW_4G_MMIO_START
    // (0xF0000000 on this Xen) is the start of the below-4G MMIO hole
    // every HVM/PVH guest already reserves, well clear of 0xFEC00000-
    // 0xFEF00000 (IOAPIC/LAPIC/MSI territory) — 0xF0000000 + 32 KiB is
    // nowhere near that range, but the margin is Xen's ABI choice, not
    // ours, which is the point: we place BAR0 at what the platform says
    // is free, not at a number that merely happens to work today.
    let bar0_base = sys::HVM_BELOW_4G_MMIO_START;
    let mut devices = Devices::new(bar0_base);
    server.map_mmio_range(u64::from(bar0_base), u64::from(pciconfig::BAR0_SIZE))?;
    (cfg.log)(&format!(
        "registered BAR0 MMIO range 0x{bar0_base:X}..=0x{:X}",
        u64::from(bar0_base) + u64::from(pciconfig::BAR0_SIZE) - 1,
    ));

    // Until the fork below there is no reaper, so attach to a guest that is
    // still paused.
    let bound = server.enable_and_bind(&page, max_vcpu_id)?;
    (cfg.log)(&format!("ioreq server enabled; {} vcpu event channel(s) bound", bound.len()));

    // Fork as soon as the ports are bound. See this file's module doc and
    // `fork_and_reap`'s own doc for the full argument.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(cfg.max_seconds);
    (cfg.log)("setup complete — forking the reaper (thread dbac6d21)");
    match fork_and_reap(&handles, &page, &bound, max_vcpu_id, &mut cfg.log)? {
        ForkRole::Reaper { child_exit, completed_vcpus } => {
            (cfg.log)(&format!(
                "reaper: tearing down — worker exit={child_exit:?}, {} outstanding ioreq(s) completed",
                completed_vcpus.len(),
            ));
            return Ok(());
            // `page`, `server`, `handles` drop here, in the REAPER ONLY,
            // in reverse declaration order: page unmapped, server
            // disabled+destroyed, handles closed. The worker (child)
            // never reaches this line — see `fork_and_reap`'s doc.
        }
        ForkRole::Worker => {}
    }

    // From here down, this process is the worker. No `?` past this
    // point: a setup failure here must still exit without running this
    // process's own copy of `server`/`page`/`handles`'s Drop — see
    // `fork_and_reap`'s doc for why that responsibility belongs to the
    // reaper alone, on every exit path, not just the crash ones.
    //
    // The event channels came through the fork (they belong to the inherited
    // file), but the mapped page and the libraries' hypercall buffers did
    // not, so the worker opens its own.
    let own = Handles::open().and_then(|h| {
        let page = MappedPage::map(&h, cfg.domid, server.id)?;
        Ok((h, page))
    });
    let (own, own_page) = match own {
        Ok(v) => v,
        Err(e) => {
            (cfg.log)(&format!("worker: {e}"));
            std::process::exit(1);
        }
    };
    (cfg.log)("worker: watching for conf1 traffic");

    let _ = &own; // keeps the worker's mapping alive
    event_loop(&handles, &own_page, &bound, &mut cfg.log, &mut devices, deadline);

    (cfg.log)("worker: event loop returned — exiting without running local teardown (the reaper owns it)");
    std::process::exit(0);
}

/// The two PCI functions Phase B presents, and BAR0's derived base —
/// everything [`dispatch_one_ioreq`]'s production closure needs to
/// answer a `PciConfig` or `Copy` (MMIO) ioreq. Deliberately just a
/// bundle of already-tested `pciconfig` pieces (`PciFunction`,
/// `ConfigSpace`, `MsixState`) — the routing logic here (which SBDF,
/// which BAR0 sub-range) is the only NEW logic, and it's exercised by
/// the same `dispatch_one_ioreq_with` machinery the T1 test drives (see
/// `phase_b_tests`), not a separate untested path.
pub struct Devices {
    host_bridge: pciconfig::PciFunction,
    virtio_input: pciconfig::PciFunction,
    bar0_base: u32,
}

impl Devices {
    pub fn new(bar0_base: u32) -> Self {
        Self {
            host_bridge: pciconfig::host_bridge_function(),
            virtio_input: pciconfig::virtio_input_function(bar0_base),
            bar0_base,
        }
    }

    /// Route a `PciConfig`-typed ioreq (SBDF pre-decoded by Xen, per
    /// ruling 30a46fe1) to the matching function's config space.
    /// Anything else "shouldn't happen" — msg 1178: unregistered SBDFs
    /// never reach us at all, Xen answers all-ones on our behalf — so
    /// this arm is a defensive belt for a stray dispatch, not a path
    /// production traffic is expected to take.
    fn pci_config_response(&mut self, decoded: &DecodedIoreq) -> u64 {
        let a = ioreq::decode_pci_config_addr(decoded.addr);
        let function = match (a.segment, a.bus, a.device, a.function) {
            (0, 0, 0, 0) => Some(&mut self.host_bridge.config),
            (0, 0, 1, 0) => Some(&mut self.virtio_input.config),
            _ => None,
        };
        match function {
            Some(config) if decoded.dir => u64::from(config.read(a.offset as u8, decoded.size)),
            Some(config) => {
                config.write(a.offset as u8, decoded.size, decoded.data as u32);
                decoded.data
            }
            None if decoded.dir => ioreq::all_ones_response(decoded.size),
            None => decoded.data,
        }
    }

    /// Route a `Copy`-typed (MMIO) ioreq to BAR0 if it falls inside it,
    /// with R10's decode-enable check FIRST — Memory Space Enable must
    /// be checked live, not cached, so a guest that clears it mid-flight
    /// is honored immediately (Ra XXXII, msg 1172/1178).
    fn mmio_response(&mut self, decoded: &DecodedIoreq) -> u64 {
        if !self.virtio_input.config.decode_enabled().memory {
            return if decoded.dir { ioreq::all_ones_response(decoded.size) } else { decoded.data };
        }
        let base = u64::from(self.bar0_base);
        let end = base + u64::from(pciconfig::BAR0_SIZE);
        if (base..end).contains(&decoded.addr) {
            let offset = decoded.addr - base;
            if decoded.dir {
                self.virtio_input.mmio_read(offset, decoded.size)
            } else {
                // Outcomes (a vector that sent as a result of this
                // write) aren't routed to a real inject_msi yet — no
                // vring means nothing raises a real interrupt in Phase B
                // (out of scope, per the fence), so there is nothing for
                // them to drive today. The state machine they come from
                // is real and tested (see MsixState's own tests);
                // wiring the hypercall is for whichever phase adds a
                // real event source.
                let _outcomes = self.virtio_input.mmio_write(offset, decoded.size, decoded.data);
                decoded.data
            }
        } else if decoded.dir {
            ioreq::all_ones_response(decoded.size)
        } else {
            decoded.data
        }
    }

    /// The full production response function — conf1 PIO (unchanged
    /// from before Phase B) for `Pio`-typed ioreqs, PCI config space for
    /// `PciConfig`, BAR0 MMIO for `Copy`, all-ones/echo for anything
    /// else (matches the pre-Phase-B fallback for `TimeOffset`/
    /// `Invalidate`, which nothing here registers for and shouldn't
    /// arrive).
    pub fn respond(&mut self, decoded: &DecodedIoreq, is_config_address: bool, lane: u32, latch: u32) -> u64 {
        match decoded.ty {
            ioreq::IoreqType::PciConfig => self.pci_config_response(decoded),
            ioreq::IoreqType::Copy => self.mmio_response(decoded),
            _ => {
                if decoded.dir {
                    if is_config_address {
                        ioreq::read_lane(latch, lane, decoded.size)
                    } else {
                        ioreq::all_ones_response(decoded.size)
                    }
                } else {
                    decoded.data
                }
            }
        }
    }

    /// A device-internal event on the virtio-input function's vector
    /// `vector` — e.g. "a key was pressed" in a later phase. NOT a guest
    /// access; the guest never calls this, it's what the (not-yet-built)
    /// event source will call once one exists. Exposed here rather than
    /// making `virtio_input`/`msix` public fields, so the T1 test can
    /// simulate "the device raised an interrupt" without reaching into
    /// `Devices`'/`PciFunction`'s own structure to do it. `#[allow(dead_
    /// code)]`: no vring means nothing calls this from production code
    /// yet, same "foundation ahead of its call site" shape as
    /// `pciconfig`'s own unwired pieces — see that module's doc.
    #[allow(dead_code)]
    pub fn raise_input_vector(&mut self, vector: usize) -> pciconfig::MsixOutcome {
        self.virtio_input.msix.raise(vector)
    }

    /// A PCI-level reset of the virtio-input function's MSI-X state
    /// (FLR, or a bus reset) — NOT a guest MMIO write; the PCI
    /// infrastructure triggers this, a driver's own MMIO accesses don't.
    /// Exposed for the same reason as [`Devices::raise_input_vector`]:
    /// so tests can drive it without reaching into private fields. Same
    /// "unwired until something real triggers a reset" shape.
    #[allow(dead_code)]
    pub fn reset_input_msix(&mut self) {
        self.virtio_input.msix.reset();
    }

    /// Test/future-event-source hook (Phase C1) — same reasoning as
    /// `raise_input_vector`: nothing wires a real ISR-status source yet,
    /// but the read-to-clear mechanism needs to be exercisable without
    /// reaching into `PciFunction`/`CommonCfg`'s private state.
    #[allow(dead_code)]
    pub fn raise_input_isr(&mut self, bits: u8) {
        self.virtio_input.common_cfg.raise_isr(bits);
    }

    /// Which queue NOTIFY_CFG last recorded a kick for, if any — same
    /// reasoning as `raise_input_isr`.
    #[allow(dead_code)]
    pub fn input_last_notified_queue(&self) -> Option<u16> {
        self.virtio_input.common_cfg.last_notified_queue()
    }
}

/// Poll the evtchn fd with a timeout so `SHUTDOWN` (and `deadline`) gets
/// noticed promptly even with no traffic; on each pending port,
/// decode+log+complete the matching vcpu's slot. Not unit-tested (needs
/// a live evtchn fd and a real hypervisor-shared page) — see module doc.
fn event_loop(
    handles: &Handles,
    page: &MappedPage,
    bound: &[(sys::evtchn_port_t, u32)],
    log: &mut dyn FnMut(&str),
    devices: &mut Devices,
    deadline: std::time::Instant,
) {
    // CONFIG_ADDRESS's real value, latched byte-lane-by-byte-lane on
    // every write to one of 0xCF8-0xCFB and played back on reads —
    // NOT all-ones (Ra XXXII, msg 1166, confirmed against Linux v6.17
    // source): Linux's `pci_check_type1()` self-test writes CONFIG_
    // ADDRESS then reads it back and requires an EXACT match before it
    // concludes conf1 PCI exists at all. Answering that read with
    // all-ones fails the self-test and Linux stops probing before ever
    // reaching CONFIG_DATA — silently turning a real "Xen routes ioreqs
    // fine" into an indistinguishable "nothing happened". Lane-aware
    // (not a whole-value assignment) because the guest-side `/dev/port`
    // poke (msg 1168) touches each of the 4 bytes with its OWN ioreq —
    // see ioreq::write_lane's doc. CONFIG_DATA (0xCFC-0xCFF) still
    // answers all-ones regardless of lane — a clean, conclusive E1
    // result, not a compromise.
    let mut cf8_latch: u32 = 0;
    while !SHUTDOWN.load(Ordering::SeqCst) {
        if std::time::Instant::now() >= deadline {
            log("--max-seconds deadline reached — tearing itself down rather than outliving the operator's attention");
            return;
        }
        let pending = match handles.next_event(500) {
            Ok(Some(p)) => p,
            Ok(None) => continue, // recheck SHUTDOWN
            Err(e) => {
                log(&format!("{e} — stopping event loop"));
                return;
            }
        };

        let Some(&(_, vcpu)) = bound.iter().find(|(p, _)| *p == pending) else {
            log(&format!("evtchn port {pending} fired but matches no bound vcpu — ignoring"));
            continue;
        };

        let slot = page.slot(vcpu);
        if dispatch_one_ioreq(slot, vcpu, &mut cf8_latch, log, devices) {
            let _ = unsafe { sys::xenevtchn_notify(handles.xce, pending) };
        }
    }
}

/// Read, decode, and completely dispatch ONE ioreq from `slot` using the
/// real response logic (conf1 PIO, PCI config space, BAR0 MMIO — see
/// [`Devices::respond`]) — the production entry point `event_loop`
/// calls. Thin wrapper around [`dispatch_one_ioreq_with`]; see that
/// function's doc for why the split exists.
fn dispatch_one_ioreq(
    slot: *mut sys::ioreq,
    vcpu: u32,
    cf8_latch: &mut u32,
    log: &mut dyn FnMut(&str),
    devices: &mut Devices,
) -> bool {
    dispatch_one_ioreq_with(slot, vcpu, cf8_latch, log, |decoded, is_config_address, lane, latch| {
        devices.respond(decoded, is_config_address, lane, latch)
    })
}

/// The full ioreq state machine — R1 (panic safety), R3/R4 (exactly-once
/// completion, never via STATE_IOREQ_NONE), R7 (count*size cap) — as ONE
/// function operating on a raw `*mut sys::ioreq`, independent of any
/// real Xen hypercall. Ra XXXII's original brief told me "the FFI path
/// cannot be unit-tested"; msg 1174 corrected that as false, and
/// correctly — this is plain memory manipulation over a shared page,
/// exactly like [`UncompletedIoreq`]'s own tests already proved for the
/// completion half alone. `respond` computes the actual response value
/// for a real conf1 access; tests substitute a PANICKING closure to
/// prove R1's completion guarantee holds through this EXACT call path
/// (not just in `safety::dispatch_with_panic_safety`'s own narrower,
/// isolated tests) — "R1 is not credible as a claim until a test proves
/// a panicking handler still completes the request" (Ra XXXII, msg
/// 1174).
///
/// What's deliberately NOT here, and genuinely can't be unit-tested:
/// the actual hypercalls (`Handles`/`IoreqServer`/`MappedPage`'s
/// `create`/`get_info`/`map_io_range`/`set_state`/`map`), and the real
/// evtchn `poll`/`pending`/`unmask`/`notify` sequence in `event_loop`
/// above. Those need a live domain; this doesn't need anything but a
/// pointer to a `struct ioreq`-shaped block of memory, real or fake.
///
/// Returns `false` (caller should not notify) if `slot` wasn't actually
/// in `STATE_IOREQ_READY` — a stray wakeup, or (in tests) simply "no
/// request was ever posted here."
pub(crate) fn dispatch_one_ioreq_with<H>(
    slot: *mut sys::ioreq,
    vcpu: u32,
    cf8_latch: &mut u32,
    log: &mut dyn FnMut(&str),
    respond: H,
) -> bool
where
    // No `+ UnwindSafe` bound on H itself — deliberately. The
    // `AssertUnwindSafe` wrapping below is applied to the ZERO-ARG
    // closure `|| respond(...)`, not to `respond`/`H` directly, so
    // whatever `H` captures (Phase B's `&mut Devices` included) never
    // needs to independently satisfy UnwindSafe. This crate's own two-
    // layer completion guarantee (this call is already inside a
    // catch_unwind, and `UncompletedIoreq`'s Drop is a second backstop)
    // is exactly why that assertion is warranted here, not a shortcut
    // around a real safety property.
    H: FnOnce(&DecodedIoreq, bool, u32, u32) -> u64,
{
    let raw = read_slot(slot);
    // Only a slot the hypervisor is actually waiting on us for is ours
    // to touch — a stray wakeup on an already-completed or not-yet-
    // issued ioreq must not be double-processed.
    if ioreq::IoreqState::from_raw(raw.state) != ioreq::IoreqState::Ready {
        return false;
    }

    let decoded: DecodedIoreq = ioreq::decode(raw);
    // Constructed BEFORE any response logic runs, and specifically
    // BEFORE the count/size and panic-safety checks below — its Drop
    // impl is what guarantees this exact ioreq gets answered even if
    // something between here and `.complete()` misbehaves in a way
    // neither of those checks anticipated (Ra XXXII, R1/R3-R4).
    let uncompleted = unsafe { UncompletedIoreq::new(slot, decoded) };

    log(&format_ioreq(vcpu, &decoded, *cf8_latch));

    // R7 (Ra XXXII, msg 1172): count is unbounded for PIO/MMIO string
    // ops — a rep-prefixed access against our range is a guest-
    // triggerable unbounded loop, and answering it as asked would be a
    // second route into "never completes". Reject it here, loudly,
    // before any of the normal response logic runs.
    if crate::safety::count_size_exceeds_limit(decoded.count, decoded.size) {
        log(&format!(
            "ANOMALY: count={} size={} exceeds the {}-byte safety ceiling — \
             answering safely, not servicing as asked",
            decoded.count, decoded.size, crate::safety::MAX_IOREQ_BYTES,
        ));
        uncompleted.complete(crate::safety::sentinel_response(
            decoded.dir, decoded.size, decoded.data,
        ));
        return true;
    }

    // The latch write happens outside the panic guard below: it's
    // simple, already-tested arithmetic (ioreq::write_lane) that later
    // CFC reads depend on regardless of how THIS ioreq's own response
    // gets computed, so it must land even if the response logic panics.
    let is_config_address = ioreq::conf1_register(decoded.addr) == ioreq::Conf1Register::ConfigAddress;
    let lane = ioreq::conf1_lane_offset(decoded.addr);
    if is_config_address && !decoded.dir {
        *cf8_latch = ioreq::write_lane(*cf8_latch, lane, decoded.size, decoded.data);
    }
    let latch = *cf8_latch;

    // R1 (Ra XXXII, msg 1172, credibility proven by msg 1174's tests):
    // wrap the actual response decision in catch_unwind.
    let outcome = crate::safety::dispatch_with_panic_safety(
        decoded.dir, decoded.size, decoded.data,
        std::panic::AssertUnwindSafe(|| respond(&decoded, is_config_address, lane, latch)),
    );
    let response = match outcome {
        crate::safety::DispatchOutcome::Completed(v) => v,
        crate::safety::DispatchOutcome::Panicked { response, panic_message } => {
            log(&format!("PANIC in response handler (ioreq still answered): {panic_message}"));
            response
        }
    };
    uncompleted.complete(response);
    true
}

/// One log line per ioreq, raw fields first (msg 1165: "raw data over
/// narrative") then a conf1 gloss when it's recognizable. `cf8_latch` is
/// CONFIG_ADDRESS's current value (post this ioreq, if it just wrote
/// one) — logged alongside every CONFIG_DATA access so the bus/dev/fn/
/// register it belongs to is visible without cross-referencing an
/// earlier line by hand (Ra XXXII, msg 1166: "log the CF8 latch value
/// alongside each CFC access so the bus/dev/fn/offset decode is
/// visible").
fn format_ioreq(vcpu: u32, d: &DecodedIoreq, cf8_latch: u32) -> String {
    let base = format!(
        "vcpu={vcpu} type={:?} addr=0x{:X} data=0x{:X} count={} size={} dir={} df={} \
         data_is_ptr={} state={:?}",
        d.ty, d.addr, d.data, d.count, d.size,
        if d.dir { "read" } else { "write" }, d.df, d.data_is_ptr, d.state,
    );
    match d.ty {
        // `cf8_latch` is passed in ALREADY reflecting this ioreq (the
        // caller updates it before calling format_ioreq) — decoding it
        // rather than `d.data` matters because a byte-at-a-time /dev/
        // port write only ever carries ONE lane's worth of data in
        // `d.data`; decoding that in isolation would compute garbage
        // bus/device/function bits from a value that was never meant to
        // stand alone.
        ioreq::IoreqType::Pio => match ioreq::conf1_register(d.addr) {
            ioreq::Conf1Register::ConfigAddress if !d.dir => {
                let a = ioreq::decode_conf1_config_address(cf8_latch);
                format!(
                    "{base}  conf1 CONFIG_ADDRESS write, lane {} (latch now 0x{cf8_latch:X}): \
                     enable={} bus={} device={} function={} register=0x{:X}",
                    ioreq::conf1_lane_offset(d.addr), a.enable, a.bus, a.device, a.function, a.register,
                )
            }
            ioreq::Conf1Register::ConfigAddress => {
                format!(
                    "{base}  conf1 CONFIG_ADDRESS read, lane {} (answered from the latch, \
                     not all-ones)",
                    ioreq::conf1_lane_offset(d.addr),
                )
            }
            ioreq::Conf1Register::ConfigData => {
                // A legitimate case, not an anomaly (Ra XXXII, msg 1169
                // then corrected in msg 1171): this arrives as plain PIO
                // exactly when CF8's enable bit is CLEAR — with it set,
                // the SAME address would have retyped to a PCI-range
                // ioreq instead (see run()'s doc and the IoreqType::
                // PciConfig arm below). All-ones is the right answer
                // here regardless: an unclaimed conf1 data cycle reading
                // as "nothing here" either way.
                format!("{base}  conf1 CONFIG_DATA transfer (CF8 enable bit was clear)")
            }
            ioreq::Conf1Register::Other => {
                // Outside 0xCF8..=0xCFF entirely: Xen routed us a port we
                // never registered. Should not happen — if it does, that
                // is itself a finding worth a loud line, not a quiet one.
                format!("{base}  ANOMALY: port outside the registered 0xCF8..=0xCFF range")
            }
        },
        // Only reachable once CF8's enable bit is set AND a device is
        // registered via map_pcidev_to_ioreq_server (Ra XXXII, msg 1169
        // — that's the ONLY path a PCI_CONFIG-typed ioreq can arrive
        // through, load-bearing not speculative — see decode_pci_config_
        // addr's doc). E1 never registers a device, so seeing one here
        // is still unexpected for THIS BINARY as scoped. If one shows up
        // anyway, decode it correctly rather than fall through to the
        // generic line — that would itself be a finding.
        ioreq::IoreqType::PciConfig => {
            let a = ioreq::decode_pci_config_addr(d.addr);
            format!(
                "{base}  UNEXPECTED PCI_CONFIG-typed ioreq (E1 never registered a PCI \
                 device): segment={} bus={} device={} function={} offset=0x{:X}",
                a.segment, a.bus, a.device, a.function, a.offset,
            )
        }
        _ => base,
    }
}

#[cfg(test)]
mod uncompleted_ioreq_tests {
    use super::*;

    /// A heap-allocated, plain-Rust `sys::ioreq` standing in for a
    /// mapped page slot — `complete_slot`'s pointer writes work
    /// identically against any live `struct ioreq`, mapped or not, so
    /// this exercises the REAL completion path (not a rewritten mock of
    /// it) without any Xen FFI. Freed via `Box::from_raw` when dropped.
    pub(super) struct FakeSlot(pub(super) *mut sys::ioreq);
    impl FakeSlot {
        pub(super) fn new() -> Self {
            Self(Box::into_raw(Box::new(sys::ioreq::default())))
        }
        pub(super) fn read(&self) -> sys::ioreq {
            unsafe { ptr::read_volatile(self.0) }
        }
        /// Post a simulated request the way Xen itself would: set the
        /// fields, THEN state — real dom0 device models never observe a
        /// half-written ioreq (the hypervisor posts the fields before
        /// flipping state to READY and notifying), so tests reproduce
        /// that ordering rather than writing state first.
        pub(super) fn post_request(&self, decoded: &DecodedIoreq) {
            unsafe {
                (*self.0).addr = decoded.addr;
                (*self.0).data = decoded.data;
                (*self.0).count = decoded.count;
                (*self.0).size = decoded.size;
                (*self.0).vp_eport = decoded.vp_eport;
                (*self.0).type_ = match decoded.ty {
                    ioreq::IoreqType::Pio => sys::IOREQ_TYPE_PIO as u8,
                    ioreq::IoreqType::Copy => sys::IOREQ_TYPE_COPY as u8,
                    ioreq::IoreqType::PciConfig => sys::IOREQ_TYPE_PCI_CONFIG as u8,
                    ioreq::IoreqType::TimeOffset => sys::IOREQ_TYPE_TIMEOFFSET as u8,
                    ioreq::IoreqType::Invalidate => sys::IOREQ_TYPE_INVALIDATE as u8,
                    ioreq::IoreqType::Unknown(t) => t,
                };
                let bitfield = sys::ioreq::new_bitfield_1(
                    sys::STATE_IOREQ_NONE as u8, // fields first, state last
                    decoded.data_is_ptr as u8,
                    decoded.dir as u8,
                    decoded.df as u8,
                    0,
                );
                (*self.0)._bitfield_1 = bitfield;
                // Now flip state to READY — matches Xen posting a fully-
                // formed request before waking the device model.
                (*self.0).set_state(sys::STATE_IOREQ_READY as u8);
            }
        }
    }
    impl Drop for FakeSlot {
        fn drop(&mut self) {
            unsafe { drop(Box::from_raw(self.0)) };
        }
    }

    pub(super) fn sample_decoded(dir: bool, size: u32, data: u64) -> DecodedIoreq {
        DecodedIoreq {
            addr: 0xCF8, data, count: 1, size, vp_eport: 0,
            state: ioreq::IoreqState::Ready, data_is_ptr: false, dir, df: false,
            ty: ioreq::IoreqType::Pio,
        }
    }

    #[test]
    fn complete_writes_the_response_and_state_iresp_ready() {
        let fake = FakeSlot::new();
        let decoded = sample_decoded(true, 4, 0);
        let u = unsafe { UncompletedIoreq::new(fake.0, decoded) };
        u.complete(0xDEAD_BEEF);

        let after = fake.read();
        assert_eq!(after.data, 0xDEAD_BEEF);
        assert_eq!(after.state(), sys::STATE_IORESP_READY as u8);
    }

    #[test]
    fn drop_without_complete_still_answers_with_the_sentinel() {
        // The exact scenario R1/R3-R4 exist for: some path (an early
        // `continue`, a panic) never calls complete() at all.
        let fake = FakeSlot::new();
        let decoded = sample_decoded(true, 4, 0);
        {
            let _u = unsafe { UncompletedIoreq::new(fake.0, decoded) };
            // _u drops here WITHOUT ever calling complete().
        }

        let after = fake.read();
        assert_eq!(after.data, 0xFFFF_FFFF, "a read must still get all-ones");
        assert_eq!(after.state(), sys::STATE_IORESP_READY as u8);
    }

    #[test]
    fn drop_after_explicit_complete_does_not_write_a_second_time() {
        // Proves the `completed` flag actually suppresses the Drop
        // fallback — complete()'s response must be the one that survives,
        // not overwritten by the sentinel a moment later when the (now
        // logically-consumed) value's Drop glue runs.
        let fake = FakeSlot::new();
        let decoded = sample_decoded(true, 4, 0);
        let u = unsafe { UncompletedIoreq::new(fake.0, decoded) };
        u.complete(0x1234);
        // u is moved-from and dropped by now; if Drop double-wrote, this
        // would fail (the sentinel is a very different value here).
        assert_eq!(fake.read().data, 0x1234);
    }

    #[test]
    fn drop_fallback_on_a_write_echoes_the_write_data_not_all_ones() {
        let fake = FakeSlot::new();
        let decoded = sample_decoded(false, 4, 0x5555);
        drop(unsafe { UncompletedIoreq::new(fake.0, decoded) });
        assert_eq!(fake.read().data, 0x5555);
    }
}

/// The full ioreq state machine, driven with no hypervisor anywhere — Ra
/// XXXII's original brief said this was untestable (msg 1165: "the FFI
/// path cannot be unit-tested"); msg 1174 corrected that as false, and
/// these tests are the proof: an ordinary heap-allocated `struct ioreq`
/// stands in for a mapped page slot, a fake request is posted into it
/// exactly the way Xen would (fields, then state — see `FakeSlot::
/// post_request`), `dispatch_one_ioreq_with` runs against it, and the
/// slot is read back to check what actually happened.
#[cfg(test)]
mod dispatch_one_ioreq_tests {
    use super::uncompleted_ioreq_tests::{sample_decoded, FakeSlot};
    use super::*;

    #[test]
    fn a_config_address_write_then_read_round_trips_through_the_latch() {
        let fake = FakeSlot::new();
        let mut latch = 0u32;
        let mut logged = Vec::new();
        let mut log = |line: &str| logged.push(line.to_string());

        // Write 0x8000_1810 to CONFIG_ADDRESS (bus=0 device=3 register=0x10).
        fake.post_request(&sample_decoded(false, 4, 0x8000_1810));
        let processed = dispatch_one_ioreq(fake.0, 0, &mut latch, &mut log, &mut Devices::new(0xF000_0000));
        assert!(processed, "a READY request must be processed");
        assert_eq!(latch, 0x8000_1810, "the latch must reflect the write");
        assert_eq!(fake.read().state(), sys::STATE_IORESP_READY as u8);

        // Read it back — must come from the latch, not all-ones (this is
        // the exact bug msg 1166 exists to prevent).
        fake.post_request(&sample_decoded(true, 4, 0));
        dispatch_one_ioreq(fake.0, 0, &mut latch, &mut log, &mut Devices::new(0xF000_0000));
        assert_eq!(fake.read().data, 0x8000_1810);
    }

    #[test]
    fn a_slot_not_in_ready_state_is_left_alone_and_reports_not_processed() {
        // No post_request() call — the fresh FakeSlot's state is
        // whatever sys::ioreq::default() gives it (STATE_IOREQ_NONE, 0),
        // simulating a stray wakeup on nothing.
        let fake = FakeSlot::new();
        let mut latch = 0u32;
        let mut log = |_: &str| {};
        let processed = dispatch_one_ioreq(fake.0, 0, &mut latch, &mut log, &mut Devices::new(0xF000_0000));
        assert!(!processed, "caller must not notify when nothing was actually dispatched");
        assert_eq!(fake.read().state(), sys::STATE_IOREQ_NONE as u8, "an untouched slot must stay untouched");
    }

    #[test]
    fn state_transitions_to_iresp_ready_never_directly_to_none() {
        // R3/R4 (Ra XXXII, msg 1172): the exact silent-corruption
        // trapdoor this guards — Xen's monotonicity check lives INSIDE
        // wait_for_io's loop, so a READY->NONE jump would satisfy the
        // loop's exit condition before that check ever runs.
        let fake = FakeSlot::new();
        let mut latch = 0u32;
        let mut log = |_: &str| {};
        fake.post_request(&sample_decoded(true, 4, 0));
        dispatch_one_ioreq(fake.0, 0, &mut latch, &mut log, &mut Devices::new(0xF000_0000));
        assert_eq!(fake.read().state(), sys::STATE_IORESP_READY as u8);
        assert_ne!(fake.read().state(), sys::STATE_IOREQ_NONE as u8);
    }

    #[test]
    fn a_panicking_handler_still_completes_the_request_with_a_sentinel() {
        // R1, proven through the REAL dispatch path this time (not just
        // safety::dispatch_with_panic_safety's own isolated tests) — Ra
        // XXXII, msg 1174: "R1 is not credible as a claim until a test
        // proves a panicking handler still completes the request."
        let fake = FakeSlot::new();
        let mut latch = 0u32;
        let mut logged = Vec::new();
        let mut log = |line: &str| logged.push(line.to_string());

        fake.post_request(&sample_decoded(true, 4, 0));
        let processed = dispatch_one_ioreq_with(
            fake.0, 0, &mut latch, &mut log,
            |_decoded, _is_config_address, _lane, _latch| -> u64 {
                panic!("simulated bug in the response handler");
            },
        );

        assert!(processed);
        let after = fake.read();
        assert_eq!(after.data, 0xFFFF_FFFF, "a read must still get all-ones back");
        assert_eq!(after.state(), sys::STATE_IORESP_READY as u8, "still completed, never left hanging");
        assert!(
            logged.iter().any(|l| l.contains("PANIC") && l.contains("simulated bug")),
            "the panic must be logged loudly, not swallowed: {logged:?}"
        );
    }

    #[test]
    fn a_panicking_handler_on_a_write_echoes_the_write_data() {
        let fake = FakeSlot::new();
        let mut latch = 0u32;
        let mut log = |_: &str| {};
        fake.post_request(&sample_decoded(false, 4, 0x4242));
        dispatch_one_ioreq_with(
            fake.0, 0, &mut latch, &mut log,
            |_, _, _, _| -> u64 { panic!("bug") },
        );
        assert_eq!(fake.read().data, 0x4242);
    }

    #[test]
    fn count_size_over_the_cap_is_clamped_and_still_completed() {
        // R7 (Ra XXXII, msg 1172): a rep-prefixed access against our
        // range must be answered safely, not serviced as asked and not
        // silently dropped.
        let fake = FakeSlot::new();
        let mut latch = 0u32;
        let mut logged = Vec::new();
        let mut log = |line: &str| logged.push(line.to_string());

        let mut oversized = sample_decoded(true, 4, 0);
        oversized.count = 2000; // 2000 * 4 = 8000 bytes, over the 4096 cap
        fake.post_request(&oversized);

        let processed = dispatch_one_ioreq(fake.0, 0, &mut latch, &mut log, &mut Devices::new(0xF000_0000));
        assert!(processed);
        let after = fake.read();
        assert_eq!(after.data, 0xFFFF_FFFF, "still answered, with a safe sentinel");
        assert_eq!(after.state(), sys::STATE_IORESP_READY as u8);
        assert!(
            logged.iter().any(|l| l.contains("ANOMALY") && l.contains("count=2000")),
            "the violation must be logged, not silently clamped: {logged:?}"
        );
    }

    #[test]
    fn exactly_one_completion_write_per_dispatched_request() {
        // R4: dispatching the SAME slot twice in a row must not double-
        // complete it — the second call sees a slot already in
        // STATE_IORESP_READY (not READY), and must leave it alone.
        let fake = FakeSlot::new();
        let mut latch = 0u32;
        let mut log = |_: &str| {};

        fake.post_request(&sample_decoded(true, 4, 0));
        let first = dispatch_one_ioreq(fake.0, 0, &mut latch, &mut log, &mut Devices::new(0xF000_0000));
        assert!(first);
        let after_first = fake.read();

        let second = dispatch_one_ioreq(fake.0, 0, &mut latch, &mut log, &mut Devices::new(0xF000_0000));
        assert!(!second, "a slot not in READY state must not be re-dispatched");
        let after_second = fake.read();
        assert_eq!(after_first.data, after_second.data, "no second write occurred");
    }

    #[test]
    fn writes_leave_the_response_data_as_the_echoed_write_not_a_computed_read() {
        let fake = FakeSlot::new();
        let mut latch = 0u32;
        let mut log = |_: &str| {};
        fake.post_request(&sample_decoded(false, 4, 0xABCD_1234));
        dispatch_one_ioreq(fake.0, 0, &mut latch, &mut log, &mut Devices::new(0xF000_0000));
        assert_eq!(fake.read().data, 0xABCD_1234, "a write's own data is echoed back, untouched");
    }
}

/// The fork-reaper (Ra XXXIV, msg 3641/thread `dbac6d21`). Two tiers,
/// matching what's actually testable: `reap_pending_slots` is pure
/// state-machine logic over raw pointers, exercised with `FakeSlot`s
/// exactly like `dispatch_one_ioreq_tests` above — no fork needed. The
/// LAST test is different on purpose: Ra's own bar was "the thing I do
/// not trust is the plumbing between a dead child and a live parent,
/// and only the real fork exercises that" — a unit test of the reap
/// FUNCTION alone cannot prove `fork`/`waitpid`/`PR_SET_PDEATHSIG`
/// actually behave as designed, so that one test uses a REAL `fork()`
/// and a REAL `SIGKILL`, against an `mmap(MAP_SHARED|MAP_ANONYMOUS)`
/// page — the same cross-process-shared-memory property
/// `xenforeignmemory_map`'s real mapping has, and the reason a plain
/// heap allocation would not prove anything (a `Box`/`Vec` page is only
/// copy-on-write across `fork`; a write in the child would never become
/// visible to the parent, silently testing nothing).
#[cfg(test)]
mod reaper_tests {
    use super::uncompleted_ioreq_tests::{sample_decoded, FakeSlot};
    use super::*;

    #[test]
    fn a_ready_slot_is_completed_with_the_correct_sentinel_for_read_and_write() {
        let read_slot = FakeSlot::new();
        read_slot.post_request(&sample_decoded(true, 4, 0));
        let write_slot = FakeSlot::new();
        write_slot.post_request(&sample_decoded(false, 4, 0x5555_AAAA));

        let mut log = |_: &str| {};
        let slots = [read_slot.0, write_slot.0];
        let outcome = reap_pending_slots(1, |vcpu| slots[vcpu as usize], &mut log);

        assert_eq!(outcome.completed, vec![0, 1]);
        assert_eq!(outcome.to_notify, vec![0, 1]);
        assert_eq!(read_slot.read().state(), sys::STATE_IORESP_READY as u8);
        assert_eq!(read_slot.read().data, 0xFFFF_FFFF, "a read's sentinel is all-ones");
        assert_eq!(write_slot.read().state(), sys::STATE_IORESP_READY as u8);
        assert_eq!(write_slot.read().data, 0x5555_AAAA, "a write's sentinel echoes the write data");
    }

    #[test]
    fn an_inprocess_slot_is_completed_same_as_ready() {
        // The worker could die AFTER the hypervisor set INPROCESS but
        // BEFORE dispatch_one_ioreq_with got around to completing it —
        // that gap is exactly what this mechanism exists to close, so
        // INPROCESS must be treated the same as READY, not skipped.
        let fake = FakeSlot::new();
        fake.post_request(&sample_decoded(true, 4, 0));
        unsafe { (*fake.0).set_state(sys::STATE_IOREQ_INPROCESS as u8) };

        let mut log = |_: &str| {};
        let outcome = reap_pending_slots(0, |_| fake.0, &mut log);

        assert_eq!(outcome.completed, vec![0]);
        assert_eq!(outcome.to_notify, vec![0]);
        assert_eq!(fake.read().state(), sys::STATE_IORESP_READY as u8);
    }

    #[test]
    fn a_slot_already_answered_is_notified_but_never_re_completed() {
        // Ra XXXIV, ruling 4da57197: the worker may have completed this
        // slot correctly and then died BEFORE calling xenevtchn_notify —
        // read against xen/common/ioreq.c, a vCPU that already crossed
        // into _VPF_blocked_in_xen will NOT re-evaluate the shared
        // page's state on its own; only an event-channel notify wakes
        // it. So this slot needs a DEFENSIVE NOTIFY. It must NOT be
        // re-completed: R4 is exactly-once, and re-completing would
        // overwrite the worker's real answer (0x1234) with an all-ones
        // sentinel — corruption strictly worse than the stranding this
        // exists to prevent.
        let fake = FakeSlot::new();
        fake.post_request(&sample_decoded(true, 4, 0));
        unsafe {
            (*fake.0).set_state(sys::STATE_IORESP_READY as u8);
            (*fake.0).data = 0x1234; // a value complete_slot's sentinel would never produce
        }

        let mut log = |_: &str| {};
        let outcome = reap_pending_slots(0, |_| fake.0, &mut log);

        assert!(outcome.completed.is_empty(), "an already-completed slot must not be re-completed");
        assert_eq!(outcome.to_notify, vec![0], "but it DOES need a defensive notify");
        assert_eq!(fake.read().data, 0x1234, "the worker's real answer must survive untouched");
        assert_eq!(fake.read().state(), sys::STATE_IORESP_READY as u8);
    }

    #[test]
    fn a_none_slot_with_nothing_posted_needs_neither_completion_nor_notify() {
        let fake = FakeSlot::new(); // default: STATE_IOREQ_NONE, data=0
        let mut log = |_: &str| {};
        let outcome = reap_pending_slots(0, |_| fake.0, &mut log);
        assert!(outcome.completed.is_empty());
        assert!(outcome.to_notify.is_empty());
        assert_eq!(fake.read().state(), sys::STATE_IOREQ_NONE as u8);
    }

    #[test]
    fn one_pass_over_mixed_vcpu_states_completes_and_notifies_exactly_right() {
        let ready = FakeSlot::new();
        ready.post_request(&sample_decoded(true, 4, 0));
        let inprocess = FakeSlot::new();
        inprocess.post_request(&sample_decoded(true, 4, 0));
        unsafe { (*inprocess.0).set_state(sys::STATE_IOREQ_INPROCESS as u8) };
        let resp_ready = FakeSlot::new();
        resp_ready.post_request(&sample_decoded(true, 4, 0));
        unsafe { (*resp_ready.0).set_state(sys::STATE_IORESP_READY as u8) };
        let none = FakeSlot::new();

        let slots = [ready.0, inprocess.0, resp_ready.0, none.0];
        let mut log = |_: &str| {};
        let outcome = reap_pending_slots(3, |vcpu| slots[vcpu as usize], &mut log);

        assert_eq!(outcome.completed, vec![0, 1], "only READY and INPROCESS get completed");
        assert_eq!(outcome.to_notify, vec![0, 1, 2], "RESP_READY joins the notify set without being re-completed");
        assert_eq!(ready.read().state(), sys::STATE_IORESP_READY as u8);
        assert_eq!(inprocess.read().state(), sys::STATE_IORESP_READY as u8);
    }

    #[test]
    fn the_reaper_actually_completes_a_slot_after_a_real_sigkill() {
        // Real shared memory across a REAL fork -- see this module's own
        // doc for why a Box/Vec page would prove nothing here.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let addr = unsafe {
            libc::mmap(
                ptr::null_mut(), page_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1, 0,
            )
        };
        assert_ne!(addr, libc::MAP_FAILED, "mmap: {}", std::io::Error::last_os_error());
        let slot = addr as *mut sys::ioreq;

        // Post a request the "worker" received but will never answer --
        // same field-then-state ordering FakeSlot::post_request uses,
        // written directly since this is real mmap'd memory, not a
        // FakeSlot's own heap allocation.
        let decoded = sample_decoded(true, 4, 0);
        unsafe {
            (*slot).addr = decoded.addr;
            (*slot).data = decoded.data;
            (*slot).count = decoded.count;
            (*slot).size = decoded.size;
            (*slot).vp_eport = decoded.vp_eport;
            (*slot).type_ = sys::IOREQ_TYPE_PIO as u8;
            (*slot)._bitfield_1 =
                sys::ioreq::new_bitfield_1(sys::STATE_IOREQ_NONE as u8, 0, decoded.dir as u8, 0, 0);
            (*slot).set_state(sys::STATE_IOREQ_READY as u8);
        }

        let mut log_lines: Vec<String> = Vec::new();
        let mut log = |line: &str| log_lines.push(line.to_string());
        let result = fork_and_reap_with(|_vcpu| slot, 0, |_vcpu| {}, &mut log);

        match result.expect("fork_and_reap_with must not itself error in either process") {
            ForkRole::Worker => {
                // We are the child. No allocation, no logging, no
                // `panic!`-based control flow before dying -- a SIGKILL
                // is the entire point of this test, and this path must
                // never continue on to report a spurious test result of
                // its own (a forked child inherits the WHOLE test
                // binary's memory, including this function's own
                // continuation, so it must diverge here, not fall
                // through).
                unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
                // SIGKILL cannot be caught, blocked, or ignored, and is
                // delivered before `kill()` returns control to us here —
                // this line never actually executes.
                unreachable!("SIGKILL does not return");
            }
            ForkRole::Reaper { child_exit, completed_vcpus } => {
                assert_eq!(child_exit, ChildExit::Signaled(libc::SIGKILL));
                assert_eq!(completed_vcpus, vec![0], "the reaper must have actually walked and completed vcpu 0");
                let after = read_slot(slot);
                assert_eq!(
                    ioreq::IoreqState::from_raw(after.state), ioreq::IoreqState::RespReady,
                    "must be completed via IORESP_READY, never left at READY and never NONE"
                );
                assert_eq!(after.data, 0xFFFF_FFFF, "a read's sentinel is all-ones");
            }
        }

        unsafe { libc::munmap(addr, page_size) };
    }
}

/// Phase B's "test that defines done" (Ra XXXII, msg 1178) — a T1
/// synthetic driver that walks the device EXACTLY as Linux does and
/// asserts on what it OBSERVES, never on `Devices`'/`ConfigSpace`'s own
/// fields. Every access below goes through [`dispatch_one_ioreq`] (the
/// SAME production entry point `event_loop` calls) and a [`FakeSlot`]
/// standing in for the mapped ioreq page — this is the real dispatch
/// code under test, not a reimplementation of it.
#[cfg(test)]
mod phase_b_tests {
    use super::uncompleted_ioreq_tests::FakeSlot;
    use super::*;
    use crate::pciconfig;

    const BAR0_BASE: u64 = 0xF000_0000;

    /// The guest-visible surface a real driver touches: conf1 PIO
    /// (CF8/CFC), and BAR0 MMIO — nothing here knows what's on the other
    /// side, matching how a real driver has no idea it's talking to our
    /// code specifically.
    struct TestBus {
        fake: FakeSlot,
        latch: u32,
        devices: Devices,
    }

    impl TestBus {
        /// Comes up with Memory Space Enable ALREADY SET — the state every
        /// real driver actually observes, and the structural fix for a
        /// footgun that bit this crate three times (Ra XXIV, msg 4910;
        /// ruling `60bc15db`'s shape: at the read site, "decode disabled"
        /// and "register genuinely reads all-ones" are indistinguishable,
        /// so a forgotten precondition returns a plausible number instead
        /// of announcing itself).
        ///
        /// This is not merely the cheapest of the three fixes Ra offered —
        /// it is the FAITHFUL one. Linux's PCI core enables decode in
        /// `pci_enable_device()` before any driver's `probe()` runs, so a
        /// function with decode still off is a state no driver is ever
        /// handed. Defaulting to it modelled a fiction. The two tests that
        /// genuinely want decode off (BAR sizing, R10) clear the bit
        /// themselves, in the same explicit dance the kernel does — which
        /// is the point: the unrealistic state is now the one you have to
        /// ask for, out loud, at the site that depends on it.
        fn new() -> Self {
            let mut bus =
                Self { fake: FakeSlot::new(), latch: 0, devices: Devices::new(BAR0_BASE as u32) };
            bus.enable_memory_space();
            bus
        }

        fn dispatch(&mut self, decoded: DecodedIoreq) {
            self.fake.post_request(&decoded);
            let mut log = |_: &str| {};
            let processed = dispatch_one_ioreq(self.fake.0, 0, &mut self.latch, &mut log, &mut self.devices);
            assert!(processed, "a freshly-posted READY request must always be processed");
        }

        fn pio_write(&mut self, port: u16, size: u32, value: u64) {
            self.dispatch(DecodedIoreq {
                addr: u64::from(port), data: value, count: 1, size, vp_eport: 0,
                state: ioreq::IoreqState::Ready, data_is_ptr: false, dir: false, df: false,
                ty: ioreq::IoreqType::Pio,
            });
        }

        fn pio_read(&mut self, port: u16, size: u32) -> u64 {
            self.dispatch(DecodedIoreq {
                addr: u64::from(port), data: 0, count: 1, size, vp_eport: 0,
                state: ioreq::IoreqState::Ready, data_is_ptr: false, dir: true, df: false,
                ty: ioreq::IoreqType::Pio,
            });
            self.fake.read().data
        }

        fn conf1_address(bus: u8, device: u8, function: u8, register: u8) -> u32 {
            (1u32 << 31) | (u32::from(bus) << 16) | (u32::from(device) << 11)
                | (u32::from(function) << 8) | u32::from(register & 0xFC)
        }

        /// `pci_conf1_read/write_config_dword` as Linux implements them:
        /// write the SBDF+register to CF8 with the enable bit set, then
        /// touch CFC. With CF8 enabled, Xen retypes that CFC access to
        /// `IOREQ_TYPE_PCI_CONFIG` with the SBDF pre-decoded (ruling
        /// 30a46fe1) — so this constructs THAT ioreq shape, matching what
        /// Xen would actually hand us, not a plain PIO one.
        fn config_read(&mut self, bus: u8, device: u8, function: u8, register: u8, size: u32) -> u64 {
            self.pio_write(0xCF8, 4, u64::from(Self::conf1_address(bus, device, function, register)));
            let sbdf = (u64::from(bus) << 8) | (u64::from(device) << 3) | u64::from(function);
            self.dispatch(DecodedIoreq {
                addr: (sbdf << 32) | u64::from(register), data: 0, count: 1, size, vp_eport: 0,
                state: ioreq::IoreqState::Ready, data_is_ptr: false, dir: true, df: false,
                ty: ioreq::IoreqType::PciConfig,
            });
            self.fake.read().data
        }

        fn config_write(&mut self, bus: u8, device: u8, function: u8, register: u8, size: u32, value: u64) {
            self.pio_write(0xCF8, 4, u64::from(Self::conf1_address(bus, device, function, register)));
            let sbdf = (u64::from(bus) << 8) | (u64::from(device) << 3) | u64::from(function);
            self.dispatch(DecodedIoreq {
                addr: (sbdf << 32) | u64::from(register), data: value, count: 1, size, vp_eport: 0,
                state: ioreq::IoreqState::Ready, data_is_ptr: false, dir: false, df: false,
                ty: ioreq::IoreqType::PciConfig,
            });
        }

        fn mmio_read(&mut self, addr: u64, size: u32) -> u64 {
            self.dispatch(DecodedIoreq {
                addr, data: 0, count: 1, size, vp_eport: 0,
                state: ioreq::IoreqState::Ready, data_is_ptr: false, dir: true, df: false,
                ty: ioreq::IoreqType::Copy,
            });
            self.fake.read().data
        }

        fn mmio_write(&mut self, addr: u64, size: u32, value: u64) {
            self.dispatch(DecodedIoreq {
                addr, data: value, count: 1, size, vp_eport: 0,
                state: ioreq::IoreqState::Ready, data_is_ptr: false, dir: false, df: false,
                ty: ioreq::IoreqType::Copy,
            });
        }

        /// Set 00:01.0's Command register Memory Space Enable bit — the
        /// real precondition Linux's own MMIO accesses always run under
        /// (drivers/pci/probe.c enables decode before touching a BAR's
        /// contents at all; R10 exists specifically so we honor it).
        fn enable_memory_space(&mut self) {
            let command = self.config_read(0, 1, 0, 0x04, 2);
            self.config_write(0, 1, 0, 0x04, 2, command | 0b10);
        }

        /// Walk 00:01.0's capability chain the way Linux's own
        /// `pci_scan_device`/`msix_setup_entries` do: Status bit 4, then
        /// the Capabilities Pointer, then `cap_next` until 0. Returns
        /// `(cap_id, cap_offset)` pairs in chain order.
        fn walk_capabilities(&mut self) -> Vec<(u8, u8)> {
            let status = self.config_read(0, 1, 0, 0x06, 2);
            assert_ne!(status & 0x10, 0, "Status.Capabilities List bit must be set");
            let mut ptr = self.config_read(0, 1, 0, 0x34, 1) as u8;
            let mut seen = std::collections::HashSet::new();
            let mut chain = Vec::new();
            while ptr != 0 {
                assert!(seen.insert(ptr), "capability chain must not cycle back to offset {ptr:#x}");
                let cap_id = self.config_read(0, 1, 0, ptr, 1) as u8;
                chain.push((cap_id, ptr));
                ptr = self.config_read(0, 1, 0, ptr + 1, 1) as u8;
            }
            chain
        }

        /// Find 00:01.0's virtio-shaped cap whose `cfg_type` byte
        /// matches (1=COMMON_CFG, 2=NOTIFY_CFG, 3=ISR_CFG, 4=DEVICE_CFG)
        /// and return its BAR-relative `offset` field — read from the
        /// capability itself, like `walk_capabilities`'s own MSI-X
        /// lookups already do, never from this crate's own BAR0_*_OFFSET
        /// constants.
        fn virtio_cap_offset(&mut self, cfg_type: u8) -> u64 {
            let chain = self.walk_capabilities();
            for (id, ptr) in chain {
                if id == 0x09 && self.config_read(0, 1, 0, ptr + 3, 1) as u8 == cfg_type {
                    return self.config_read(0, 1, 0, ptr + 8, 4);
                }
            }
            panic!("no virtio cap with cfg_type {cfg_type} found");
        }

        fn common_cfg_read(&mut self, field_offset: u64, size: u32) -> u64 {
            let base = self.virtio_cap_offset(1); // VIRTIO_PCI_CAP_COMMON_CFG
            self.mmio_read(BAR0_BASE + base + field_offset, size)
        }

        fn common_cfg_write(&mut self, field_offset: u64, size: u32, value: u64) {
            let base = self.virtio_cap_offset(1); // VIRTIO_PCI_CAP_COMMON_CFG
            self.mmio_write(BAR0_BASE + base + field_offset, size, value);
        }

        fn isr_cfg_read(&mut self, size: u32) -> u64 {
            let base = self.virtio_cap_offset(3); // VIRTIO_PCI_CAP_ISR_CFG
            self.mmio_read(BAR0_BASE + base, size)
        }

        fn notify_cfg_write(&mut self, value: u64) {
            let base = self.virtio_cap_offset(2); // VIRTIO_PCI_CAP_NOTIFY_CFG
            self.mmio_write(BAR0_BASE + base, 2, value);
        }
    }

    #[test]
    fn t1_pci_check_type1_self_test_passes() {
        // Linux's own gate for "does conf1 PCI exist at all" — write
        // 0x80000000, read it back, require an exact match.
        let mut bus = TestBus::new();
        bus.pio_write(0xCF8, 4, 0x8000_0000);
        assert_eq!(bus.pio_read(0xCF8, 4), 0x8000_0000);
    }

    #[test]
    fn t1_bus_scan_finds_exactly_our_two_functions() {
        let mut bus = TestBus::new();
        let host_bridge_id = bus.config_read(0, 0, 0, 0x00, 4);
        assert_eq!(host_bridge_id & 0xFFFF, 0x1AF4, "00:00.0 vendor id");
        assert_eq!(host_bridge_id >> 16, 0x0000, "00:00.0 device id");

        let virtio_input_id = bus.config_read(0, 1, 0, 0x00, 4);
        assert_eq!(virtio_input_id & 0xFFFF, 0x1AF4, "00:01.0 vendor id");
        assert_eq!(virtio_input_id >> 16, 0x1052, "00:01.0 device id");

        let nothing = bus.config_read(0, 2, 0, 0x00, 4);
        assert_eq!(nothing, 0xFFFF_FFFF, "an unregistered device must read as all-ones (absent)");
    }

    #[test]
    fn t1_class_codes_are_correct() {
        let mut bus = TestBus::new();
        // Revision at 0x08 (1 byte), class code at 0x09-0x0B (3 bytes) —
        // read as one dword from 0x08 and shift the revision byte off.
        let host_bridge_class = bus.config_read(0, 0, 0, 0x08, 4) >> 8;
        assert_eq!(host_bridge_class, 0x06_00_00, "00:00.0 class (bridge/host)");
        let virtio_input_class = bus.config_read(0, 1, 0, 0x08, 4) >> 8;
        assert_eq!(virtio_input_class, 0x09_80_00, "00:01.0 class (input/other)");
    }

    #[test]
    fn t1_bar0_sizing_walks_exactly_as_linux_does() {
        let mut bus = TestBus::new();
        // drivers/pci/probe.c's own dance: save COMMAND, clear decode
        // enable, probe the BAR with all-ones, read the size mask back,
        // restore both.
        let command = bus.config_read(0, 1, 0, 0x04, 2);
        bus.config_write(0, 1, 0, 0x04, 2, command & !0b11);
        let saved_bar0 = bus.config_read(0, 1, 0, 0x10, 4);
        bus.config_write(0, 1, 0, 0x10, 4, 0xFFFF_FFFF);
        let size_mask = bus.config_read(0, 1, 0, 0x10, 4);
        assert_eq!(size_mask, u64::from(!(0x8000u32 - 1)), "size mask must be exactly ~(32768-1)");
        assert_eq!(size_mask & 0xF, 0, "low type bits (memory/32-bit/non-prefetchable) preserved as 0");
        bus.config_write(0, 1, 0, 0x10, 4, saved_bar0);
        bus.config_write(0, 1, 0, 0x04, 2, command);
    }

    #[test]
    fn t1_capability_chain_walks_to_its_terminator_with_all_five_caps_well_formed() {
        let mut bus = TestBus::new();
        let chain = bus.walk_capabilities();
        assert_eq!(chain.len(), 5, "all five caps must be found: {chain:?}");
        let virtio_caps: Vec<u8> = chain.iter()
            .filter(|(id, _)| *id == 0x09)
            .map(|(_, ptr)| bus.config_read(0, 1, 0, *ptr + 3, 1) as u8)
            .collect();
        assert_eq!(virtio_caps.len(), 4, "exactly four virtio-shaped caps");
        for want in [1u8, 2, 3, 4] { // COMMON_CFG, NOTIFY_CFG, ISR_CFG, DEVICE_CFG
            assert!(virtio_caps.contains(&want), "missing virtio cfg_type {want}: {virtio_caps:?}");
        }
        assert_eq!(chain.iter().filter(|(id, _)| *id == 0x11).count(), 1, "exactly one MSI-X cap");
    }

    #[test]
    fn t1_num_queues_and_msix_vector_count_are_widened_together_eventq_plus_statusq() {
        // NUM_QUEUES and MSIX_VECTOR_COUNT moved 1->2 and 2->3 in one
        // commit (virtio-input spec 5.8: eventq + statusq) -- discovered
        // through the same two surfaces a real driver reads, never this
        // crate's own constants directly.
        let mut bus = TestBus::new();
        assert_eq!(bus.common_cfg_read(0x12, 2), 2, "num_queues must report both eventq and statusq");

        let chain = bus.walk_capabilities();
        let (_, msix_ptr) = *chain.iter().find(|(id, _)| *id == 0x11).expect("no MSI-X cap found");
        // Message Control's low 11 bits are Table Size - 1 (standard PCI
        // MSI-X capability, spec-fixed layout — same field this crate's
        // own build_capability_list() writes).
        let message_control = bus.config_read(0, 1, 0, msix_ptr + 2, 2);
        assert_eq!(message_control & 0x07FF, 2, "table size - 1 must be 2 -- three vectors: config, eventq, statusq");
    }

    #[test]
    fn t1_msix_mask_raise_unmask_matches_r11_exactly() {
        let mut bus = TestBus::new();
        // Find the MSI-X cap and its table/PBA offsets FROM THE CHAIN,
        // like a real driver would (drivers/pci/msi/msi.c reads table_
        // offset_bir/pba_offset_bir out of the capability itself) —
        // never from this crate's own BAR0_MSIX_TABLE_OFFSET constant.
        let chain = bus.walk_capabilities();
        let (_, msix_ptr) = *chain.iter().find(|(id, _)| *id == 0x11).expect("no MSI-X cap found");
        let table_offset_bir = bus.config_read(0, 1, 0, msix_ptr + 4, 4) as u32;
        let pba_offset_bir = bus.config_read(0, 1, 0, msix_ptr + 8, 4) as u32;
        let table_bar_offset = u64::from(table_offset_bir & !0x7);
        let pba_bar_offset = u64::from(pba_offset_bir & !0x7);

        // Mask vector 0 (vector_control is the 4th dword of its 16-byte
        // table entry).
        bus.mmio_write(BAR0_BASE + table_bar_offset + 12, 4, 1);
        let outcome = bus.devices.raise_input_vector(0);
        assert!(matches!(outcome, pciconfig::MsixOutcome::Pending), "masked: must not send");
        let pba = bus.mmio_read(BAR0_BASE + pba_bar_offset, 4);
        assert_eq!(pba & 1, 1, "PBA bit 0 must be set while masked and pending");

        // Unmask — must send now (per this crate's own record; a real
        // inject_msi isn't wired yet, see Devices::mmio_response's doc)
        // and clear PBA.
        bus.mmio_write(BAR0_BASE + table_bar_offset + 12, 4, 0);
        let pba_after = bus.mmio_read(BAR0_BASE + pba_bar_offset, 4);
        assert_eq!(pba_after & 1, 0, "PBA bit 0 must be cleared after unmask");
    }

    #[test]
    fn t1_msix_reset_zeroes_table_and_pba_then_remasks_every_vector() {
        let mut bus = TestBus::new();
        let chain = bus.walk_capabilities();
        let (_, msix_ptr) = *chain.iter().find(|(id, _)| *id == 0x11).unwrap();
        let table_offset_bir = bus.config_read(0, 1, 0, msix_ptr + 4, 4) as u32;
        let table_bar_offset = u64::from(table_offset_bir & !0x7);

        bus.mmio_write(BAR0_BASE + table_bar_offset, 4, 0xAAAA_AAAA); // message_address_lo
        bus.mmio_write(BAR0_BASE + table_bar_offset + 12, 4, 0); // unmask vector 0

        bus.devices.reset_input_msix();

        assert_eq!(bus.mmio_read(BAR0_BASE + table_bar_offset, 4), 0, "table must be zeroed");
        let vector_control = bus.mmio_read(BAR0_BASE + table_bar_offset + 12, 4);
        assert_eq!(vector_control & 1, 1, "every vector must be RE-MASKED after reset");
    }

    #[test]
    fn t1_test_bus_is_born_decode_enabled_so_a_forgotten_precondition_is_impossible() {
        // The structural half of Ra XXIV msg 4910's fix, asserted rather
        // than merely relied upon: if someone later reverts `new()` to the
        // old decode-disabled birth state, THIS test names exactly what
        // broke, instead of eleven MMIO tests each failing with a
        // plausible-looking 0xFFFF_FFFF that reads like a real bus answer.
        let mut bus = TestBus::new();
        let command = bus.config_read(0, 1, 0, 0x04, 2);
        assert_eq!(command & 0b10, 0b10, "Memory Space Enable must already be set at birth");
    }

    #[test]
    fn t1_decode_enable_gates_mmio_immediately_r10() {
        // Deliberately clears the bit `TestBus::new()` now sets — the
        // unrealistic state, asked for out loud, exactly where it matters.
        let mut bus = TestBus::new();
        let command = bus.config_read(0, 1, 0, 0x04, 2);
        bus.config_write(0, 1, 0, 0x04, 2, command & !0b10); // clear Memory Space Enable
        let read_while_disabled = bus.mmio_read(BAR0_BASE, 4);
        assert_eq!(read_while_disabled, 0xFFFF_FFFF, "must read as unclaimed the instant Memory Space Enable clears");
        bus.config_write(0, 1, 0, 0x04, 2, command); // restore
    }

    // -------------------------------------------------------------
    // Phase C1 (Ra XXXII msg 1180): the virtio-input function becomes a
    // real virtio device at the COMMON_CFG level. Same T1 discipline as
    // Phase B — every field offset below is the VIRTIO 1.x spec's own
    // `struct virtio_pci_common_cfg` layout (the same struct a real
    // driver's `virtio_pci_modern.c` compiles against), hardcoded here
    // the same way the MSI-X table's `+12` (vector_control) already is
    // in the tests above — and the COMMON_CFG/ISR_CFG/NOTIFY_CFG WINDOW
    // locations are discovered from the capability chain via
    // `virtio_cap_offset`, never from this crate's own BAR0_*_OFFSET
    // constants.

    #[test]
    fn t1_feature_negotiation_offers_only_version_1() {
        let mut bus = TestBus::new();
        bus.common_cfg_write(0x00, 4, 0); // device_feature_select = 0
        assert_eq!(bus.common_cfg_read(0x04, 4), 0, "bits 0-31 must offer nothing");
        bus.common_cfg_write(0x00, 4, 1); // device_feature_select = 1
        let high = bus.common_cfg_read(0x04, 4);
        assert_eq!(high & 1, 1, "bit 32 (VIRTIO_F_VERSION_1) must be offered");
        assert_eq!(high & !1, 0, "nothing else may be offered -- specifically not bit 40 (VIRTIO_F_RING_RESET)");
    }

    #[test]
    fn t1_full_virtio_init_handshake_then_reset_restores_birth_state_byte_for_byte() {
        let mut bus = TestBus::new();

        let mut status: u64 = 0;
        status |= u64::from(pciconfig::VIRTIO_STATUS_ACKNOWLEDGE);
        bus.common_cfg_write(0x14, 1, status);
        status |= u64::from(pciconfig::VIRTIO_STATUS_DRIVER);
        bus.common_cfg_write(0x14, 1, status);

        // read device_feature, both selects
        bus.common_cfg_write(0x00, 4, 0);
        assert_eq!(bus.common_cfg_read(0x04, 4), 0);
        bus.common_cfg_write(0x00, 4, 1);
        assert_eq!(bus.common_cfg_read(0x04, 4), 1);

        // write driver_feature: accept ONLY VIRTIO_F_VERSION_1
        bus.common_cfg_write(0x08, 4, 0); // driver_feature_select = 0
        bus.common_cfg_write(0x0C, 4, 0); // accept nothing in the low word
        bus.common_cfg_write(0x08, 4, 1); // driver_feature_select = 1
        bus.common_cfg_write(0x0C, 4, 1); // accept bit 32 (VERSION_1) only

        status |= u64::from(pciconfig::VIRTIO_STATUS_FEATURES_OK);
        bus.common_cfg_write(0x14, 1, status);
        let read_back = bus.common_cfg_read(0x14, 1);
        assert_eq!(
            read_back & u64::from(pciconfig::VIRTIO_STATUS_FEATURES_OK),
            u64::from(pciconfig::VIRTIO_STATUS_FEATURES_OK),
            "FEATURES_OK must survive re-read when every accepted bit was offered"
        );

        // configure a queue
        bus.common_cfg_write(0x16, 2, 0); // queue_select = 0
        assert_eq!(
            bus.common_cfg_read(0x18, 2), u64::from(pciconfig::QUEUE_SIZE_BIRTH),
            "queue_size must report the device's birth value before any driver write"
        );
        bus.common_cfg_write(0x18, 2, 64);
        bus.common_cfg_write(0x1A, 2, 5); // queue_msix_vector
        bus.common_cfg_write(0x20, 4, 0x1000); // queue_desc low
        bus.common_cfg_write(0x24, 4, 0); // queue_desc high
        bus.common_cfg_write(0x28, 4, 0x2000); // queue_driver low
        bus.common_cfg_write(0x2C, 4, 0); // queue_driver high
        bus.common_cfg_write(0x30, 4, 0x3000); // queue_device low
        bus.common_cfg_write(0x34, 4, 0); // queue_device high
        bus.common_cfg_write(0x1C, 2, 1); // queue_enable

        assert_eq!(bus.common_cfg_read(0x18, 2), 64, "queue_size round-trips the driver's write");
        assert_eq!(bus.common_cfg_read(0x1A, 2), 5, "queue_msix_vector round-trips");
        assert_eq!(bus.common_cfg_read(0x1C, 2), 1, "queue_enable round-trips");
        assert_eq!(bus.common_cfg_read(0x20, 4), 0x1000, "queue_desc low round-trips");
        assert_eq!(bus.common_cfg_read(0x28, 4), 0x2000, "queue_driver low round-trips");
        assert_eq!(bus.common_cfg_read(0x30, 4), 0x3000, "queue_device low round-trips");

        status |= u64::from(pciconfig::VIRTIO_STATUS_DRIVER_OK);
        bus.common_cfg_write(0x14, 1, status);
        assert_eq!(bus.common_cfg_read(0x14, 1), status, "the full handshake bit set must all still be present");

        let generation_before_reset = bus.common_cfg_read(0x15, 1);

        // reset AGAIN -- everything must return to birth, byte-for-byte
        bus.common_cfg_write(0x14, 1, 0);
        assert_eq!(bus.common_cfg_read(0x14, 1), 0, "device_status");
        assert_eq!(bus.common_cfg_read(0x00, 4), 0, "device_feature_select");
        assert_eq!(bus.common_cfg_read(0x08, 4), 0, "driver_feature_select");
        assert_eq!(bus.common_cfg_read(0x16, 2), 0, "queue_select");
        assert_eq!(bus.common_cfg_read(0x18, 2), u64::from(pciconfig::QUEUE_SIZE_BIRTH), "queue_size back to birth");
        assert_eq!(bus.common_cfg_read(0x1A, 2), u64::from(pciconfig::VIRTIO_MSI_NO_VECTOR), "queue_msix_vector back to NO_VECTOR");
        assert_eq!(bus.common_cfg_read(0x1C, 2), 0, "queue_enable back to 0");
        assert_eq!(bus.common_cfg_read(0x20, 4), 0, "queue_desc low back to 0");
        assert_eq!(bus.common_cfg_read(0x24, 4), 0, "queue_desc high back to 0");
        assert_eq!(bus.common_cfg_read(0x28, 4), 0, "queue_driver low back to 0");
        assert_eq!(bus.common_cfg_read(0x2C, 4), 0, "queue_driver high back to 0");
        assert_eq!(bus.common_cfg_read(0x30, 4), 0, "queue_device low back to 0");
        assert_eq!(bus.common_cfg_read(0x34, 4), 0, "queue_device high back to 0");
        assert_eq!(bus.common_cfg_read(0x15, 1), generation_before_reset, "config_generation is untouched by a COMMON_CFG-only reset");
    }

    #[test]
    fn t1_virtio_refuses_features_ok_if_driver_accepted_an_unoffered_bit() {
        let mut bus = TestBus::new();
        bus.common_cfg_write(0x08, 4, 1); // driver_feature_select = 1
        // Accept bit 0 (VERSION_1, legitimately offered) AND bit 8
        // (global bit 40, VIRTIO_F_RING_RESET -- never offered, per the
        // scope fence) -- a driver bug.
        bus.common_cfg_write(0x0C, 4, 0b1_0000_0001);
        bus.common_cfg_write(0x14, 1, u64::from(pciconfig::VIRTIO_STATUS_FEATURES_OK));
        let status = bus.common_cfg_read(0x14, 1);
        assert_eq!(
            status & u64::from(pciconfig::VIRTIO_STATUS_FEATURES_OK), 0,
            "FEATURES_OK must be refused (cleared on re-read) once an unoffered bit was accepted"
        );
    }

    #[test]
    fn t1_config_generation_is_stable_under_common_cfg_activity() {
        let mut bus = TestBus::new();
        let before = bus.common_cfg_read(0x15, 1);
        bus.common_cfg_write(0x14, 1, u64::from(pciconfig::VIRTIO_STATUS_ACKNOWLEDGE));
        bus.common_cfg_write(0x16, 2, 0);
        bus.common_cfg_write(0x18, 2, 64);
        let after = bus.common_cfg_read(0x15, 1);
        assert_eq!(before, after, "config_generation must not move -- DEVICE_CFG never changed, only COMMON_CFG did");
    }

    #[test]
    fn t1_queue_select_beyond_num_queues_reads_back_safely() {
        let mut bus = TestBus::new();
        bus.common_cfg_write(0x16, 2, 5); // NUM_QUEUES is 2 (indices 0,1 valid) -- 5 is out of range
        assert_eq!(bus.common_cfg_read(0x16, 2), 5, "queue_select itself just stores whatever was written");
        assert_eq!(bus.common_cfg_read(0x18, 2), 0, "queue_size for a nonexistent queue reads 0 (\"queue not available\"), not garbage");
        assert_eq!(bus.common_cfg_read(0x1A, 2), u64::from(pciconfig::VIRTIO_MSI_NO_VECTOR), "queue_msix_vector degrades to NO_VECTOR");
        assert_eq!(bus.common_cfg_read(0x1C, 2), 0, "queue_enable degrades to 0");
        assert_eq!(bus.common_cfg_read(0x20, 4), 0, "queue_desc degrades to 0, no OOB indexing");
        bus.common_cfg_write(0x18, 2, 999); // must be a silent no-op, not a panic
        assert_eq!(bus.common_cfg_read(0x12, 2), u64::from(pciconfig::NUM_QUEUES), "num_queues itself is unaffected by queue_select");
    }

    #[test]
    fn t1_isr_cfg_read_to_clear() {
        let mut bus = TestBus::new();
        bus.devices.raise_input_isr(0b11);
        assert_eq!(bus.isr_cfg_read(1), 0b11, "ISR status must reflect what was raised");
        assert_eq!(bus.isr_cfg_read(1), 0, "reading it must have cleared it (read-to-clear, spec 4.1.4.5)");
    }

    #[test]
    fn t1_notify_cfg_records_the_kicked_queue() {
        let mut bus = TestBus::new();
        assert_eq!(bus.devices.input_last_notified_queue(), None, "nothing kicked yet");
        bus.notify_cfg_write(0); // the spec: the VALUE written is the queue's own index
        assert_eq!(bus.devices.input_last_notified_queue(), Some(0), "NOTIFY_CFG must record which queue was kicked");
    }
}
