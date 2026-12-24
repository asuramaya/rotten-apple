//! rotten-apple's own Xen device model, and the T2 harness that lets us
//! develop it without a hypervisor.
//!
//! # Why this file exists at all
//!
//! Until now this crate had no library root: `main.rs` declared its
//! modules and every other binary re-included the ones it wanted with
//! `#[path = "../foo.rs"] mod foo;`. That works right up until two
//! *transports* need to agree about the same *device*.
//!
//! They now do. `pciconfig` describes the device over the Xen ioreq/PCI
//! transport; `vhostuser` describes the same device over a vhost-user
//! socket. Both must report the same queue count, the same queue size and
//! the same feature bits, because they are two doors onto one device — and
//! under `#[path]` re-inclusion they could not even name a shared
//! constant, only re-declare it and hope.
//!
//! Ptah flagged that hazard rather than silently duplicating
//! `NUM_QUEUES`, and it was right to: we had widened that very constant
//! from 1 to 2 hours earlier. A comment reading "these must stay equal" is
//! the weakest enforcement there is. Ruling `d0b948e2` says a documented
//! lesson that keeps recurring is a structural defect and gets a
//! structural fix, so the constants now live **once**, in the module that
//! owns the device's facts, and every transport imports them.
//!
//! # The layers
//!
//! - [`sys`], [`safety`], [`probe`] — the Xen ioreq transport: bindgen FFI,
//!   panic-safe exactly-once completion, the dm_op sequence and the
//!   fork-reaper. Production; ships in ThinDom0.
//! - [`ioreq`] — pure decode. No FFI, no I/O, entirely unit-testable.
//! - [`pciconfig`] — **the device's own facts**: it is a PCI function, it
//!   is a virtio device, and the numbers that make it one. Both transports
//!   defer to this module rather than to each other.
//! - [`evdev`], [`fixture`] — the measured truth about the operator's real
//!   hardware, and the lossless way back in from a fixture file. Nothing
//!   here may be retyped by hand; that mistake produced a test that passed
//!   against a 1224x704 panel that does not exist (ruling `786583c7`).
//! - [`vhostuser`] — the T2 transport. Feature-gated behind `t2-harness`
//!   and **absent from the production binary**, because the rust-vmm stack
//!   is worth megabytes that ThinDom0's ~170 MB initramfs does not have.

pub mod evdev;
pub mod fixture;
pub mod gpu;
pub mod gpuserver;
pub mod guestmem;
pub mod inputcfg;
pub mod inputevent;
pub mod ioreq;
pub mod pciconfig;
pub mod passthrough;
mod pciback;
pub mod power;
pub mod pthost;
pub mod probe;
pub mod safety;
mod server;
pub mod sound;
pub mod soundserver;
pub mod sys;
pub mod usbhost;
mod virtiopci;
pub mod virtqueue;
pub mod xhci;
pub mod xhciserver;

/// The vhost-user transport — see `t2-harness` in `Cargo.toml` for why
/// this is behind a feature rather than always compiled.
#[cfg(feature = "t2-harness")]
pub mod vhostuser;
