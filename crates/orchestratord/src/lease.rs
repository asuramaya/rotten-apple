//! Single-holder device leases with a fair queue (tenant #2, thread 9240b731).
//!
//! One box, one dGPU, two tenants (Soundwave's long trainers, Anubis's short
//! forensics). Today they coordinate by social protocol — census before
//! launch, mail for verdicts. This makes the lock HYPERVISOR STATE: a device
//! (the A3000 VFIO BDF) has at most one holder; a second acquirer is QUEUED,
//! not silently starved; every waiter gets an ETA so Anubis's 4-minute GPU
//! phase can see it's behind a 12-hour trainer and plan, instead of blocking a
//! sleep-loop watcher that dies with its terminal.
//!
//! This module is the pure BOOKKEEPING — who holds, who waits, when. The
//! physical `libxl_device_pci_add`/`_remove` (VFIO hotplug to a running
//! domain) is the metal step the lease GATES; it plugs in above this without
//! changing the queue logic. Declared durations are ETA HINTS, never hard
//! limits: a lease is not force-evicted when its declared time elapses (that
//! would kill a running job) — it just reads as "overdue", loudly.

use std::collections::VecDeque;

/// A device that can be leased — identified by its PCI BDF.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeviceLease {
    pub bdf: String,
    holder: Option<Holder>,
    queue: VecDeque<Waiter>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Holder {
    domid: u32,
    /// Creating agent id (owner attribution — tenant #7).
    owner: String,
    acquired_at: u64,
    declared_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Waiter {
    domid: u32,
    owner: String,
    requested_at: u64,
    declared_secs: u64,
}

/// What an acquire attempt resulted in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Acquire {
    /// The caller now holds the device — proceed to the physical attach.
    Granted,
    /// Someone else holds it; the caller is queued. `position` is 1-based
    /// (1 = next up). `eta_secs` is the estimated wait until grant.
    Queued { position: usize, eta_secs: u64 },
    /// The caller's domid already holds it — idempotent, no change.
    AlreadyHeld,
}

/// What a release did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Release {
    /// The holder released; the device is now free (queue was empty).
    Freed,
    /// The holder released and the device passed to the next in line.
    PassedTo { domid: u32, owner: String },
    /// The domid was waiting, not holding — its wait was cancelled.
    Dequeued,
    /// The domid neither held nor waited — nothing to do.
    NotPresent,
}

/// A snapshot for `device.status` / domain_list visibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseStatus {
    pub bdf: String,
    pub holder: Option<HolderView>,
    pub queue: Vec<WaiterView>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HolderView {
    pub domid: u32,
    pub owner: String,
    pub held_secs: u64,
    pub declared_secs: u64,
    /// True once the holder has run past its declared duration.
    pub overdue: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaiterView {
    pub domid: u32,
    pub owner: String,
    pub position: usize,
    pub eta_secs: u64,
    pub declared_secs: u64,
}

impl DeviceLease {
    pub fn new(bdf: impl Into<String>) -> Self {
        DeviceLease { bdf: bdf.into(), holder: None, queue: VecDeque::new() }
    }

    /// Request the device for `domid` (owned by `owner`, expected to hold for
    /// `declared_secs`). `now` is unix-epoch seconds.
    pub fn acquire(&mut self, domid: u32, owner: &str, declared_secs: u64, now: u64) -> Acquire {
        if let Some(h) = &self.holder
            && h.domid == domid
        {
            return Acquire::AlreadyHeld;
        }
        // Re-requesting while already queued just refreshes the estimate.
        if let Some(pos) = self.queue.iter().position(|w| w.domid == domid) {
            return Acquire::Queued {
                position: pos + 1,
                eta_secs: self.eta_for_queue_index(pos, now),
            };
        }
        match &self.holder {
            None => {
                self.holder = Some(Holder {
                    domid,
                    owner: owner.to_string(),
                    acquired_at: now,
                    declared_secs,
                });
                Acquire::Granted
            }
            Some(_) => {
                self.queue.push_back(Waiter {
                    domid,
                    owner: owner.to_string(),
                    requested_at: now,
                    declared_secs,
                });
                let pos = self.queue.len() - 1;
                Acquire::Queued { position: pos + 1, eta_secs: self.eta_for_queue_index(pos, now) }
            }
        }
    }

    /// Release the device (or cancel a wait) for `domid`. On a holder release
    /// the head of the queue is promoted to holder.
    pub fn release(&mut self, domid: u32, now: u64) -> Release {
        if self.holder.as_ref().is_some_and(|h| h.domid == domid) {
            self.holder = None;
            if let Some(next) = self.queue.pop_front() {
                let view = (next.domid, next.owner.clone());
                self.holder = Some(Holder {
                    domid: next.domid,
                    owner: next.owner,
                    acquired_at: now,
                    declared_secs: next.declared_secs,
                });
                return Release::PassedTo { domid: view.0, owner: view.1 };
            }
            return Release::Freed;
        }
        if let Some(pos) = self.queue.iter().position(|w| w.domid == domid) {
            self.queue.remove(pos);
            return Release::Dequeued;
        }
        Release::NotPresent
    }

    /// A snapshot for the control plane to surface.
    pub fn status(&self, now: u64) -> LeaseStatus {
        let holder = self.holder.as_ref().map(|h| {
            let held = now.saturating_sub(h.acquired_at);
            HolderView {
                domid: h.domid,
                owner: h.owner.clone(),
                held_secs: held,
                declared_secs: h.declared_secs,
                overdue: held > h.declared_secs,
            }
        });
        let queue = self
            .queue
            .iter()
            .enumerate()
            .map(|(i, w)| WaiterView {
                domid: w.domid,
                owner: w.owner.clone(),
                position: i + 1,
                eta_secs: self.eta_for_queue_index(i, now),
                declared_secs: w.declared_secs,
            })
            .collect();
        LeaseStatus { bdf: self.bdf.clone(), holder, queue }
    }

    pub fn is_held(&self) -> bool {
        self.holder.is_some()
    }
    pub fn holder_domid(&self) -> Option<u32> {
        self.holder.as_ref().map(|h| h.domid)
    }

    /// Estimated seconds until the waiter at queue index `idx` is granted:
    /// the holder's remaining declared time plus the declared time of every
    /// waiter ahead of `idx`. "Remaining" floors at 0 for an overdue holder
    /// — the estimate can't undershoot, but an overrunning trainer makes it
    /// optimistic, which is honest (we can't predict when it'll actually
    /// finish; the `overdue` flag says the holder is past its own estimate).
    fn eta_for_queue_index(&self, idx: usize, now: u64) -> u64 {
        let holder_remaining = self
            .holder
            .as_ref()
            .map(|h| (h.acquired_at + h.declared_secs).saturating_sub(now))
            .unwrap_or(0);
        let ahead: u64 = self.queue.iter().take(idx).map(|w| w.declared_secs).sum();
        holder_remaining + ahead
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_acquire_is_granted() {
        let mut l = DeviceLease::new("0000:01:00.0");
        assert_eq!(l.acquire(1, "agent:sw", 3600, 100), Acquire::Granted);
        assert_eq!(l.holder_domid(), Some(1));
        assert!(l.is_held());
    }

    #[test]
    fn second_acquire_is_queued_with_eta() {
        let mut l = DeviceLease::new("dev");
        l.acquire(1, "agent:sw", 3600, 0); // 1h trainer at t=0
        // Anubis wants 4 min, arrives at t=600 (holder has 3000s left).
        let a = l.acquire(2, "agent:anubis", 240, 600);
        assert_eq!(a, Acquire::Queued { position: 1, eta_secs: 3000 });
    }

    #[test]
    fn queue_eta_stacks_declared_durations() {
        let mut l = DeviceLease::new("dev");
        l.acquire(1, "sw", 1000, 0); // holder, 1000s
        l.acquire(2, "a", 240, 0); // pos 1, eta = 1000
        let third = l.acquire(3, "b", 60, 0); // pos 2, eta = 1000 + 240
        assert_eq!(third, Acquire::Queued { position: 2, eta_secs: 1240 });
    }

    #[test]
    fn acquire_is_idempotent_for_holder_and_waiter() {
        let mut l = DeviceLease::new("dev");
        l.acquire(1, "sw", 1000, 0);
        assert_eq!(l.acquire(1, "sw", 1000, 10), Acquire::AlreadyHeld);
        l.acquire(2, "a", 240, 0);
        // Re-requesting while queued refreshes the estimate, doesn't duplicate.
        assert!(matches!(l.acquire(2, "a", 240, 500), Acquire::Queued { position: 1, .. }));
        assert_eq!(l.status(0).queue.len(), 1, "no duplicate queue entry");
    }

    #[test]
    fn release_passes_to_next_in_line() {
        let mut l = DeviceLease::new("dev");
        l.acquire(1, "sw", 1000, 0);
        l.acquire(2, "anubis", 240, 0);
        l.acquire(3, "sw2", 600, 0);
        // Trainer finishes → device passes to Anubis (FIFO fairness).
        assert_eq!(
            l.release(1, 1000),
            Release::PassedTo { domid: 2, owner: "anubis".into() }
        );
        assert_eq!(l.holder_domid(), Some(2));
        assert_eq!(l.status(1000).queue.len(), 1, "only #3 still waiting");
    }

    #[test]
    fn release_of_free_device_frees() {
        let mut l = DeviceLease::new("dev");
        l.acquire(1, "sw", 1000, 0);
        assert_eq!(l.release(1, 500), Release::Freed);
        assert!(!l.is_held());
    }

    #[test]
    fn waiter_can_cancel_its_wait() {
        let mut l = DeviceLease::new("dev");
        l.acquire(1, "sw", 1000, 0);
        l.acquire(2, "anubis", 240, 0);
        // Anubis gives up before its turn.
        assert_eq!(l.release(2, 300), Release::Dequeued);
        assert!(l.status(300).queue.is_empty());
        // The holder is untouched.
        assert_eq!(l.holder_domid(), Some(1));
    }

    #[test]
    fn release_of_stranger_is_noop() {
        let mut l = DeviceLease::new("dev");
        l.acquire(1, "sw", 1000, 0);
        assert_eq!(l.release(99, 100), Release::NotPresent);
    }

    #[test]
    fn overdue_holder_shows_in_status_and_eta_floors_at_zero() {
        let mut l = DeviceLease::new("dev");
        l.acquire(1, "sw", 1000, 0); // declared 1000s
        l.acquire(2, "anubis", 240, 0);
        // At t=1500 the holder is 500s past its declared duration.
        let st = l.status(1500);
        let h = st.holder.unwrap();
        assert!(h.overdue, "holder past declared time reads overdue");
        assert_eq!(h.held_secs, 1500);
        // ETA can't go negative — floors at 0 (honest: we can't predict the
        // real finish, the overdue flag is the signal).
        assert_eq!(st.queue[0].eta_secs, 0);
    }

    #[test]
    fn status_lists_holder_and_full_queue() {
        let mut l = DeviceLease::new("0000:01:00.0");
        l.acquire(1, "agent:sw", 3600, 0);
        l.acquire(2, "agent:anubis", 240, 0);
        let st = l.status(60);
        assert_eq!(st.bdf, "0000:01:00.0");
        let h = st.holder.unwrap();
        assert_eq!(h.domid, 1);
        assert_eq!(h.owner, "agent:sw");
        assert_eq!(h.held_secs, 60);
        assert!(!h.overdue);
        assert_eq!(st.queue.len(), 1);
        assert_eq!(st.queue[0].domid, 2);
        assert_eq!(st.queue[0].position, 1);
        assert_eq!(st.queue[0].eta_secs, 3540); // 3600 - 60
    }
}
