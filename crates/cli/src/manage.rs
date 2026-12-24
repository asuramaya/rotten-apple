//! `rotten-apple manage`: which guests may manage this machine, and the
//! service they talk to.

use crate::gpu;
use rotten_apple_orchestratord::manage::{self, Dom0, Grants, Peer};
use rotten_apple_orchestratord::platform;
use rotten_apple_presenter::metal::RealXenStore;
use rotten_apple_presenter::XenStore as _;
use rotten_apple_usb::{inventory, InUse, Loans, SYSFS};
use serde_json::{json, Value};
use std::sync::Mutex;

#[derive(clap::Subcommand, Debug)]
pub enum Action {
    /// The guests that may, and one that asks to.
    List,
    /// Allow the guest that asks.
    Allow { guest: String },
    /// Say no to the guest that asks, or end what it was allowed.
    Refuse { guest: String },
    /// Answer guests. The cockpit runs this.
    Serve,
    /// From inside a guest: send dom0 one request and print the answer.
    Call { method: String, #[arg(default_value = "{}")] params: String },
}

struct Host { xs: Mutex<RealXenStore>, grants: Grants, loans: Loans, gpu: gpu::Turns }

impl Dom0 for Host {
    fn who(&self, key: &str) -> Option<Peer> {
        let xs = self.xs.lock().unwrap_or_else(|e| e.into_inner());
        let mut found = xs.directory("/local/domain").into_iter().filter_map(|d| {
            let domid = d.parse().ok().filter(|d| *d != 0)?;
            (xs.read(&format!("/local/domain/{d}/{}", manage::KEY_NODE)).as_deref() == Some(key)).then_some(domid)
        });
        let domid: u32 = found.next()?;
        if found.next().is_some() { return None; }
        Some(Peer { domid, name: xs.read(&format!("/local/domain/{domid}/name"))? })
    }

    fn call(&self, peer: &Peer, method: &str, params: &Value) -> Option<Result<Value, String>> {
        let text = |k: &str| params.get(k).and_then(Value::as_str).ok_or_else(|| format!("which {k}?"));
        let devices = || inventory(SYSFS.as_ref(), &InUse::now());
        Some(match method {
            "usb.list" => Ok(json!({ "devices": devices().iter().map(|d| json!({
                "port": d.port, "label": d.label, "kept": d.kept, "holder": self.loans.holder(&d.port), "trouble": self.loans.trouble(&d.port),
            })).collect::<Vec<_>>() })),
            "usb.give" => (|| {
                let port = text("port")?;
                let to = match params.get("domid") {
                    None => peer.domid,
                    Some(v) => v.as_u64().and_then(|d| u32::try_from(d).ok()).ok_or("a bad domid")?,
                };
                if !peer.owns(&self.grants, to) { return Err(format!("{} did not make guest {to}", peer.name)); }
                if let Some(h) = self.loans.holder(port) && !peer.owns(&self.grants, h) { return Err(format!("guest {h} has it")); }
                let all = devices();
                self.loans.lend(all.iter().find(|d| d.port == port).ok_or("nothing is plugged in there")?, to)?;
                Ok(json!({ "ok": true }))
            })(),
            "usb.take" => (|| {
                let port = text("port")?;
                let holder = self.loans.holder(port).ok_or("nobody has it")?;
                if !peer.owns(&self.grants, holder) { return Err(format!("guest {holder} has it")); }
                self.loans.end(port).map_err(|e| e.to_string())?;
                Ok(json!({ "ok": true }))
            })(),
            "gpu.status" => Ok(self.gpu.report()),
            "gpu.request" => (|| {
                let minutes = params.get("minutes").and_then(Value::as_u64).filter(|m| *m > 0).ok_or("for how many minutes?")?;
                if gpu::card_here().is_empty() { return Err("there is no second graphics card".into()); }
                if let Some(why) = platform::gpu_create_refusal("passthrough", &platform::PowerView::probe()) { return Err(why); }
                self.gpu.0.request(peer.domid, &peer.name, minutes * 60)?;
                Ok(self.gpu.report())
            })(),
            "gpu.release" => self.gpu.0.release(peer.domid).map(|_| self.gpu.report()),
            _ => return None,
        })
    }
}

pub fn run(action: Action) -> Result<(), String> {
    let grants = Grants::default();
    let why = |g: &str| { let g = g.to_string(); move |e: std::io::Error| format!("{g}: {e}") };
    match action {
        Action::List => {
            for g in grants.allowed() { println!("{g} may manage this machine"); }
            if let Some(g) = grants.asking() { println!("{g} asks to: rotten-apple manage allow {g}"); }
            Ok(())
        }
        Action::Allow { guest } => grants.answer(&guest, true).map_err(why(&guest)),
        Action::Refuse { guest } => {
            if grants.asking().as_deref() == Some(&guest) { return grants.answer(&guest, false).map_err(why(&guest)); }
            grants.revoke(&guest).map_err(why(&guest))
        }
        Action::Call { method, params } => {
            let params = serde_json::from_str(&params).map_err(|e| format!("the parameters: {e}"))?;
            let mut c = rotten_apple_cockpit::guest::connect(|| eprintln!("Answer the question at the top of the screen.")).map_err(|e| e.to_string())?;
            println!("{}", c.call(&method, params).map_err(|e| e.to_string())?);
            Ok(())
        }
        Action::Serve => serve(grants),
    }
}

fn serve(grants: Grants) -> Result<(), String> {
    use std::io::ErrorKind::{AddrInUse, AddrNotAvailable};
    use std::os::fd::AsRawFd;
    let listener = loop {
        match std::net::TcpListener::bind(manage::ADDR) {
            Ok(l) => break l,
            Err(e) if e.kind() == AddrInUse => return Ok(()), // another one serves
            Err(e) if e.kind() == AddrNotAvailable => std::thread::sleep(std::time::Duration::from_secs(1)),
            Err(e) => return Err(format!("{}: {e}", manage::ADDR)),
        }
    };
    // Or a neighbour in the network outside could reach the address, too.
    const BRIDGE: &[u8] = b"xenbr0\0";
    // SAFETY: a terminated name and its length.
    let rc = unsafe {
        libc::setsockopt(listener.as_raw_fd(), libc::SOL_SOCKET, libc::SO_BINDTODEVICE, BRIDGE.as_ptr().cast(), BRIDGE.len() as u32)
    };
    if rc != 0 { return Err(format!("cannot keep to the guests' bridge: {}", std::io::Error::last_os_error())); }
    println!("manage: serving guests on {}", manage::ADDR);
    let host = Host { xs: Mutex::new(RealXenStore::open().map_err(|e| e.to_string())?), grants: grants.clone(), loans: Loans::default(), gpu: gpu::Turns(Default::default()) };
    std::thread::spawn(|| gpu::Turns(Default::default()).run());
    manage::serve(listener, grants, host, manage::IMAGES.into()).map_err(|e| e.to_string())
}
