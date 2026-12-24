//! `rotten-apple gpu`: guests take turns with the second graphics card. In a
//! guest it asks dom0; in dom0 it answers, and moves the card.

use crate::pci;
use rotten_apple_orchestratord::gpu::{card, describe, Next, Queue, CHOICE};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

#[derive(clap::Subcommand, Debug)]
pub enum Action {
    /// Who has it, and who waits.
    Status,
    /// In a guest: ask for it, and wait until it is there.
    Request {
        /// About how long. Others that wait are told; nothing ends by itself.
        #[arg(long, default_value_t = 60)]
        minutes: u64,
    },
    /// Give it back, or stop waiting. In dom0, for the guest DOMID.
    Release { domid: Option<u32> },
}

pub fn card_here() -> Vec<String> { card(Path::new("/sys/bus/pci/devices"), Path::new(CHOICE)) }

pub struct Turns(pub Queue);

fn alive(domid: u32) -> bool {
    use rotten_apple_presenter::XenStore as _;
    // Not knowing is no reason to take anything away.
    rotten_apple_presenter::metal::RealXenStore::open().map_or(true, |xs| xs.read(&format!("/local/domain/{domid}/name")).is_some())
}

impl Turns {
    fn functions(&self) -> Vec<(String, Option<u32>)> {
        let loans = pci::loans();
        card_here().into_iter().map(|f| { let g = loans.iter().find(|l| l.bdf == f).map(|l| l.domid); (f, g) }).collect()
    }

    pub fn report(&self) -> Value {
        let (status, trouble) = self.0.status();
        let has = self.functions();
        let holder = status.as_ref().and_then(|s| s.holder.as_ref()).map(|h| h.domid);
        json!({
            "text": status.as_ref().map_or("free".into(), describe), "trouble": trouble, "holder": holder,
            // Only then may the holder use it.
            "ready": holder.is_some() && !has.is_empty() && has.iter().all(|(_, g)| *g == holder),
            "queue": status.map(|s| s.queue.iter().map(|w| json!({ "guest": w.owner, "domid": w.domid, "eta_secs": w.eta_secs })).collect::<Vec<_>>()),
        })
    }

    /// Make the machine follow the queue, for ever.
    pub fn run(&self) {
        let mut stubborn = Duration::from_secs(1);
        loop {
            let mut pause = Duration::from_secs(1);
            match self.0.next(&self.functions(), alive) {
                Next::Nothing => stubborn = Duration::from_secs(1),
                Next::Give { bdf, domid } => match pci::give(&bdf, domid) {
                    Ok(()) => { println!("gpu: gave {bdf} to guest {domid}"); pause = Duration::ZERO; }
                    Err(e) => { println!("gpu: {e}"); self.0.failed(domid, &e); }
                },
                Next::Take { bdf } => match pci::take(&bdf, false) {
                    Ok(()) => { println!("gpu: took {bdf} back"); (pause, stubborn) = (Duration::ZERO, Duration::from_secs(1)); }
                    // Its programs still run on it. Never by force: that
                    // would lose their work.
                    Err(e) => { println!("gpu: {e}"); stubborn = (stubborn * 2).min(Duration::from_secs(60)); pause = stubborn; }
                },
            }
            std::thread::sleep(pause);
        }
    }
}

pub fn run(a: Action) -> Result<(), String> {
    let turns = Turns(Queue::default());
    if !rotten_apple_cockpit::guest::here() {
        return match a {
            Action::Request { .. } => Err("ask from the guest that wants it".into()),
            Action::Release { domid } => turns.0.release(domid.ok_or("for which guest?")?).map(|_| ()),
            Action::Status => { print(&turns.report()); Ok(()) }
        };
    }
    let mut dom0 = rotten_apple_cockpit::guest::connect(|| eprintln!("Answer the question at the top of the screen.")).map_err(|e| e.to_string())?;
    let mut call = |m: &str, p: Value| dom0.call(m, p).map_err(|e| e.to_string());
    match a {
        Action::Status => print(&call("gpu.status", json!({}))?),
        Action::Release { .. } => print(&call("gpu.release", json!({}))?),
        Action::Request { minutes } => {
            let mut v = call("gpu.request", json!({ "minutes": minutes }))?;
            let mut said = String::new();
            loop {
                if let Some(t) = v["trouble"].as_str() { return Err(t.into()); }
                let text = v["text"].as_str().unwrap_or_default().to_string();
                if text != said { eprintln!("{text}"); said = text; }
                // Whose turn it is dom0 knows; what is here, we see.
                if v["ready"] == true && mine(&v)? { return Ok(()); }
                std::thread::sleep(Duration::from_secs(2));
                v = call("gpu.status", json!({}))?;
            }
        }
    }
    Ok(())
}

/// Is the holder this guest?
fn mine(v: &Value) -> Result<bool, String> {
    use rotten_apple_presenter::XenStore as _;
    let xs = rotten_apple_presenter::metal::RealXenStore::open().map_err(|e| e.0)?;
    let me = xs.read("domid").and_then(|d| d.trim().parse::<u64>().ok()).ok_or("this guest does not know its number")?;
    Ok(v["holder"].as_u64() == Some(me))
}

fn print(v: &Value) {
    println!("{}", v["text"].as_str().unwrap_or("?"));
    if let Some(t) = v["trouble"].as_str() { println!("last trouble: {t}"); }
}
