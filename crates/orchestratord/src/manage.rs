//! Managing the machine from inside a guest.
//!
//! A guest signs every request with its node key and dom0 checks them as in
//! [`crate::auth`]. Which guest a key belongs to is not the caller's word:
//! each guest puts its public key into its own part of xenstore, where no
//! other guest can write. The person at the panel allows it once per guest
//! and key. After that a guest may see everything, and change what it made
//! itself and what it was lent.

use crate::actor::ActorHandle;
use crate::auth::{fresh_nonce, AuthRequest, AuthSession};
use crate::engine::EngineHandle;
use crate::protocol::*;
use crate::transport::write_response;
use rotten_apple_fabric::chain::TrustStore;
use rotten_apple_fabric::{NodeId, PublicKey};
use rotten_apple_manifest::{Profile, TpmMode};
use serde_json::{json, Value};
use std::io::{self, BufRead, BufReader, Read};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// On the bridge that only guests are on.
pub const ADDR: &str = "10.42.0.1:47001";
/// Where a guest shows its public key, below its own domain.
pub const KEY_NODE: &str = "data/rotten-apple/manage-key";
/// The only place a guest may boot a new one from.
pub const IMAGES: &str = "/var/lib/rotten-apple/images";

const MAX_LINE: u64 = 256 << 10;
const MAX_CONNECTIONS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing { Allowed, Asked, Refused }

/// Who may manage, who asks to, and who made which guest. All of it files, so
/// that whatever has the screen can ask and whatever serves can look.
#[derive(Debug, Clone)]
pub struct Grants { saved: PathBuf, run: PathBuf }

impl Default for Grants {
    fn default() -> Self { Self::at("/var/lib/rotten-apple/managers", "/run/rotten-apple/manage") }
}

fn plain(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && !name.starts_with('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn put(dir: PathBuf, name: &str, text: &str) -> io::Result<()> {
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join(format!(".{name}"));
    std::fs::write(&tmp, text)?;
    std::fs::rename(tmp, dir.join(name))
}

impl Grants {
    pub fn at(saved: impl Into<PathBuf>, run: impl Into<PathBuf>) -> Self { Grants { saved: saved.into(), run: run.into() } }

    fn is(path: PathBuf, key: &str) -> bool { std::fs::read_to_string(path).is_ok_and(|t| t.trim() == key) }

    /// Where `name` with `key` stands. Someone new is put before the user.
    pub fn ask(&self, name: &str, key: &str) -> Standing {
        if !plain(name) { return Standing::Refused; }
        if Self::is(self.saved.join(name), key) { return Standing::Allowed; }
        // Until the next boot, or a guest could ask for ever.
        if self.run.join("refused").join(name).exists() { return Standing::Refused; }
        if !Self::is(self.run.join("asking").join(name), key) && put(self.run.join("asking"), name, key).is_err() {
            return Standing::Refused;
        }
        Standing::Asked
    }

    /// The first guest that waits for an answer.
    pub fn asking(&self) -> Option<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.run.join("asking")).ok()?.flatten()
            .filter_map(|e| e.file_name().into_string().ok()).filter(|n| plain(n)).collect();
        names.sort();
        names.into_iter().next()
    }

    pub fn answer(&self, name: &str, yes: bool) -> io::Result<()> {
        if !plain(name) { return Err(io::ErrorKind::InvalidInput.into()); }
        let asking = self.run.join("asking").join(name);
        let key = std::fs::read_to_string(&asking)?;
        if yes { put(self.saved.clone(), name, &key)?; } else { put(self.run.join("refused"), name, "")?; }
        std::fs::remove_file(asking)
    }

    /// It does not wait for an answer any more, and may ask again.
    pub fn withdraw(&self, name: &str) {
        if plain(name) { let _ = std::fs::remove_file(self.run.join("asking").join(name)); }
    }

    pub fn allowed(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&self.saved).into_iter().flatten().flatten()
            .filter_map(|e| e.file_name().into_string().ok()).filter(|n| plain(n)).collect();
        v.sort();
        v
    }

    /// Takes effect with the guest's next request.
    pub fn revoke(&self, name: &str) -> io::Result<()> {
        if !plain(name) { return Err(io::ErrorKind::InvalidInput.into()); }
        std::fs::remove_file(self.saved.join(name))
    }

    fn trust(&self) -> TrustStore {
        let mut t = TrustStore::new();
        for name in self.allowed() {
            if let Some(k) = std::fs::read_to_string(self.saved.join(&name)).ok().and_then(|k| parse_key(k.trim())) {
                t.insert(NodeId::new(name), k);
            }
        }
        t
    }

    fn made(&self, domid: u32, by: u32) -> io::Result<()> { put(self.run.join("made"), &domid.to_string(), &by.to_string()) }

    pub fn made_by(&self, domid: u32) -> Option<u32> {
        std::fs::read_to_string(self.run.join("made").join(domid.to_string())).ok()?.trim().parse().ok()
    }
}

fn parse_key(hex_key: &str) -> Option<PublicKey> {
    PublicKey::from_bytes(&hex::decode(hex_key).ok()?.try_into().ok()?).ok()
}

/// The guest at the other end.
pub struct Peer { pub domid: u32, pub name: String }

impl Peer {
    /// Itself or something it made.
    pub fn owns(&self, grants: &Grants, domid: u32) -> bool { domid == self.domid || grants.made_by(domid) == Some(self.domid) }
}

/// What dom0 provides beyond [`crate::dispatch`].
pub trait Dom0: Send + Sync + 'static {
    /// The one running guest that shows `key`. None if several do.
    fn who(&self, key: &str) -> Option<Peer>;
    /// A method of its own; None if it does not know it. It must check what
    /// the guest may do.
    fn call(&self, peer: &Peer, method: &str, params: &Value) -> Option<Result<Value, String>>;
}

/// Everything a new guest could use to reach what its maker cannot.
fn check_profile(p: &Profile, images: &Path) -> Result<(), String> {
    let inside = |f: &str| std::fs::canonicalize(f).is_ok_and(|f| std::fs::canonicalize(images).is_ok_and(|i| f.starts_with(i)));
    let mut files: Vec<&str> = [&p.boot.kernel, &p.boot.initrd].into_iter().flatten().map(String::as_str).collect();
    for d in std::iter::once(&p.storage.root).chain(&p.storage.extra_disks) {
        files.extend([&d.source, &d.path].into_iter().flatten().map(String::as_str));
    }
    if let Some(f) = files.iter().find(|f| !inside(f)) { return Err(format!("{f} is not in {}", images.display())); }
    if !p.pci_passthrough.is_empty() || p.gpu.device.is_some() || !matches!(p.gpu.mode.as_str(), "" | "none" | "headless") {
        return Err("a guest cannot give away devices".into());
    }
    if p.tpm.mode == TpmMode::HardwarePassthrough { return Err("a guest cannot give away the TPM".into()); }
    if !p.usb.explicit_routes.is_empty() { return Err("USB devices are lent after the start".into()); }
    if p.autostart.present_on_panel { return Err("a guest cannot take the panel".into()); }
    Ok(())
}

/// May `peer` do this? For what [`crate::dispatch`] handles.
fn permitted(peer: &Peer, method: &str, params: &Value, grants: &Grants, images: &Path) -> Result<(), String> {
    match method {
        _ if !crate::auth::method_is_privileged(method) => Ok(()),
        "domain.create" => {
            let text = params.get("profile_inline").and_then(Value::as_str).filter(|_| params.get("manifest_path").is_none())
                .ok_or("send the profile itself")?;
            check_profile(&Profile::from_str(text).map_err(|e| format!("the profile: {e}"))?, images)
        }
        "domain.start" | "domain.shutdown" | "domain.kill" | "domain.balloon" | "engine.set_policy" => {
            let domid = params.get("domid").and_then(Value::as_u64).and_then(|d| u32::try_from(d).ok()).ok_or("which domid?")?;
            if grants.made_by(domid) == Some(peer.domid) { Ok(()) } else { Err(format!("{} did not make guest {domid}", peer.name)) }
        }
        _ => Err("not from a guest".into()),
    }
}

type Backend = Arc<OnceLock<(ActorHandle, EngineHandle)>>;

struct Service<D> { grants: Grants, dom0: D, backend: Backend, images: PathBuf }

impl<D: Dom0> Service<D> {
    /// Answer one request of a connection.
    fn answer(&self, session: &mut AuthSession, req: &Request) -> Response {
        let id = req.id.clone();
        let deny = |why: String| Response::err(PERMISSION_DENIED, why, None, id.clone());
        let Some(auth) = &req.auth else { return deny("unsigned".into()) };
        // The caller learns nothing about itself it did not know: every
        // failure below but the last is about its own key.
        let Some(peer) = self.dom0.who(&auth.pubkey).filter(|p| p.name == auth.node_id) else {
            return deny("no guest of that name shows that key".into());
        };
        let asks = req.method == "manage.ask";
        let trust = if asks { own_key(auth) } else { self.grants.trust() };
        if session.authorize(&req.method, &req.params, Some(auth), &trust).is_err() { return deny("permission denied".into()); }
        if asks {
            let s = match self.grants.ask(&peer.name, &auth.pubkey) {
                Standing::Allowed => "allowed", Standing::Asked => "asked", Standing::Refused => "refused",
            };
            return Response::ok(json!({ "standing": s, "domid": peer.domid }), id);
        }
        if let Some(r) = self.dom0.call(&peer, &req.method, &req.params) {
            return match r { Ok(v) => Response::ok(v, id), Err(e) => Response::err(INVALID_REQUEST, e, None, id) };
        }
        if let Err(e) = permitted(&peer, &req.method, &req.params, &self.grants, &self.images) { return deny(e); }
        // Not before somebody may: it costs a tick a second.
        let (actor, engine) = self.backend.get_or_init(|| {
            let actor = crate::actor::spawn();
            let engine = crate::engine::start(actor.clone());
            (actor, engine)
        });
        let resp = crate::dispatch::dispatch(actor, engine, req);
        if req.method == "domain.create" && let Response::Ok { result, .. } = &resp
            && let Some(domid) = result.get("domid").and_then(Value::as_u64)
        {
            if let Err(e) = self.grants.made(domid as u32, peer.domid) { eprintln!("manage: cannot note who made guest {domid}: {e}"); }
        }
        resp
    }

    fn connection(&self, stream: TcpStream) -> io::Result<()> {
        stream.set_read_timeout(Some(Duration::from_secs(600)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut writer = stream;
        let mut session = AuthSession::strict(fresh_nonce());
        let mut greeted = false;
        loop {
            let mut line = String::new();
            if reader.by_ref().take(MAX_LINE).read_line(&mut line)? == 0 || !line.ends_with('\n') { return Ok(()); }
            let resp = match serde_json::from_str::<Request>(&line) {
                Err(e) => Response::err(PARSE_ERROR, format!("parse error: {e}"), None, Value::Null),
                Ok(r) if r.method == "hello" => {
                    greeted = r.params.get("protocol_version").and_then(Value::as_str) == Some(PROTOCOL_VERSION);
                    let mut v = json!({ "protocol_version": PROTOCOL_VERSION, "server": SERVER_NAME, "server_version": SERVER_VERSION });
                    v["auth_nonce"] = session.nonce_hex().into();
                    Response::ok(v, r.id)
                }
                Ok(r) if !greeted => Response::err(PROTOCOL_MISMATCH, "say hello first", None, r.id),
                Ok(r) => self.answer(&mut session, &r),
            };
            write_response(&mut writer, &resp)?;
        }
    }
}

/// For the one request a guest may make that nobody has allowed yet: is it
/// signed with the key it names?
fn own_key(auth: &AuthRequest) -> TrustStore {
    let mut t = TrustStore::new();
    if let (false, Some(k)) = (auth.node_id.trim().is_empty(), parse_key(&auth.pubkey)) { t.insert(NodeId::new(auth.node_id.clone()), k); }
    t
}

/// Serve guests for ever.
pub fn serve(listener: TcpListener, grants: Grants, dom0: impl Dom0, images: PathBuf) -> io::Result<()> {
    let service = Arc::new(Service { grants, dom0, backend: Backend::default(), images });
    let open = Arc::new(AtomicUsize::new(0));
    loop {
        let (stream, _) = match listener.accept() {
            Ok(s) => s,
            Err(e) => { eprintln!("manage: accept: {e}"); std::thread::sleep(Duration::from_secs(1)); continue; }
        };
        if open.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS { open.fetch_sub(1, Ordering::Relaxed); continue; }
        let (service, open) = (service.clone(), open.clone());
        std::thread::spawn(move || {
            let _ = service.connection(stream);
            open.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::sign_request;
    use rotten_apple_fabric::KeyPair;

    struct Fake { guests: Vec<(u32, &'static str, String)> }
    impl Dom0 for Fake {
        fn who(&self, key: &str) -> Option<Peer> {
            let mut m = self.guests.iter().filter(|g| g.2 == key);
            let g = m.next()?;
            m.next().is_none().then(|| Peer { domid: g.0, name: g.1.into() })
        }
        fn call(&self, p: &Peer, m: &str, _: &Value) -> Option<Result<Value, String>> { (m == "test.name").then(|| Ok(json!(p.name))) }
    }

    fn key(k: &KeyPair) -> String { hex::encode(k.public().to_bytes()) }

    struct Rig { s: Service<Fake>, session: AuthSession, seq: u64, nonce: [u8; 32], _dir: tempfile::TempDir }
    fn rig(guests: Vec<(u32, &'static str, String)>) -> Rig {
        let d = tempfile::tempdir().unwrap();
        let s = Service { grants: Grants::at(d.path().join("saved"), d.path().join("run")), dom0: Fake { guests }, backend: Backend::default(), images: d.path().join("images") };
        Rig { s, session: AuthSession::strict([7; 32]), seq: 0, nonce: [7; 32], _dir: d }
    }
    impl Rig {
        fn call(&mut self, k: &KeyPair, name: &str, method: &str, params: Value) -> Result<Value, String> {
            self.seq += 1;
            let auth = Some(sign_request(k, &NodeId::new(name.to_string()), &self.nonce, self.seq, method, &params));
            let req = Request { jsonrpc: "2.0".into(), method: method.into(), params, id: json!(1), auth };
            let r = serde_json::to_value(self.s.answer(&mut self.session, &req)).unwrap();
            match r.get("error") { Some(e) => Err(e["message"].as_str().unwrap().into()), None => Ok(r["result"].clone()) }
        }
    }

    #[test]
    fn nothing_works_before_the_user_allows_it() {
        let k = KeyPair::generate();
        let mut r = rig(vec![(3, "work", key(&k))]);
        assert!(r.call(&k, "work", "test.name", json!({})).is_err());
        assert!(r.call(&k, "work", "domain.list", json!({})).is_err(), "not even looking");
        assert_eq!(r.call(&k, "work", "manage.ask", json!({})).unwrap()["standing"], "asked");
        assert!(r.call(&k, "work", "test.name", json!({})).is_err());
        assert_eq!(r.s.grants.asking().as_deref(), Some("work"));
        r.s.grants.answer("work", true).unwrap();
        assert_eq!(r.s.grants.asking(), None);
        assert_eq!(r.call(&k, "work", "manage.ask", json!({})).unwrap()["standing"], "allowed");
        assert_eq!(r.call(&k, "work", "test.name", json!({})).unwrap(), "work");
        r.s.grants.revoke("work").unwrap();
        assert!(r.call(&k, "work", "test.name", json!({})).is_err());
    }

    #[test]
    fn a_refusal_lasts_even_for_a_new_key() {
        let (k, k2) = (KeyPair::generate(), KeyPair::generate());
        let mut r = rig(vec![(3, "work", key(&k)), (4, "other", key(&k2))]);
        r.call(&k, "work", "manage.ask", json!({})).unwrap();
        r.s.grants.answer("work", false).unwrap();
        assert_eq!(r.call(&k, "work", "manage.ask", json!({})).unwrap()["standing"], "refused");
        assert_eq!(r.s.grants.ask("work", &key(&k2)), Standing::Refused);
        assert_eq!(r.s.grants.asking(), None);
    }

    #[test]
    fn nobody_can_be_someone_else() {
        let (k, thief) = (KeyPair::generate(), KeyPair::generate());
        let mut r = rig(vec![(3, "work", key(&k)), (4, "games", key(&thief))]);
        r.call(&k, "work", "manage.ask", json!({})).unwrap();
        r.s.grants.answer("work", true).unwrap();
        assert!(r.call(&thief, "work", "manage.ask", json!({})).is_err(), "another's name");
        assert!(r.call(&thief, "work", "test.name", json!({})).is_err());
        // Signed by the thief, naming the other's key.
        let mut auth = sign_request(&thief, &NodeId::new("work".to_string()), &r.nonce, 99, "test.name", &json!({}));
        auth.pubkey = key(&k);
        let req = Request { jsonrpc: "2.0".into(), method: "test.name".into(), params: json!({}), id: json!(1), auth: Some(auth) };
        assert!(serde_json::to_value(r.s.answer(&mut r.session, &req)).unwrap().get("error").is_some());
        // Showing the other's key as one's own helps nobody.
        r.s.dom0.guests[1].2 = key(&k);
        assert!(r.call(&k, "games", "manage.ask", json!({})).is_err());
        // A key that changed is a stranger's.
        assert_eq!(r.s.grants.ask("work", &key(&thief)), Standing::Asked);
        assert_eq!(r.s.grants.ask("../work", &key(&thief)), Standing::Refused);
    }

    #[test]
    fn a_guest_changes_only_what_it_made() {
        let r = rig(vec![]);
        let g = &r.s.grants;
        let me = Peer { domid: 3, name: "work".into() };
        g.made(5, 3).unwrap();
        g.made(6, 4).unwrap();
        let may = |m: &str, p: Value| permitted(&me, m, &p, g, &r.s.images).is_ok();
        assert!(may("domain.list", json!({})) && may("domain.kill", json!({"domid": 5})));
        for d in [0u64, 3, 4, 6, 1 << 32 | 5] { assert!(!may("domain.kill", json!({ "domid": d })), "{d}"); }
        assert!(!may("domain.kill", json!({})) && !may("something.new", json!({"domid": 5})));
        assert!(!may("domain.create", json!({"manifest_path": "/etc/rotten-apple/x.toml"})));
        assert!(me.owns(g, 3) && me.owns(g, 5) && !me.owns(g, 6) && !me.owns(g, 0));
    }
}
