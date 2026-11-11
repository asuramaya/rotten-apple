//! The [N]etwork panel — dom0 WiFi control from the cockpit.
//!
//! Born of the 2026-07-17 metal boot: the radio was dead and the only
//! way to even see that was bare-metal forensics. This panel is the
//! runtime face: scan, join (with on-screen PSK entry), renew the lease,
//! and read the wpa_supplicant log tail — all without leaving the TUI.
//!
//! PERSISTENCE MODEL: /init seeds the lift-baked wpa_supplicant.conf to
//! the state volume once, then starts wpa_supplicant against the STATE
//! copy. `save_config` (issued after every successful join) writes back
//! to the file wpa_supplicant was started with — so a join made here
//! survives reboots without a re-lift. The baked conf is only the seed.
//!
//! SSIDs are handled as BYTES end-to-end: `scan_results` printf-escapes
//! non-ASCII (`\xf0\x9f…`), we decode to raw bytes for display and
//! re-encode as unquoted hex for `set_network ssid` — the same
//! no-escaping-hazards doctrine as the lift's conf renderer (the
//! operator's active SSID is an emoji).
//!
//! Every wpa_cli exchange lands verbatim in the panel's notes: this is a
//! diagnosis surface first, a convenience second.

use std::process::Command;

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};

use crate::widgets::centered_rect_abs;

/// The wireless uplink this panel drives. Mirrors /init: the udev-less
/// dom0 never renames, so the kernel name is stable.
pub const WLAN_IF: &str = "wlan0";
/// wpa log locations, state-volume first (same fallback order as /init).
const WPA_LOGS: [&str; 2] = ["/var/lib/rotten-apple/log/wpa.log", "/var/log/wpa.log"];

/// One scan hit, deduped by SSID with the strongest signal kept.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanNet {
    /// Human form (lossy UTF-8 of the raw bytes) — what the list shows.
    pub ssid_display: String,
    /// Raw SSID bytes as lowercase hex — what `set_network ssid` gets.
    pub ssid_hex: String,
    /// dBm from scan_results (more negative = weaker).
    pub signal: i32,
    /// Any WPA/WEP flag present → join needs a PSK.
    pub secured: bool,
    /// Raw flags column, shown dim for the curious.
    pub flags: String,
}

/// PSK entry in progress for one target network.
#[derive(Debug, Clone)]
pub struct PskEntry {
    pub ssid_display: String,
    pub ssid_hex: String,
    pub input: String,
    /// Tab toggles: show the passphrase in the clear. A masked field on a
    /// physical console you're alone at mostly hides your own typos.
    pub show: bool,
}

/// SSIDs the console font can't draw (the operator's networks are emoji)
/// render as their hex form — the same bytes the conf pins, so what you
/// see is greppable in wpa.log and wpa_supplicant.conf.
pub fn printable_ssid(display: &str, hex: &str) -> String {
    if !display.is_empty()
        && display.chars().all(|c| c.is_ascii_graphic() || c == ' ')
    {
        display.to_string()
    } else {
        format!("hex:{hex}")
    }
}

/// One wpa_cli exchange. Err = could not even run it (dev box, no
/// wpa_cli); Ok carries stdout verbatim (which may itself say FAIL —
/// callers surface it, never swallow it).
fn wpa(args: &[&str]) -> Result<String, String> {
    let out = Command::new("wpa_cli")
        .arg("-i")
        .arg(WLAN_IF)
        .args(args)
        .output()
        .map_err(|e| format!("wpa_cli: {e}"))?;
    let mut s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() && s.is_empty() {
        s = String::from_utf8_lossy(&out.stderr).trim().to_string();
    }
    Ok(s)
}

/// Trigger a scan and read whatever results exist. A scan takes a few
/// seconds to fill — the first read may show the previous sweep; [r]
/// re-reads. Both halves are narrated into the notes.
pub fn scan() -> (Vec<ScanNet>, Vec<String>) {
    let mut notes = Vec::new();
    if !std::path::Path::new("/sys/class/net").join(WLAN_IF).exists() {
        notes.push(format!("no {WLAN_IF} interface (radio absent or driver dead; \
                            see logs below)"));
        return (Vec::new(), notes);
    }
    match wpa(&["scan"]) {
        Ok(r) => notes.push(format!("scan: {r} (results in ~3s; [r] rescan)")),
        Err(e) => {
            notes.push(e);
            return (Vec::new(), notes);
        }
    }
    let nets = match wpa(&["scan_results"]) {
        Ok(out) => parse_scan_results(&out),
        Err(e) => {
            notes.push(e);
            Vec::new()
        }
    };
    (nets, notes)
}

/// Parse `wpa_cli scan_results`: tab-separated `bssid freq signal flags
/// ssid`, header line skipped. Dedupe by SSID keeping the strongest
/// signal; hidden (empty-SSID) entries dropped; sorted strongest-first.
pub fn parse_scan_results(out: &str) -> Vec<ScanNet> {
    let mut nets: Vec<ScanNet> = Vec::new();
    for line in out.lines().skip(1) {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 5 {
            continue;
        }
        let signal: i32 = cols[2].trim().parse().unwrap_or(-100);
        let flags = cols[3].trim().to_string();
        let ssid_raw = cols[4..].join("\t");
        if ssid_raw.is_empty() {
            continue;
        }
        let bytes = decode_wpa_escapes(&ssid_raw);
        let ssid_hex = hex_encode(&bytes);
        let ssid_display = String::from_utf8_lossy(&bytes).into_owned();
        let secured = flags.contains("WPA") || flags.contains("WEP");
        match nets.iter_mut().find(|n| n.ssid_hex == ssid_hex) {
            Some(n) if n.signal < signal => {
                n.signal = signal;
                n.flags = flags;
                n.secured = secured;
            }
            Some(_) => {}
            None => nets.push(ScanNet { ssid_display, ssid_hex, signal, secured, flags }),
        }
    }
    nets.sort_by_key(|n| -n.signal);
    nets
}

/// Decode wpa_supplicant's printf-style escapes back to raw bytes:
/// `\xHH`, `\\`, `\"`, `\n`, `\t`, `\e`. An unknown escape keeps both
/// characters (never drop bytes silently).
pub fn decode_wpa_escapes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            match b[i + 1] {
                b'x' if i + 3 < b.len() => {
                    let hex = &s[i + 2..i + 4];
                    if let Ok(v) = u8::from_str_radix(hex, 16) {
                        out.push(v);
                        i += 4;
                        continue;
                    }
                    out.push(b[i]);
                    i += 1;
                }
                b'\\' => { out.push(b'\\'); i += 2; }
                b'"'  => { out.push(b'"');  i += 2; }
                b'n'  => { out.push(b'\n'); i += 2; }
                b't'  => { out.push(b'\t'); i += 2; }
                b'e'  => { out.push(0x1b);  i += 2; }
                _ => { out.push(b[i]); i += 1; }
            }
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A passphrase wpa_supplicant will accept: 8..=63 printable ASCII chars
/// (the quoted form), or exactly 64 hex chars (the pre-hashed form).
/// Returns the exact `set_network psk` argument, or the reason it can't.
pub fn psk_argument(psk: &str) -> Result<String, String> {
    let is_hex64 = psk.len() == 64 && psk.chars().all(|c| c.is_ascii_hexdigit());
    if is_hex64 {
        return Ok(psk.to_string());
    }
    if !(8..=63).contains(&psk.len()) {
        return Err(format!("passphrase must be 8..63 chars (got {})", psk.len()));
    }
    if !psk.chars().all(|c| c.is_ascii_graphic() || c == ' ') || psk.contains('"') {
        return Err("passphrase must be printable ASCII without '\"'".into());
    }
    Ok(format!("\"{psk}\""))
}

/// Join a network: add → set ssid (hex, no quoting hazards) → psk or
/// key_mgmt NONE → select (switches now) → re-enable the others (select
/// disables them; known networks must keep auto-joining on later boots)
/// → save_config (persist to the state-volume conf). Every step's raw
/// reply is narrated; the first FAIL stops the sequence.
pub fn join(net: &ScanNet, psk: Option<&str>) -> Vec<String> {
    let mut notes = Vec::new();
    let psk_arg = match psk {
        Some(p) => match psk_argument(p) {
            Ok(a) => Some(a),
            Err(e) => {
                notes.push(format!("join {}: {e}", net.ssid_display));
                return notes;
            }
        },
        None => None,
    };
    let id = match wpa(&["add_network"]) {
        Ok(id) if id.chars().all(|c| c.is_ascii_digit()) && !id.is_empty() => id,
        Ok(other) => {
            notes.push(format!("add_network: {other}"));
            return notes;
        }
        Err(e) => {
            notes.push(e);
            return notes;
        }
    };
    notes.push(format!("add_network → id {id}"));
    let mut step = |label: &str, args: &[&str]| -> bool {
        match wpa(args) {
            Ok(r) => {
                let ok = r.starts_with("OK");
                notes.push(format!("{label}: {r}"));
                ok
            }
            Err(e) => {
                notes.push(format!("{label}: {e}"));
                false
            }
        }
    };
    if !step("set ssid", &["set_network", &id, "ssid", &net.ssid_hex]) {
        return notes;
    }
    let ok = match &psk_arg {
        Some(a) => step("set psk", &["set_network", &id, "psk", a]),
        None => step("open network", &["set_network", &id, "key_mgmt", "NONE"]),
    };
    if !ok {
        return notes;
    }
    step("select_network (switching)", &["select_network", &id]);
    step("re-enable known networks", &["enable_network", "all"]);
    if step("save_config (persists across reboots)", &["save_config"]) {
        notes.push("association progress: wpa.log tail below".into());
    } else {
        notes.push("NOT persisted (update_config missing in conf?); \
                    join lasts this boot only".into());
    }
    if let Ok(st) = wpa(&["status"])
        && let Some(state) = st.lines().find_map(|l| l.strip_prefix("wpa_state="))
    {
        notes.push(format!("state now: {state}"));
    }
    notes
}

/// `[i]` — the why-is-it-not-connecting dump: wpa_state + per-network
/// registration state. `list_networks` flags are the key diagnostic:
/// [TEMP-DISABLED] = repeated auth failures (almost always a wrong PSK),
/// [DISABLED] = a select_network stranded it.
pub fn info() -> Vec<String> {
    let mut notes = Vec::new();
    match wpa(&["status"]) {
        Ok(st) => {
            for l in st.lines() {
                if l.starts_with("wpa_state=")
                    || l.starts_with("ssid=")
                    || l.starts_with("ip_address=")
                    || l.starts_with("bssid=")
                {
                    notes.push(format!("status: {l}"));
                }
            }
        }
        Err(e) => notes.push(e),
    }
    match wpa(&["list_networks"]) {
        Ok(ls) => {
            for l in ls.lines().skip(1) {
                notes.push(format!("net: {l}"));
            }
        }
        Err(e) => notes.push(e),
    }
    notes
}

/// `[l]` — bounce the DHCP lease on the uplink. isc dhclient: release,
/// then re-acquire in daemon mode (same shape /init uses).
pub fn renew_lease() -> Vec<String> {
    let mut notes = Vec::new();
    let run = |args: &[&str]| -> String {
        match Command::new("dhclient").args(args).output() {
            Ok(o) if o.status.success() => "ok".to_string(),
            Ok(o) => format!("rc={:?} {}", o.status.code(),
                             String::from_utf8_lossy(&o.stderr).trim()),
            Err(e) => format!("{e}"),
        }
    };
    notes.push(format!("dhclient -r {WLAN_IF}: {}", run(&["-r", WLAN_IF])));
    notes.push(format!("dhclient -nw {WLAN_IF}: {}", run(&["-nw", WLAN_IF])));
    notes
}

/// Last `n` non-empty lines of the wpa_supplicant log — the association
/// story, right in the panel.
pub fn tail_wpa_log(n: usize) -> Vec<String> {
    for path in WPA_LOGS {
        if let Ok(raw) = std::fs::read_to_string(path) {
            let lines: Vec<String> = raw
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| l.trim_end().to_string())
                .collect();
            let start = lines.len().saturating_sub(n);
            return lines[start..].to_vec();
        }
    }
    Vec::new()
}

/// Signal strength as a coarse glyph bar (dBm buckets).
fn signal_bar(dbm: i32) -> &'static str {
    match dbm {
        d if d >= -50 => "▂▄▆█",
        d if d >= -60 => "▂▄▆ ",
        d if d >= -70 => "▂▄  ",
        d if d >= -80 => "▂   ",
        _ => "·   ",
    }
}

#[allow(clippy::too_many_arguments)]
pub fn render(
    f: &mut Frame,
    area: Rect,
    nets: &[ScanNet],
    notes: &[String],
    selected: usize,
    psk: Option<&PskEntry>,
    status: Line<'_>,
) {
    let w = area.width.min(96);
    let h = area.height.min(34);
    let overlay = centered_rect_abs(w, h, area);
    f.render_widget(Clear, overlay);

    let dim = Style::default().fg(Color::DarkGray);
    let mut lines: Vec<Line> = vec![
        Line::from(Span::styled(
            " dom0 network: WiFi scan / join / renew (saved to state volume)",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        status,
        Line::from(Span::styled(
            if psk.is_some() {
                " [Enter] join  [Tab] show/hide  [Esc] cancel"
            } else {
                " [↑↓] select  [Enter] join  [r] rescan  [i] info  [l] lease  [u/d] page  [Esc] close"
            },
            Style::default().fg(Color::Yellow))),
        Line::raw(""),
    ];

    if let Some(p) = psk {
        lines.push(Line::from(Span::styled(
            format!("  passphrase for {}:", printable_ssid(&p.ssid_display, &p.ssid_hex)),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )));
        let shown = if p.show {
            format!("    {}▏", p.input)
        } else {
            format!("    {}▏", "•".repeat(p.input.chars().count()))
        };
        lines.push(Line::from(shown));
        lines.push(Line::raw(""));
    } else if nets.is_empty() {
        lines.push(Line::from(Span::styled(
            "  no scan results ([r] rescan; sweep takes ~3s)", dim)));
    } else {
        let visible = 10usize;
        let top = selected.saturating_sub(visible.saturating_sub(1));
        for (i, n) in nets.iter().enumerate().skip(top).take(visible) {
            let marker = if i == selected { "▸ " } else { "  " };
            let lock = if n.secured { "🔒" } else { "  " };
            let style = if i == selected {
                Style::default().add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{marker}{} {lock} {:<32}", signal_bar(n.signal),
                            truncate(&printable_ssid(&n.ssid_display, &n.ssid_hex), 32)),
                    style),
                Span::styled(format!("{:>4} dBm  {}", n.signal,
                                     truncate(&n.flags, 28)), dim),
            ]));
        }
        if nets.len() > visible {
            lines.push(Line::from(Span::styled(
                format!("  … {} more ([u/d] page)", nets.len() - visible), dim)));
        }
    }

    lines.push(Line::raw(""));
    for note in notes.iter().rev().take(9).rev() {
        lines.push(Line::from(Span::styled(format!("  {}", truncate(note, 90)),
            Style::default().fg(Color::Yellow))));
    }
    let log_tail = tail_wpa_log(6);
    if !log_tail.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled("  ── wpa.log ──", dim)));
        for l in log_tail {
            lines.push(Line::from(Span::styled(format!("  {}", truncate(&l, 90)), dim)));
        }
    }

    let p = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" network ")
            .border_style(Style::default().fg(Color::Cyan)),
    );
    f.render_widget(p, overlay);
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{cut}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_results_parse_dedupes_and_sorts() {
        let out = "bssid / frequency / signal level / flags / ssid\n\
                   aa:aa:aa:aa:aa:aa\t2412\t-70\t[WPA2-PSK-CCMP][ESS]\tHome\n\
                   bb:bb:bb:bb:bb:bb\t5180\t-50\t[WPA2-PSK-CCMP][ESS]\tHome\n\
                   cc:cc:cc:cc:cc:cc\t5200\t-60\t[ESS]\tOpenCafe\n\
                   dd:dd:dd:dd:dd:dd\t2437\t-65\t[WPA2-PSK-CCMP][ESS]\t\\xf0\\x9f\\x98\\xad\n\
                   ee:ee:ee:ee:ee:ee\t2437\t-90\t[ESS]\t\n";
        let nets = parse_scan_results(out);
        assert_eq!(nets.len(), 3, "hidden dropped, Home deduped: {nets:?}");
        assert_eq!(nets[0].ssid_display, "Home");
        assert_eq!(nets[0].signal, -50, "strongest BSS kept");
        assert!(nets[0].secured);
        assert!(!nets[1].secured, "OpenCafe is open");
        // The operator's actual SSID: an emoji, decoded from printf
        // escapes to real bytes, hex round-trip matching the lift's
        // baked conf encoding (ssid=f09f98ad).
        assert_eq!(nets[2].ssid_display, "\u{1f62d}");
        assert_eq!(nets[2].ssid_hex, "f09f98ad");
    }

    #[test]
    fn wpa_escape_decode() {
        assert_eq!(decode_wpa_escapes("plain"), b"plain");
        assert_eq!(decode_wpa_escapes("a\\x20b"), b"a b");
        assert_eq!(decode_wpa_escapes("q\\\"e\\\\s"), b"q\"e\\s");
        assert_eq!(decode_wpa_escapes("\\xf0\\x9f\\x98\\xad"),
                   "\u{1f62d}".as_bytes());
    }

    #[test]
    fn psk_argument_forms() {
        assert_eq!(psk_argument("hunter22").unwrap(), "\"hunter22\"");
        let hex = "a".repeat(64);
        assert_eq!(psk_argument(&hex).unwrap(), hex, "pre-hashed stays raw");
        assert!(psk_argument("short").is_err());
        assert!(psk_argument("has\"quote").is_err());
        assert!(psk_argument(&"x".repeat(64)).is_err(), "64 non-hex is not a hash");
    }
}
