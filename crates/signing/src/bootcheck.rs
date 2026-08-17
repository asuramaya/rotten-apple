//! The reportable verdict: can the hypervisor on the ESP still boot, and is
//! it still the one we signed?
//!
//! [`authenticode`](crate::authenticode) supplies the two measurements. This
//! composes them into something a human reads and a caller can exit on.
//!
//! ## Why an on-demand verdict exists BEFORE any nag or apt hook
//!
//! Alfred's shape (msg 5138), and it dissolves the block this work was
//! sitting on. A nag needs somewhere to appear and an apt hook needs the
//! operator's authorization to touch their own Ubuntu — so both were
//! preconditions for having any instrument at all. A command is not: it ships
//! in the repo, needs nobody's permission, and **cannot suffer alert fatigue,
//! because it only speaks when asked.**
//!
//! It is honestly incomplete for exactly one reason, stated here so nobody
//! mistakes it for finished: **it cannot catch the case where nobody thinks
//! to ask before a reseal.** That is what the seal-path refusal and the apt
//! hook are for. But the measurement is reachable today, and reaching further
//! is now an improvement on a working instrument rather than a precondition
//! for one.
//!
//! ## Both places the artifact can live
//!
//! Today the lift writes `EFI/xen/xen.efi`. The shim chain
//! (decision `2e61b6e3`) will instead place our signed hypervisor at
//! `EFI/rotten-apple/grubx64.efi`, because shim loads its second stage by
//! that fixed name. Both are checked, and finding NEITHER is reported as
//! nothing-installed rather than as an inability — on a machine where the
//! lift is the only writer, that is a finding.

use std::path::{Path, PathBuf};

use crate::authenticode::{
    provenance_state, signature_state, Provenance, ProvenanceRecord, SignatureState,
};

/// The provenance record's human-facing half, if one is there.
///
/// EXPLAINER ONLY, and the distinction is load-bearing: the verdict above is
/// decided entirely by Authenticode digests, so a missing or corrupt record
/// changes the WORDS and never the ANSWER. That is why an absent record is
/// not reported as a finding — under the digest detector, drift is still
/// perfectly detectable without it. An earlier revision of this file DID
/// report it as a finding ("drift cannot be detected for it at all"), which
/// was true of the recorded-hash design and became false the moment the
/// detector stopped reading it.
fn provenance_note(artifact: &Path) -> Option<String> {
    let name = artifact.file_name()?.to_str()?;
    let text = std::fs::read_to_string(
        artifact.with_file_name(format!("{name}{}", ProvenanceRecord::SUFFIX)),
    )
    .ok()?;
    let rec = ProvenanceRecord::parse(&text).ok()?;
    (!rec.source_path.is_empty()).then_some(rec.source_path)
}

/// Where the lift writes the hypervisor today.
pub const ESP_ARTIFACT_NATIVE: &str = "EFI/xen/xen.efi";
/// Where the shim chain will want it — shim loads its second stage by this
/// fixed name relative to its own directory, whatever the file actually is.
pub const ESP_ARTIFACT_SHIM: &str = "EFI/rotten-apple/grubx64.efi";

/// How loudly a caller should react. Ordered: [`Self::Refuse`] is worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Nothing to say.
    Ok,
    /// We could not establish something. NOT a finding — see the module docs
    /// of [`authenticode`](crate::authenticode).
    Unknown,
    /// A real problem that is not yet fatal.
    Warn,
    /// This will not boot, or a reseal will break it.
    Refuse,
}

/// The composed verdict for one artifact.
#[derive(Debug, Clone)]
pub struct BootCheck {
    /// The ESP artifact we examined, if we found one.
    pub artifact: Option<PathBuf>,
    /// The package binary we compared against, if we found one.
    pub source: Option<PathBuf>,
    pub signature: Option<SignatureState>,
    pub provenance: Option<Provenance>,
    /// Human-readable lines, most important first.
    pub lines: Vec<String>,
    pub severity: Severity,
}

/// Find `/boot/xen-*.efi` — the package copy, and the thing a reseal would
/// copy over the ESP artifact.
///
/// Sorted, so the answer does not depend on directory order. Returns the LAST
/// match, which for `xen-4.20-amd64.efi`-style names is the highest version.
pub fn find_package_hypervisor(boot_dir: &Path) -> Option<PathBuf> {
    let mut hits: Vec<PathBuf> = std::fs::read_dir(boot_dir)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("xen-") && n.ends_with(".efi"))
        })
        .collect();
    hits.sort();
    hits.pop()
}

/// Compose the verdict. `esp_mount` is the ESP root (`/boot/efi`), `boot_dir`
/// is where the package binary lives (`/boot`).
pub fn check(esp_mount: &Path, boot_dir: &Path) -> BootCheck {
    let mut out = BootCheck {
        artifact: None,
        source: None,
        signature: None,
        provenance: None,
        lines: Vec::new(),
        severity: Severity::Ok,
    };

    // An unmounted ESP is a GENUINE inability: the file may be perfectly
    // fine, we simply cannot see it. Distinct from an ESP that is mounted and
    // has no hypervisor in it, which is a finding.
    if !esp_mount.exists() {
        out.severity = Severity::Unknown;
        out.lines.push(format!(
            "COULD NOT LOOK: no ESP at {}. Mount it and re-run — this is not \
             a finding about the hypervisor, it is our own inability to see \
             one.",
            esp_mount.display()
        ));
        return out;
    }

    let artifact = [ESP_ARTIFACT_SHIM, ESP_ARTIFACT_NATIVE]
        .iter()
        .map(|rel| esp_mount.join(rel))
        .find(|p| p.exists());

    let Some(artifact) = artifact else {
        // Mounted ESP, no hypervisor in either place. The lift is the only
        // writer, so this is a statement about the world.
        out.severity = Severity::Refuse;
        out.lines.push(format!(
            "NO HYPERVISOR ON THE ESP: neither {ESP_ARTIFACT_SHIM} nor \
             {ESP_ARTIFACT_NATIVE} exists under {}. The lift is the only \
             thing that writes these, so this is a finding, not an inability: \
             either no lift has run or something removed it. There is nothing \
             here to boot.",
            esp_mount.display()
        ));
        return out;
    };

    let sig = signature_state(&artifact);
    out.lines.push(match &sig {
        SignatureState::Signed => format!(
            "SIGNED: {} carries a signature. This says a signature is \
             PRESENT — not that it is valid, and not that the signer is \
             trusted. Firmware and shim answer those at boot.",
            artifact.display()
        ),
        SignatureState::Unsigned => {
            out.severity = out.severity.max(Severity::Refuse);
            format!(
                "UNSIGNED: {} has no signature table. Under Secure Boot this \
                 will be refused.",
                artifact.display()
            )
        }
        SignatureState::Missing => {
            out.severity = out.severity.max(Severity::Refuse);
            format!("VANISHED: {} disappeared mid-check.", artifact.display())
        }
        SignatureState::Unreadable(why) => {
            out.severity = out.severity.max(Severity::Unknown);
            format!(
                "COULD NOT LOOK at the signature: {why}. Not a finding — do \
                 not read this as unsigned."
            )
        }
    });
    out.signature = Some(sig);

    let source = find_package_hypervisor(boot_dir);
    let prov = match &source {
        Some(src) => provenance_state(&artifact, src),
        // No package binary at all. A reseal has nothing to copy, so the ESP
        // artifact is not in danger from one — but something is wrong with
        // the machine's idea of where its hypervisor comes from.
        None => Provenance::SourceMissing,
    };
    out.lines.push(match &prov {
        Provenance::Current => "CURRENT: the ESP artifact and the package \
             hypervisor have the same Authenticode digest, so the ESP holds a \
             copy of this exact binary. A reseal would copy an identical one."
            .to_string(),
        Provenance::Diverged { artifact: a, source: s } => {
            out.severity = out.severity.max(Severity::Warn);
            format!(
                "DIVERGED — THIS IS THE QUIET ONE. The ESP artifact is not a \
                 signed copy of the current package hypervisor (artifact {}…, \
                 package {}…). What boots today is FINE and keeps booting; \
                 the machine is simply running an older hypervisor than \
                 anyone thinks. The damage lands at THE NEXT LIFT OR RESEAL, \
                 when the new unsigned binary is copied over the signed one \
                 and the entry stops booting. Re-sign as part of the next \
                 seal, or hold the Xen package.{}",
                &a[..a.len().min(12)],
                &s[..s.len().min(12)],
                match provenance_note(&artifact) {
                    Some(n) => format!(" Recorded as built from: {n}."),
                    None => String::new(),
                }
            )
        }
        Provenance::SourceMissing => {
            out.severity = out.severity.max(Severity::Warn);
            format!(
                "NO PACKAGE HYPERVISOR to compare against under {}. A finding, \
                 not an inability: nothing can be resealed from a source that \
                 is not there.",
                boot_dir.display()
            )
        }
        Provenance::Unreadable(why) => {
            out.severity = out.severity.max(Severity::Unknown);
            format!("COULD NOT LOOK at provenance: {why}. Not a finding.")
        }
    });
    out.provenance = Some(prov);
    out.artifact = Some(artifact);
    out.source = source;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticode::{sha256_file, ProvenanceRecord};
    use std::fs;

    /// What `sbsign` does to `source`: pad to 8-byte alignment, append a
    /// certificate table, record its size. `perturb` makes the result NOT a
    /// signed copy of `source`.
    ///
    /// Fixtures must build the artifact FROM the source rather than declaring
    /// a signature size out of thin air — an earlier revision of these tests
    /// wrote `pe(0x800)` with no certificate bytes behind it, so the artifact
    /// claimed 2KB of signature it did not have and its logical length came
    /// out nonsensical. The check correctly reported "could not look" and the
    /// tests were wrong, not the code.
    fn signed_from(source: &[u8], perturb: bool) -> Vec<u8> {
        let mut b = source.to_vec();
        if perturb {
            *b.last_mut().unwrap() ^= 0xff;
        }
        while b.len() % 8 != 0 {
            b.push(0);
        }
        let dd_start = 0x80 + 4 + 20 + 112;
        let e = dd_start + 4 * 8;
        let at = b.len() as u32;
        b[e..e + 4].copy_from_slice(&at.to_le_bytes());
        b[e + 4..e + 8].copy_from_slice(&0x40u32.to_le_bytes());
        b.extend(std::iter::repeat(0xab).take(0x40));
        b
    }

    /// A PE32+ whose Certificate Table size is `cert`.
    fn pe(cert: u32) -> Vec<u8> {
        let pe_off = 0x80usize;
        let opt_off = pe_off + 4 + 20;
        let dd_start = opt_off + 112;
        let mut b = vec![0u8; dd_start + 16 * 8];
        b[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        b[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        b[opt_off..opt_off + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        b[dd_start - 4..dd_start].copy_from_slice(&16u32.to_le_bytes());
        let e = dd_start + 4 * 8;
        b[e + 4..e + 8].copy_from_slice(&cert.to_le_bytes());
        b
    }

    struct Host {
        _dir: tempfile::TempDir,
        esp: PathBuf,
        boot: PathBuf,
    }

    fn host() -> Host {
        let dir = tempfile::tempdir().unwrap();
        let esp = dir.path().join("boot/efi");
        let boot = dir.path().join("boot");
        fs::create_dir_all(esp.join("EFI/xen")).unwrap();
        Host { _dir: dir, esp, boot }
    }

    /// An unmounted ESP must never be reported as a hypervisor problem.
    #[test]
    fn an_unmounted_esp_is_unknown_not_a_refusal() {
        let h = host();
        let v = check(&h.esp.join("nonexistent"), &h.boot);
        assert_eq!(v.severity, Severity::Unknown);
        assert!(v.lines[0].contains("COULD NOT LOOK"));
    }

    /// A MOUNTED ESP with nothing in it is the opposite: a finding, because
    /// the lift is the only writer.
    #[test]
    fn a_mounted_esp_with_no_hypervisor_refuses() {
        let h = host();
        let v = check(&h.esp, &h.boot);
        assert_eq!(v.severity, Severity::Refuse);
        assert!(v.lines[0].contains("NO HYPERVISOR"));
    }

    #[test]
    fn an_unsigned_artifact_refuses() {
        let h = host();
        fs::write(h.esp.join(ESP_ARTIFACT_NATIVE), pe(0)).unwrap();
        fs::write(h.boot.join("xen-4.20-amd64.efi"), pe(0)).unwrap();
        let v = check(&h.esp, &h.boot);
        assert_eq!(v.signature, Some(SignatureState::Unsigned));
        assert_eq!(v.severity, Severity::Refuse);
    }

    /// THE WHOLE POINT: signed, and the package has moved. This is the state
    /// that boots fine today and breaks at the next reseal, and a
    /// signature-only check would have called it green.
    #[test]
    fn signed_but_diverged_is_a_warning_not_a_green_light() {
        let h = host();
        let artifact = h.esp.join(ESP_ARTIFACT_NATIVE);
        let src = pe(0);
        fs::write(&artifact, signed_from(&src, true)).unwrap();
        fs::write(h.boot.join("xen-4.20-amd64.efi"), &src).unwrap();
        // The record is the EXPLAINER; it names the package for the sentence
        // and takes no part in the verdict.
        fs::write(
            artifact.with_file_name("xen.efi.provenance"),
            ProvenanceRecord {
                source_sha256: "f".repeat(64),
                source_path: "/boot/xen-4.20-amd64.efi".into(),
            }
            .render(),
        )
        .unwrap();
        let v = check(&h.esp, &h.boot);
        assert_eq!(v.signature, Some(SignatureState::Signed));
        assert!(matches!(v.provenance, Some(Provenance::Diverged { .. })));
        assert_eq!(
            v.severity,
            Severity::Warn,
            "signature-only would have said Ok here -- that is the bug"
        );
        assert!(v.lines.iter().any(|l| l.contains("NEXT LIFT OR RESEAL")));
        assert!(
            v.lines.iter().any(|l| l.contains("Recorded as built from")),
            "the explainer should reach the sentence when it exists"
        );
    }

    /// The verdict must be identical with the explainer absent — otherwise the
    /// detector is secretly reading metadata again.
    #[test]
    fn the_verdict_is_the_same_with_no_provenance_record_at_all() {
        let h = host();
        let src = pe(0);
        fs::write(h.esp.join(ESP_ARTIFACT_NATIVE), signed_from(&src, true)).unwrap();
        fs::write(h.boot.join("xen-4.20-amd64.efi"), &src).unwrap();
        let v = check(&h.esp, &h.boot);
        assert!(matches!(v.provenance, Some(Provenance::Diverged { .. })));
        assert_eq!(v.severity, Severity::Warn);
        assert!(!v.lines.iter().any(|l| l.contains("Recorded as built from")));
    }

    #[test]
    fn signed_and_current_is_the_only_silent_state() {
        let h = host();
        let artifact = h.esp.join(ESP_ARTIFACT_NATIVE);
        let source = h.boot.join("xen-4.20-amd64.efi");
        let src = pe(0);
        fs::write(&artifact, signed_from(&src, false)).unwrap();
        fs::write(&source, &src).unwrap();
        assert_eq!(check(&h.esp, &h.boot).severity, Severity::Ok);
    }

    /// The shim layout must be found, and PREFERRED — during a migration both
    /// may exist, and the one shim actually loads is the one that matters.
    #[test]
    fn the_shim_layout_is_found_and_preferred_over_the_native_one() {
        let h = host();
        fs::create_dir_all(h.esp.join("EFI/rotten-apple")).unwrap();
        let src = pe(0);
        fs::write(h.esp.join(ESP_ARTIFACT_SHIM), signed_from(&src, false)).unwrap();
        fs::write(h.esp.join(ESP_ARTIFACT_NATIVE), &src).unwrap();
        fs::write(h.boot.join("xen-4.20-amd64.efi"), &src).unwrap();
        let v = check(&h.esp, &h.boot);
        assert_eq!(v.artifact, Some(h.esp.join(ESP_ARTIFACT_SHIM)));
        assert_eq!(v.signature, Some(SignatureState::Signed));
    }

    /// Highest version wins, and it must not depend on readdir order.
    #[test]
    fn the_package_probe_picks_the_highest_version() {
        let h = host();
        fs::create_dir_all(&h.boot).unwrap();
        for n in ["xen-4.19-amd64.efi", "xen-4.20-amd64.efi", "vmlinuz"] {
            fs::write(h.boot.join(n), b"x").unwrap();
        }
        assert_eq!(
            find_package_hypervisor(&h.boot),
            Some(h.boot.join("xen-4.20-amd64.efi"))
        );
    }

    #[test]
    fn no_package_hypervisor_is_a_finding_not_an_inability() {
        let h = host();
        fs::write(h.esp.join(ESP_ARTIFACT_NATIVE), signed_from(&pe(0), false)).unwrap();
        let v = check(&h.esp, &h.boot);
        assert!(matches!(v.provenance, Some(Provenance::SourceMissing)));
        assert_eq!(v.severity, Severity::Warn);
    }

    /// Severity must be a MAXIMUM, never a last-writer-wins. A refusal on the
    /// signature axis cannot be downgraded by a healthy provenance axis.
    #[test]
    fn a_refusal_is_never_downgraded_by_a_later_healthy_axis() {
        let h = host();
        let artifact = h.esp.join(ESP_ARTIFACT_NATIVE);
        let source = h.boot.join("xen-4.20-amd64.efi");
        fs::write(&artifact, pe(0)).unwrap(); // UNSIGNED -> Refuse
        fs::write(&source, pe(0)).unwrap();
        fs::write(
            artifact.with_file_name("xen.efi.provenance"),
            ProvenanceRecord {
                source_sha256: sha256_file(&source).unwrap(), // Current -> Ok
                source_path: source.display().to_string(),
            }
            .render(),
        )
        .unwrap();
        let v = check(&h.esp, &h.boot);
        assert_eq!(v.provenance, Some(Provenance::Current));
        assert_eq!(v.severity, Severity::Refuse);
    }
}
