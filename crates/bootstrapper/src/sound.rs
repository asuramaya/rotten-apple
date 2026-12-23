//! What dom0 needs to play sound on this machine: the drivers' names (the
//! drivers themselves are in the image already, with everything the host has
//! loaded), their firmware, ALSA's library and its profiles, which know how
//! each laptop's speakers and sockets are wired.

use std::io::Result;
use std::path::{Path, PathBuf};

/// Relative to dom0's root: the drivers /init loads, one per line.
pub const MODULES: &str = "etc/rotten-apple/sound-modules";

/// The sound drivers among the host's loaded modules.
fn drivers(loaded: &[String]) -> Vec<&str> {
    loaded.iter().map(String::as_str)
        .filter(|m| m.starts_with("snd_") || m.starts_with("soundwire_") || m.starts_with("regmap_sdw"))
        // For MIDI, which nobody here plays.
        .filter(|m| !m.starts_with("snd_seq") && !m.contains("midi") && *m != "snd_ump")
        .collect()
}

/// Files under `fw` that the kernel's log says a sound driver loaded. Which
/// ones a machine needs depends on its codecs, and only its kernel knows.
fn firmware_in_log(log: &str, fw: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for line in log.lines().filter(|l| ["sof", "snd", "soundwire", "audio"].iter().any(|w| l.contains(w))) {
        for word in line.split_whitespace().map(|w| w.trim_matches(|c| ",;'\"()".contains(c))) {
            let path = Path::new(word);
            let plain = path.components().all(|c| matches!(c, std::path::Component::Normal(_)));
            if !plain || path.extension().is_none() { continue; }
            let there = ["", ".zst", ".xz", ".gz"].iter().map(|e| PathBuf::from(format!("{word}{e}"))).find(|p| fw.join(p).is_file());
            if let Some(p) = there && !found.contains(&p) { found.push(p); }
        }
    }
    found
}

fn library() -> Option<PathBuf> {
    std::fs::read_dir("/usr/lib").ok()?.filter_map(|e| Some(e.ok()?.path().join("libasound.so.2"))).find(|p| p.is_file())
}

/// Put it all under `root`, by real paths: `/lib` is a link there. A machine without sound gets nothing, and one we
/// cannot serve fully is only reported: dom0 works without sound.
pub fn bundle(root: &Path, loaded: &[String]) -> Result<()> {
    let say = |l: String| eprintln!("    [rootfs/sound] {l}");
    let modules = drivers(loaded);
    if modules.is_empty() {
        say("this host has no sound drivers loaded; skipping".into());
        return Ok(());
    }
    let put = |from: &Path, to: &str| -> Result<()> {
        let to = root.join(to);
        std::fs::create_dir_all(to.parent().unwrap_or(root))?;
        std::fs::copy(from, to).map(drop) // follows links, as it must
    };
    let list = root.join(MODULES);
    std::fs::create_dir_all(list.parent().unwrap_or(root))?;
    std::fs::write(list, modules.join("\n") + "\n")?;

    match library() {
        Some(l) => put(&l, l.strip_prefix("/").unwrap_or(&l).to_str().unwrap_or_default())?,
        None => say("WARNING: no libasound.so.2 on this host (package libasound2t64); guests will be silent".into()),
    }
    if Path::new("/usr/share/alsa").is_dir() {
        std::fs::create_dir_all(root.join("usr/share"))?;
        let ok = std::process::Command::new("cp").args(["-a", "/usr/share/alsa"]).arg(root.join("usr/share")).status()?.success();
        if !ok { say("WARNING: could not copy all of /usr/share/alsa".into()); }
    }

    let log = std::process::Command::new("journalctl").args(["-k", "-b", "--no-pager"]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    let fw = Path::new("/lib/firmware");
    let files = firmware_in_log(&log, fw);
    for f in &files { put(&fw.join(f), &format!("usr/lib/firmware/{}", f.display()))?; }
    if files.is_empty() && modules.iter().any(|m| m.starts_with("snd_sof")) {
        say("WARNING: this sound chip needs firmware, but the kernel's log no longer says which. \
             Guests may be silent; run this again soon after a boot".into());
    }
    say(format!("{} drivers, {} firmware files", modules.len(), files.len()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drivers_are_picked_by_name() {
        let loaded = ["snd", "i915", "snd_hda_intel", "snd_seq", "snd_rawmidi", "soundwire_intel", "regmap_sdw", "nvme"].map(String::from);
        assert_eq!(drivers(&loaded), ["snd_hda_intel", "soundwire_intel", "regmap_sdw"]);
    }

    #[test]
    fn firmware_is_what_the_kernel_says_it_loaded() {
        let d = std::env::temp_dir().join(format!("ra-sound-{}", std::process::id()));
        std::fs::create_dir_all(d.join("intel/sof")).unwrap();
        for f in ["intel/sof/sof-adl.ri.zst", "intel/sof/a.tplg", "iwl.ucode"] { std::fs::write(d.join(f), "x").unwrap(); }
        let log = "kernel: sof-audio-pci-intel-tgl 0000:00:1f.3:  Firmware file:     intel/sof/sof-adl.ri\n\
                   kernel: sof-audio-pci-intel-tgl 0000:00:1f.3:  Topology file:     intel/sof/a.tplg\n\
                   kernel: sof-audio-pci-intel-tgl 0000:00:1f.3: loading topology: intel/sof/a.tplg\n\
                   kernel: sof-audio-pci: ../../etc/passwd.d /etc/hosts.x intel/sof/gone.ri 3:22:1\n\
                   kernel: iwlwifi: loaded iwl.ucode\n";
        assert_eq!(firmware_in_log(log, &d), [Path::new("intel/sof/sof-adl.ri.zst"), Path::new("intel/sof/a.tplg")]);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
