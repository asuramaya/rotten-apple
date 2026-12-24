//! The laptop panel's light: the brightness keys and the lid. Only dom0 has
//! the panel, so it acts on these itself and the guest never hears of them.

use std::path::{Path, PathBuf};

pub struct Backlight { dir: PathBuf, max: u32 }

impl Backlight {
    pub fn find() -> Option<Self> { Self::find_at(Path::new("/sys/class/backlight")) }

    /// Where there are several for one panel, the kernel's advice is to use
    /// the firmware's, then the platform's, then the graphics driver's.
    fn find_at(root: &Path) -> Option<Self> {
        let rank = |d: &PathBuf| match std::fs::read_to_string(d.join("type")).unwrap_or_default().trim() {
            "firmware" => 0,
            "platform" => 1,
            _ => 2,
        };
        let mut all: Vec<PathBuf> = std::fs::read_dir(root).ok()?.flatten().map(|e| e.path()).collect();
        all.sort_by_key(|d| (rank(d), d.clone()));
        all.into_iter().find_map(|dir| {
            let max = number(&dir.join("max_brightness")).filter(|m| *m > 0)?;
            Some(Backlight { dir, max })
        })
    }

    /// One press of a brightness key. Small steps where it is dark, as eyes
    /// see it, and never all the way to black.
    pub fn step(&self, up: bool) {
        let Some(now) = number(&self.dir.join("brightness")) else { return };
        let by = (now / 5).max(self.max / 50).max(1);
        let lowest = (self.max / 100).max(1);
        let to = if up { now.saturating_add(by).min(self.max) } else { now.saturating_sub(by).max(lowest.min(now)) };
        let _ = std::fs::write(self.dir.join("brightness"), to.to_string());
    }

    pub fn lid(&self, closed: bool) {
        // FB_BLANK_POWERDOWN and FB_BLANK_UNBLANK.
        let _ = std::fs::write(self.dir.join("bl_power"), if closed { "4" } else { "0" });
    }
}

fn number(p: &Path) -> Option<u32> { std::fs::read_to_string(p).ok()?.trim().parse().ok() }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brightness_goes_all_the_way_but_not_to_black() {
        let root = std::env::temp_dir().join(format!("ra-backlight-{}", std::process::id()));
        for (n, t) in [("intel_backlight", "raw"), ("acpi_video0", "firmware")] {
            std::fs::create_dir_all(root.join(n)).unwrap();
            for (f, v) in [("type", t), ("max_brightness", "504"), ("brightness", "504")] { std::fs::write(root.join(n).join(f), v).unwrap(); }
        }
        let b = Backlight::find_at(&root).unwrap();
        assert!(b.dir.ends_with("acpi_video0"));
        let now = || number(&b.dir.join("brightness")).unwrap();
        let mut presses = 0;
        while now() > 5 { b.step(false); presses += 1; }
        assert!((10..25).contains(&presses), "{presses}");
        b.step(false);
        assert_eq!(now(), 5);
        for _ in 0..2 * presses { b.step(true); }
        assert_eq!(now(), 504);
        b.lid(true);
        assert_eq!(number(&b.dir.join("bl_power")), Some(4));
        // Dark already, by whoever's doing: not brighter by pressing "darker".
        std::fs::write(b.dir.join("brightness"), "0").unwrap();
        b.step(false);
        assert_eq!(now(), 0);
        std::fs::remove_dir_all(&root).unwrap();
        assert!(Backlight::find_at(&root).is_none());
    }
}
