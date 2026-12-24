//! The [O]ther desktops panel: guests that somebody described in a file, to
//! start next to the first one. Each gets a place on the screen of its own.

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;
use rotten_apple_manifest::Profile;
use std::path::{Path, PathBuf};

pub const PROFILES: &str = "/var/lib/rotten-apple/guests";

#[derive(Debug, Clone, PartialEq)]
struct Entry { path: PathBuf, /** Or what is wrong with it. */ name: Result<String, String> }

#[derive(Debug, Clone)]
pub struct Panel { dir: PathBuf, entries: Vec<Entry>, selected: usize }

fn read(dir: &Path) -> Vec<Entry> {
    let mut v: Vec<Entry> = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "toml"))
        .map(|path| Entry { name: Profile::load(&path).map(|p| p.name().to_string()).map_err(|e| e.to_string()), path }).collect();
    v.sort_by(|a, b| a.path.cmp(&b.path));
    v
}

impl Panel {
    pub fn open(dir: &Path) -> Self { Panel { entries: read(dir), dir: dir.into(), selected: 0 } }

    pub fn step(&mut self, down: bool) {
        self.selected = if down { (self.selected + 1).min(self.entries.len().saturating_sub(1)) } else { self.selected.saturating_sub(1) };
    }

    /// The chosen one's name and file, if it can be started.
    pub fn chosen(&self) -> Option<(&str, &Path)> {
        let e = self.entries.get(self.selected)?;
        Some((e.name.as_deref().ok()?, &e.path))
    }

    pub fn render(&self, f: &mut Frame, area: Rect, state: impl Fn(&str) -> &'static str) {
        let (w, h) = (area.width.min(80), area.height.min(20));
        let at = Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h };
        f.render_widget(Clear, at);
        let mut lines = vec![
            Line::from(Span::styled(" [Enter] start / show  [Esc] close    On a desktop: Ctrl+Alt+1 to 9", Style::default().fg(Color::Yellow))),
            Line::raw(""),
        ];
        if self.entries.is_empty() { lines.push(Line::raw(format!("  no profiles in {}", self.dir.display()))); }
        for (i, e) in self.entries.iter().enumerate() {
            let on = i == self.selected;
            let (what, how) = match &e.name {
                Ok(n) => (n.clone(), state(n).to_string()),
                Err(why) => (e.path.file_name().unwrap_or_default().to_string_lossy().into_owned(), why.clone()),
            };
            let style = if on { Style::default().add_modifier(Modifier::BOLD) } else { Style::default() };
            lines.push(Line::from(vec![
                Span::styled(format!("{} {what:<30} ", if on { "▸" } else { " " }), style),
                Span::styled(how, Style::default().fg(Color::DarkGray)),
            ]));
        }
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(Block::default().borders(Borders::ALL).title(" Other desktops ")), at);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_broken_profile_is_shown_but_cannot_be_started() {
        let t = tempfile::tempdir().unwrap();
        let good = include_str!("../../../scripts/sim/sim-guest.toml").replace("user-desktop", "games");
        std::fs::write(t.path().join("b.toml"), good).unwrap();
        std::fs::write(t.path().join("a.toml"), "name =").unwrap();
        std::fs::write(t.path().join("notes.txt"), "").unwrap();
        let mut p = Panel::open(t.path());
        assert_eq!(p.entries.len(), 2);
        assert_eq!(p.chosen(), None);
        p.step(true);
        assert_eq!(p.chosen().unwrap().0, "games");
        p.step(true);
        assert_eq!(p.chosen().unwrap().1, t.path().join("b.toml"));
        assert!(Panel::open(&t.path().join("none")).chosen().is_none());
    }
}
