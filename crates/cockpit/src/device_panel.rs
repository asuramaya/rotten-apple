//! The [U]SB panel: what is plugged in, which guest has it, and which guests
//! may manage this machine.

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;
use rotten_apple_orchestratord::gpu;
use rotten_apple_orchestratord::manage::Grants;
use rotten_apple_usb::{inventory, Device, InUse, Loans, SYSFS};
use std::path::PathBuf;

#[derive(Debug, Clone)]
enum Row { Device(Device), Manager(String), Asking(String), Card(String) }

#[derive(Debug, Clone)]
pub struct Panel {
    loans: Loans,
    grants: Grants,
    sysfs: PathBuf,
    rows: Vec<Row>,
    selected: usize,
    note: String,
}

impl Panel {
    pub fn open() -> Self { Self::on(Loans::default(), Grants::default(), SYSFS.into()) }

    fn on(loans: Loans, grants: Grants, sysfs: PathBuf) -> Self {
        let mut p = Panel { loans, grants, sysfs, rows: vec![], selected: 0, note: String::new() };
        p.refresh();
        p
    }

    pub fn refresh(&mut self) {
        self.rows = inventory(&self.sysfs, &InUse::now()).into_iter().map(Row::Device)
            .chain(gpu::Queue::default().status().0.map(|s| Row::Card(gpu::describe(&s))))
            .chain(self.grants.asking().map(Row::Asking)).chain(self.grants.allowed().into_iter().map(Row::Manager)).collect();
        self.selected = self.selected.min(self.rows.len().saturating_sub(1));
    }

    pub fn step(&mut self, down: bool) {
        self.selected = if down { (self.selected + 1).min(self.rows.len().saturating_sub(1)) } else { self.selected.saturating_sub(1) };
    }

    /// Give it or take it back; allow the guest that asks. `chosen` is the
    /// guest selected in the list, if it can be lent anything.
    pub fn enter(&mut self, chosen: Option<u32>) {
        let r = match self.rows.get(self.selected) {
            None => return,
            Some(Row::Card(_)) => return,
            Some(Row::Manager(_)) => Err("x ends it".into()),
            Some(Row::Asking(g)) => self.grants.answer(g, true).map(|()| format!("{g} may manage this machine")).map_err(|e| e.to_string()),
            Some(Row::Device(d)) if self.loans.holder(&d.port).is_some() =>
                self.loans.end(&d.port).map(|()| format!("took {} back", d.label)).map_err(|e| e.to_string()),
            Some(Row::Device(d)) => {
                let to = chosen.filter(|c| self.loans.served(*c)).or_else(|| self.loans.guests().into_iter().next());
                to.ok_or_else(|| "no running guest can be lent USB devices".to_string())
                    .and_then(|to| self.loans.lend(d, to).map(|()| format!("gave {} to guest {to}", d.label)))
            }
        };
        self.note = r.unwrap_or_else(|e| e);
        self.refresh();
    }

    /// End or refuse what a guest may do.
    pub fn refuse(&mut self) {
        let r = match self.rows.get(self.selected) {
            Some(Row::Manager(g)) => self.grants.revoke(g).map(|()| format!("{g} may not manage this machine any more")),
            Some(Row::Asking(g)) => self.grants.answer(g, false).map(|()| format!("{g} was told no")),
            _ => return,
        };
        self.note = r.unwrap_or_else(|e| e.to_string());
        self.refresh();
    }

    fn describe(&self, r: &Row) -> (String, String) {
        match r {
            Row::Device(d) => {
                let who = match (d.kept, self.loans.holder(&d.port), self.loans.trouble(&d.port)) {
                    (Some(why), ..) => format!("stays here: {why}"),
                    (_, Some(g), Some(t)) => format!("guest {g}, but: {t}"),
                    (_, Some(g), None) => format!("guest {g}"),
                    _ => "free".into(),
                };
                (d.label.clone(), who)
            }
            Row::Card(s) => ("second graphics card".into(), s.clone()),
            Row::Manager(g) => (format!("guest {g}"), "may manage this machine".into()),
            Row::Asking(g) => (format!("guest {g}"), "asks to manage this machine".into()),
        }
    }

    pub fn render(&self, f: &mut Frame, area: Rect) {
        let (w, h) = (area.width.min(96), area.height.min(24));
        let at = Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h };
        f.render_widget(Clear, at);
        let mut lines = vec![
            Line::from(Span::styled(" [↑↓] select  [Enter] give / take back / allow  [x] refuse a guest  [Esc] close", Style::default().fg(Color::Yellow))),
            Line::raw(""),
        ];
        if self.rows.is_empty() { lines.push(Line::raw("  nothing is plugged in")); }
        let visible = usize::from(h.saturating_sub(7)).max(1);
        let top = self.selected.saturating_sub(visible - 1);
        for (i, r) in self.rows.iter().enumerate().skip(top).take(visible) {
            let (what, who) = self.describe(r);
            let style = if i == self.selected { Style::default().add_modifier(Modifier::BOLD) } else { Style::default() };
            lines.push(Line::from(vec![
                Span::styled(format!("{} {what:<50} ", if i == self.selected { "▸" } else { " " }), style),
                Span::styled(who, Style::default().fg(Color::DarkGray)),
            ]));
        }
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(format!("  {}", self.note), Style::default().fg(Color::Yellow))));
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(Block::default().borders(Borders::ALL).title(" USB devices and guests ")), at);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_goes_to_the_chosen_guest_and_back() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("sys/3-1");
        std::fs::create_dir_all(d.join("3-1:1.0")).unwrap();
        for (k, v) in [("idVendor", "1234"), ("idProduct", "5678"), ("product", "Camera"), ("busnum", "3"), ("devnum", "4"), ("bDeviceClass", "00")] {
            std::fs::write(d.join(k), v).unwrap();
        }
        std::fs::write(d.join("3-1:1.0/bInterfaceClass"), "0e").unwrap();
        let loans = Loans::at(t.path().join("run"), t.path().join("always"));
        let grants = Grants::at(t.path().join("saved"), t.path().join("manage"));
        let mut p = Panel::on(loans.clone(), grants.clone(), t.path().join("sys"));
        p.enter(None);
        assert!(p.note.contains("no running guest"), "{}", p.note);
        let _locks = [loans.serve(3).unwrap(), loans.serve(5).unwrap()];
        p.enter(Some(5));
        assert_eq!(loans.holder("3-1"), Some(5), "{}", p.note);
        p.enter(Some(5));
        assert_eq!(loans.holder("3-1"), None);
        p.enter(Some(9)); // cannot be lent anything, so the first that can
        assert_eq!(loans.holder("3-1"), Some(3));
        grants.ask("work", "aa");
        p.refresh();
        p.step(true);
        p.enter(None);
        assert_eq!(grants.allowed(), ["work"]);
        p.refuse();
        assert!(grants.allowed().is_empty());
    }
}
