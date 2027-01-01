use commx_core::ipc::ChatLine;
use commx_core::room::KillMode;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, List, ListItem, ListState, Paragraph};
use ratatui::Frame;

use crate::app::{human_size, App, Secret, LOCAL};
use crate::text::{day, hhmm, width, wrap};

const SIDEBAR: u16 = 28;
/// Rows the input box may grow to.
const MAX_INPUT: usize = 6;
/// Messages from one person this close together share one name.
const GROUP_MIN: u64 = 5;

/// How things look. Every color goes through here.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Theme {
    Dark,
    Light,
    /// No colors at all (`NO_COLOR`), only bold, dim and reverse.
    Mono,
    /// For screen readers: also no frames, no sidebar, no symbols.
    Plain,
}

impl Theme {
    pub fn parse(s: &str) -> Result<Self, String> {
        Ok(match s {
            "dark" => Self::Dark,
            "light" => Self::Light,
            "mono" => Self::Mono,
            "plain" => Self::Plain,
            _ => return Err("one of: dark, light, mono, plain".into()),
        })
    }

    fn color(self, dark: (u8, u8, u8), light: (u8, u8, u8)) -> Style {
        let (r, g, b) = match self {
            Self::Dark => dark,
            Self::Light => light,
            Self::Mono | Self::Plain => return Style::default(),
        };
        Style::default().fg(Color::Rgb(r, g, b))
    }

    fn accent(self) -> Style {
        self.color((120, 220, 160), (0, 110, 60))
    }

    fn danger(self) -> Style {
        match self {
            Self::Mono | Self::Plain => Style::default().bold(),
            _ => self.color((255, 95, 95), (180, 0, 0)),
        }
    }

    fn system(self) -> Style {
        self.color((230, 200, 110), (120, 85, 0)).italic()
    }

    fn dim(self) -> Style {
        match self {
            Self::Mono => Style::default().dim(),
            _ => self.color((130, 140, 136), (100, 100, 100)),
        }
    }

    /// Text that has to stand out: who's talking, the alias, a selection.
    fn chip(self) -> Style {
        self.accent().add_modifier(Modifier::REVERSED | Modifier::BOLD)
    }

    fn name(self, name: &str) -> Style {
        const DARK: [(u8, u8, u8); 6] = [
            (130, 170, 255),
            (255, 180, 100),
            (200, 140, 255),
            (255, 130, 180),
            (120, 210, 230),
            (230, 220, 110),
        ];
        const LIGHT: [(u8, u8, u8); 6] = [
            (30, 70, 190),
            (160, 80, 0),
            (110, 40, 170),
            (170, 20, 90),
            (0, 100, 130),
            (110, 95, 0),
        ];
        let h = name.bytes().fold(5381u32, |h, b| h.wrapping_mul(33) ^ b as u32) as usize;
        self.color(DARK[h % 6], LIGHT[h % 6]).bold()
    }

    fn code(self) -> Style {
        match self {
            Self::Plain => Style::default(),
            Self::Mono => Style::default().add_modifier(Modifier::REVERSED),
            Self::Dark => Style::default().bg(Color::Rgb(38, 46, 43)),
            Self::Light => Style::default().bg(Color::Rgb(228, 232, 230)),
        }
    }

    fn plain(self) -> bool {
        self == Self::Plain
    }
}

pub fn draw(f: &mut Frame, app: &mut App, t: Theme) {
    if app.hidden {
        return hidden(f, app, t);
    }
    let area = f.area();
    let (rows, _) = input_rows(app, area.width.saturating_sub(3) as usize);
    let height = rows.len().clamp(1, MAX_INPUT) as u16 + if t.plain() { 0 } else { 2 };
    let [main, input, status] =
        Layout::vertical([Constraint::Min(3), Constraint::Length(height), Constraint::Length(1)])
            .areas(area);
    // A narrow terminal has no room for a list next to the messages.
    let wide = !t.plain() && area.width >= SIDEBAR + 30;
    let side_w = if wide { SIDEBAR } else { 0 };
    let [side, chat] =
        Layout::horizontal([Constraint::Length(side_w), Constraint::Min(20)]).areas(main);
    if wide {
        sidebar(f, app, t, side);
    }
    if let Some(code) = app.qr.clone() {
        qr(f, t, chat, &code);
    } else if app.sel == 0 {
        home(f, app, t, chat);
    } else {
        let files = app
            .current()
            .and_then(|r| app.files.get(&r.room_id))
            .filter(|_| app.show_files)
            .map_or(0, |l| l.len().clamp(1, 8) as u16 + 2);
        let [msgs, panel] =
            Layout::vertical([Constraint::Min(3), Constraint::Length(files)]).areas(chat);
        room(f, app, t, msgs);
        if files > 0 {
            file_panel(f, app, t, panel);
        }
    }
    input_box(f, app, t, input);
    status_bar(f, app, t, status);
}

/// Which room a click in the sidebar means.
pub fn room_at(column: u16, row: u16, area: Rect) -> Option<usize> {
    let wide = area.width >= SIDEBAR + 30;
    (wide && column < SIDEBAR && row >= 1 && row < area.height.saturating_sub(4))
        .then(|| usize::from(row) - 1)
}

fn hidden(f: &mut Frame, app: &App, t: Theme) {
    let mut lines = vec![
        Line::styled("commx is hidden", t.accent().bold()),
        Line::raw(""),
        Line::raw(format!("PIN: {}", "•".repeat(app.input.text().chars().count()))),
        Line::raw(""),
        Line::styled("rooms stay connected · Ctrl-X twice destroys them all", t.dim()),
    ];
    if let Some(n) = app.notice.as_ref().filter(|n| n.error) {
        lines.push(Line::styled(n.text.clone(), t.danger()));
    }
    let area = f.area();
    let y = area.height.saturating_sub(lines.len() as u16) / 2;
    let area = Rect { y: area.y + y, height: area.height - y, ..area };
    f.render_widget(Paragraph::new(lines).alignment(Alignment::Center), area);
}

fn panel(title: impl Into<Line<'static>>, t: Theme, focused: bool) -> Block<'static> {
    let borders = if t.plain() { Borders::NONE } else { Borders::ALL };
    Block::default()
        .borders(borders)
        .border_type(BorderType::Rounded)
        .border_style(if focused { t.accent() } else { t.dim() })
        .title(title)
}

fn sidebar(f: &mut Frame, app: &App, t: Theme, area: Rect) {
    let mut items = vec![ListItem::new(" ~ home")];
    for (i, r) in app.rooms.iter().enumerate() {
        let glyph = if r.is_dm { "@" } else { "#" };
        let mode = match r.kill_mode {
            KillMode::AnyMember => Span::styled(" ☢", t.danger()),
            KillMode::HostOnly => Span::styled(" ◆", t.dim()),
        };
        let mut row = vec![
            Span::styled(if i < 9 { format!("{}", i + 1) } else { " ".into() }, t.dim()),
            Span::raw(format!("{glyph} {}", r.name)),
            mode,
        ];
        if r.is_host {
            row.push(Span::styled(" host", t.dim()));
        }
        if r.locked {
            row.push(Span::styled(" 🔒", t.dim()));
        }
        if app.calls.contains_key(&r.room_id) {
            row.push(Span::styled(" 📞", t.accent()));
        }
        if let Some(u) = app.unread.get(&r.room_id) {
            let style = if u.mention { t.chip() } else { t.accent().bold() };
            row.push(Span::raw(" "));
            row.push(Span::styled(format!("{}", u.count), style));
        }
        items.push(ListItem::new(Line::from(row)));
    }
    let list = List::new(items).block(panel(" commx ", t, false)).highlight_style(t.chip());
    let mut state = ListState::default().with_selected(Some(app.sel));
    f.render_stateful_widget(list, area, &mut state);
}

fn is_invite(s: &str) -> bool {
    s.starts_with("cx1:") || s.starts_with("cx2:")
}

fn home(f: &mut Frame, app: &mut App, t: Theme, area: Rect) {
    let cols = inner(area, t).width as usize;
    let mut rows = Vec::new();
    for (text, err) in &app.home {
        let style = if *err {
            t.danger()
        } else if is_invite(text) {
            t.accent().bold()
        } else {
            Style::default()
        };
        rows.extend(wrap(vec![Span::styled(text.clone(), style)], cols, 4));
    }
    let guide = app.guide();
    if !guide.is_empty() {
        rows.push(Line::raw(""));
        rows.push(Line::styled("Getting started", t.accent().bold()));
        for (i, (done, step)) in guide.iter().enumerate() {
            let mark = if *done { "✓".to_string() } else { format!("{}.", i + 1) };
            let style = if *done { t.dim() } else { Style::default() };
            rows.extend(wrap(vec![Span::styled(format!("{mark:<3}{step}"), style)], cols, 4));
        }
    }
    bottom(f, app, rows, panel(" ~ home ", t, true), t, area);
}

fn room_title(app: &App, t: Theme) -> Option<Line<'static>> {
    let r = app.current()?;
    let mode = match r.kill_mode {
        KillMode::AnyMember => t.danger(),
        KillMode::HostOnly => t.dim(),
    };
    let mut spans = vec![
        Span::raw(format!(" {}{} ", if r.is_dm { "@" } else { "#" }, r.name)),
        Span::styled(format!("kill:{} {}s ", r.kill_mode.label(), r.grace_secs), mode),
    ];
    let mut dim = |s: String| spans.push(Span::styled(s, t.dim()));
    if let Some(s) = r.ttl_secs {
        dim(format!("· messages last {s}s "));
    }
    if r.announce_only {
        dim("· host writes only ".into());
    }
    if r.locked {
        dim("· locked ".into());
    }
    if let Some(p) = r.airtime_left {
        let wait = match r.send_wait_secs {
            Some(s) if s > 0 => format!(", next message in {s}s"),
            _ => String::new(),
        };
        dim(format!("· radio, {p}% airtime left{wait} "));
    }
    if let Some(what) = &app.find {
        dim(format!("· finding “{what}” (/find to stop) "));
    }
    dim(format!("· {} ", r.members.join(", ")));
    let Some(c) = app.calls.get(&r.room_id) else { return Some(Line::from(spans)) };
    spans.push(Span::styled("📞 ", t.accent().bold()));
    for (i, p) in c.participants.iter().enumerate() {
        let me = c.joined && *p == r.alias;
        let talking =
            if me { app.mic_open() && app.mic_level > 0.02 } else { app.speaking.contains(p) };
        if i > 0 {
            spans.push(Span::raw(", "));
        }
        spans.push(match talking {
            true => Span::styled(format!("● {p}"), t.chip()),
            false => Span::styled(p.clone(), t.accent()),
        });
    }
    let status = if c.joined && app.call_room().as_ref() != Some(&r.room_id) {
        " · in call, but not from this window (/call to talk here) ".into()
    } else if c.joined {
        let loss = app.quality.iter().map(|q| q.loss_pct).max().unwrap_or(0);
        let delay = app.quality.iter().map(|q| q.delay_ms).max().unwrap_or(0);
        format!(" · in call ({}, {loss}% lost, {delay} ms buffered) ", r.link)
    } else {
        " · /call to join ".into()
    };
    spans.push(Span::styled(status, t.dim()));
    Some(Line::from(spans))
}

fn room(f: &mut Frame, app: &mut App, t: Theme, area: Rect) {
    let (Some(title), Some(r)) = (room_title(app, t), app.current()) else { return };
    let inner = inner(area, t);
    let need = inner.height as usize + app.scroll + 1;
    // Decrypt only what can be on screen (each message takes a row or more);
    // it's dropped, and wiped, after drawing.
    let log = app.lines.get(&r.room_id);
    let lines: Vec<ChatLine> = match (&app.find, log) {
        (_, None) => Vec::new(),
        (None, Some(l)) => l.tail(need, 0),
        (Some(what), Some(l)) => {
            let what = what.to_lowercase();
            let mut hits: Vec<ChatLine> = l.all();
            hits.retain(|l| {
                l.text.to_lowercase().contains(&what) || l.from.to_lowercase().contains(&what)
            });
            hits
        }
    };
    let fresh_at = lines.len().checked_sub(app.fresh).filter(|_| app.fresh > 0);
    let mut rows = Vec::new();
    let mut before: Option<&ChatLine> = None;
    for (i, l) in lines.iter().enumerate() {
        let cols = inner.width as usize;
        if before.is_none_or(|b| day(b.ts_min) != day(l.ts_min)) && l.from != LOCAL {
            rows.push(rule(&day(l.ts_min), t.dim(), cols, t));
            before = None;
        }
        if fresh_at == Some(i) {
            rows.push(rule("new", t.accent(), cols, t));
            before = None;
        }
        let same = !t.plain()
            && before.is_some_and(|b| {
                b.from == l.from && !b.system && l.ts_min.abs_diff(b.ts_min) < GROUP_MIN
            });
        message(&mut rows, l, same, app.show_ids, t, cols);
        before = Some(l);
    }
    bottom(f, app, rows, panel(title, t, true), t, area);
}

fn rule(label: &str, style: Style, cols: usize, t: Theme) -> Line<'static> {
    if t.plain() {
        return Line::raw(format!("{label}:"));
    }
    let side = "─".repeat(cols.saturating_sub(label.chars().count() + 2) / 2);
    Line::styled(format!("{side} {label} {side}"), style)
}

fn message(
    rows: &mut Vec<Line<'static>>,
    l: &ChatLine,
    same: bool,
    ids: bool,
    t: Theme,
    cols: usize,
) {
    const INDENT: usize = 6;
    let ts = Span::styled(format!("{} ", hhmm(l.ts_min)), t.dim());
    if l.system {
        let (text, style) = match l.from == LOCAL {
            true if is_invite(&l.text) => (l.text.clone(), t.accent().bold()),
            true => (l.text.clone(), t.dim().italic()),
            false => (format!("* {}", l.text), t.system()),
        };
        rows.extend(wrap(vec![ts, Span::styled(text, style)], cols, INDENT));
        return;
    }
    if let Some(q) = &l.reply {
        let bar = if t.plain() { "answering " } else { "┃ " };
        let quote = Span::styled(format!("{:INDENT$}{bar}{q}", ""), t.dim());
        // One row: it's only a reminder.
        rows.extend(wrap(vec![quote], cols, INDENT).into_iter().take(1));
    }
    let mut spans = vec![ts];
    if ids && l.id > 0 {
        spans.push(Span::styled(format!("#{} ", l.id), t.dim()));
    }
    if same {
        spans.push(Span::raw(" ".repeat(l.from.chars().map(width).sum::<usize>() + 1)));
    } else {
        let style = if l.mine { t.accent().bold() } else { t.name(&l.from) };
        let colon = if t.plain() { ":" } else { "" };
        spans.push(Span::styled(format!("{}{colon} ", l.from), style));
    }
    code_spans(&l.text, t, &mut spans);
    if l.edited {
        spans.push(Span::styled(" (edited)", t.dim()));
    }
    if let Some(s) = l.ttl_secs {
        let note = if t.plain() { format!(" (lasts {s}s)") } else { format!(" ⏱{s}s") };
        spans.push(Span::styled(note, t.dim()));
    }
    rows.extend(wrap(spans, cols, INDENT));
    if !l.reactions.is_empty() {
        let r = format!("{:INDENT$}{}", "", l.reactions.join("  "));
        rows.extend(wrap(vec![Span::raw(r)], cols, INDENT));
    }
}

/// Text with `code` and ```blocks``` set apart. An unpaired mark is just a
/// character.
fn code_spans(text: &str, t: Theme, out: &mut Vec<Span<'static>>) {
    let mut rest = text;
    while let Some(at) = rest.find('`') {
        let mark = if rest[at..].starts_with("```") { "```" } else { "`" };
        let body = &rest[at + mark.len()..];
        let Some(end) = body.find(mark).filter(|e| *e > 0) else {
            out.push(Span::raw(rest[..at + mark.len()].to_string()));
            rest = body;
            continue;
        };
        out.push(Span::raw(rest[..at].to_string()));
        out.push(Span::styled(body[..end].trim_matches('\n').to_string(), t.code()));
        rest = &body[end + mark.len()..];
    }
    out.push(Span::raw(rest.to_string()));
}

fn inner(area: Rect, t: Theme) -> Rect {
    panel("", t, false).inner(area)
}

/// Show the last rows that fit, `app.scroll` rows up from the end.
fn bottom(
    f: &mut Frame,
    app: &mut App,
    rows: Vec<Line<'static>>,
    block: Block<'static>,
    t: Theme,
    area: Rect,
) {
    // In plain mode there's no frame, but the title still takes a row.
    let height = block.inner(area).height as usize;
    let _ = t;
    app.page = height;
    app.scroll = app.scroll.min(rows.len().saturating_sub(height));
    let end = rows.len() - app.scroll;
    let start = end.saturating_sub(height);
    let shown = rows[start..end].to_vec();
    f.render_widget(Paragraph::new(shown).block(block), area);
}

fn file_panel(f: &mut Frame, app: &App, t: Theme, area: Rect) {
    let Some(r) = app.current() else { return };
    let list = app.files.get(&r.room_id).map(Vec::as_slice).unwrap_or_default();
    let mut rows: Vec<Line> = Vec::new();
    for x in list.iter().rev().take(8).rev() {
        let mut s =
            format!("#{} {} · {} · {} · {}", x.no, x.name, human_size(x.size), x.from, x.state);
        let speed = app.speed(&r.room_id, x.no);
        if speed > 0 && x.state.ends_with('%') {
            s.push_str(&format!(" · {}/s", human_size(speed)));
        }
        rows.push(Line::raw(s));
    }
    if rows.is_empty() {
        rows.push(Line::styled("nothing shared yet: /send <path>", t.dim()));
    }
    let title = " files · /save N · /cancel N · /files to close ";
    f.render_widget(Paragraph::new(rows).block(panel(title, t, false)), area);
}

fn qr(f: &mut Frame, t: Theme, area: Rect, code: &str) {
    let block = panel(" invite · Esc to close ", t, true);
    let room = block.inner(area);
    let rows = match qr_rows(code) {
        Some(r) if r[0].chars().count() <= room.width.into() && r.len() <= room.height.into() => r
            .into_iter()
            // Always black on white, whatever the theme: cameras need it.
            .map(|r| Line::styled(r, Style::default().fg(Color::Black).bg(Color::White)))
            .collect(),
        Some(r) => vec![Line::raw(format!(
            "The QR code needs {} columns and {} rows here; there are {} and {}. Make the window \
             bigger or the font smaller.",
            r[0].chars().count(),
            r.len(),
            room.width,
            room.height
        ))],
        None => vec![Line::raw("this invite doesn't fit in a QR code")],
    };
    let p = Paragraph::new(rows).block(block).wrap(ratatui::widgets::Wrap { trim: true });
    f.render_widget(p, area);
}

/// Two modules per character cell, with the quiet zone the standard asks for.
fn qr_rows(code: &str) -> Option<Vec<String>> {
    const QUIET: usize = 4;
    // As a link, so a phone's camera app offers to open commx.
    let link = format!("commx:{code}");
    let q = qrcode::QrCode::with_error_correction_level(link, qrcode::EcLevel::L).ok()?;
    let (n, cells) = (q.width(), q.to_colors());
    let dark = |x: usize, y: usize| {
        let (x, y) = (x.wrapping_sub(QUIET), y.wrapping_sub(QUIET));
        x < n && y < n && cells[y * n + x] == qrcode::Color::Dark
    };
    let side = n + 2 * QUIET;
    let row = |y| {
        (0..side)
            .map(|x| match (dark(x, y), dark(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            })
            .collect()
    };
    Some((0..side).step_by(2).map(row).collect())
}

/// The typed text in rows of `cols`, and the cursor's (column, row).
fn input_rows(app: &App, cols: usize) -> (Vec<String>, (usize, usize)) {
    let cols = cols.max(2);
    let masked = app.secret.is_some();
    let (mut rows, mut used, mut cursor) = (vec![String::new()], 0, None);
    for (i, c) in app.input.text().char_indices() {
        let c = if masked { '•' } else { c };
        if used + width(c) > cols && c != '\n' {
            rows.push(String::new());
            used = 0;
        }
        if i == app.input.cursor() {
            cursor = Some((used, rows.len() - 1));
        }
        if c == '\n' {
            rows.push(String::new());
            used = 0;
        } else {
            used += width(c);
            rows.last_mut().expect("never empty").push(if c == '\t' { ' ' } else { c });
        }
    }
    let at = cursor.unwrap_or((used, rows.len() - 1));
    (rows, at)
}

fn input_box(f: &mut Frame, app: &App, t: Theme, area: Rect) {
    let title = match &app.secret {
        Some(Secret::Unlock) => " passphrase to unlock (hidden) ".to_string(),
        Some(Secret::NewAlias(n)) => format!(" passphrase for '{n}' (8+ chars, hidden) "),
        Some(Secret::InvitePassword(_)) => {
            " password for the reusable invite (8+ chars, hidden) ".into()
        }
        Some(Secret::JoinPassword(_)) => " invite password (hidden) ".into(),
        Some(Secret::AliasDelete(n)) => {
            format!(" passphrase of '{n}' to delete it for good; empty: only unload it ")
        }
        Some(Secret::AliasOld(n)) => format!(" current passphrase of '{n}' (hidden) "),
        Some(Secret::AliasNew { name, .. }) => format!(" new passphrase for '{name}' (hidden) "),
        Some(Secret::NewPin) => " choose a PIN that uncovers the screen (hidden) ".into(),
        None => match app.current() {
            Some(r) => format!(" message {}{} ", if r.is_dm { "@" } else { "#" }, r.name),
            None => " command ".into(),
        },
    };
    let block = if t.plain() { Block::default() } else { panel(title, t, true) };
    let room = block.inner(area);
    let (rows, (x, y)) = input_rows(app, area.width.saturating_sub(3) as usize);
    let height = (room.height as usize).max(1);
    let first = (y + 1).saturating_sub(height);
    let shown: Vec<Line> = rows.into_iter().skip(first).take(height).map(Line::raw).collect();
    f.render_widget(Paragraph::new(shown).block(block), area);
    f.set_cursor_position((room.x + x as u16, room.y + (y - first) as u16));
}

fn status_bar(f: &mut Frame, app: &App, t: Theme, area: Rect) {
    // What just happened comes first: a long address mustn't push it out.
    let mut spans = vec![Span::styled(
        format!(" {} ", app.status.alias.as_deref().unwrap_or("locked")),
        t.chip(),
    )];
    if let Some(n) = &app.notice {
        let style = if n.error { t.danger() } else { t.accent() };
        spans.push(Span::styled(format!(" {} ·", n.text), style));
    }
    if app.call_room().is_some() || app.echo {
        // dBFS → 0..8 bars
        let db = 20.0 * app.mic_level.max(1e-6).log10();
        let bars = (((db + 50.0) / 6.0).clamp(0.0, 8.0)) as usize;
        let meter: String = "▮".repeat(bars) + &"▯".repeat(8 - bars);
        let (state, style) = match (app.muted, app.ptt, app.talking) {
            (true, ..) => ("muted", t.danger()),
            (false, true, true) => ("ptt: talking", t.accent()),
            (false, true, false) => ("ptt", t.dim()),
            (false, false, _) => ("open mic", t.accent()),
        };
        if !t.plain() {
            let style = if app.mic_open() { t.accent() } else { t.dim() };
            spans.push(Span::styled(format!(" 🎙 {meter}"), style));
        }
        spans.push(Span::styled(format!(" {state} ·"), style));
        if app.echo {
            spans.push(Span::styled(" echo test ·", t.system()));
        }
    }
    let s = &app.status;
    let fp = s.fingerprint.as_deref().unwrap_or("-");
    spans.push(Span::styled(format!(" {fp} · {} · {}", s.listen, s.power), t.dim()));
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use commx_core::ipc::IpcEvent;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn app_with(texts: &[&str]) -> App {
        let mut app = App::new();
        app.on_event(
            serde_json::from_value(serde_json::json!({
                "ev": "status", "alias": "me", "fingerprint": "f", "listen": "l", "power": "p",
                "rooms": [{
                    "room_id": "a", "name": "lounge", "kill_mode": "HostOnly", "grace_secs": 15,
                    "is_dm": false, "is_host": true, "alias": "me", "host_fp": "x",
                    "members": ["me", "bob"],
                }],
            }))
            .unwrap(),
        );
        app.select(1);
        for (i, t) in texts.iter().enumerate() {
            let mut line = ChatLine::new("bob", *t);
            line.id = i as u64 + 1;
            app.on_event(IpcEvent::Line { room_id: "a".into(), line });
        }
        app
    }

    fn screen(app: &mut App, t: Theme, w: u16, h: u16) -> String {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| draw(f, app, t)).unwrap();
        let b = term.backend().buffer().clone();
        let row = |y| (0..w).map(|x| b[(x, y)].symbol()).collect::<String>() + "\n";
        (0..h).map(row).collect()
    }

    #[test]
    fn the_newest_message_is_always_visible() {
        let long = "somewhat longer words wrapping unpredictably everywhere ".repeat(6);
        for w in 58..90 {
            for h in [10, 14, 20] {
                let mut app = app_with(&[&long, &long, &long, "NEWEST"]);
                assert!(screen(&mut app, Theme::Dark, w, h).contains("NEWEST"), "{w}x{h}");
                // A message taller than the pane shows its end.
                let huge = long.repeat(20) + "THE-END";
                let mut app = app_with(&[&huge]);
                assert!(screen(&mut app, Theme::Dark, w, h).contains("THE-END"), "{w}x{h}");
            }
        }
    }

    #[test]
    fn scrolling_stops_at_the_top() {
        let texts: Vec<String> = (0..60).map(|i| format!("line-{i:02}")).collect();
        let mut app = app_with(&texts.iter().map(String::as_str).collect::<Vec<_>>());
        app.scroll = 100_000;
        assert!(screen(&mut app, Theme::Dark, 80, 20).contains("line-00"));
        assert!(app.scroll < 60, "clamped to {}", app.scroll);
        app.scroll = 0;
        let s = screen(&mut app, Theme::Dark, 80, 20);
        assert!(s.contains("line-59") && !s.contains("line-00"));
    }

    #[test]
    fn a_hidden_screen_shows_nothing_of_the_room() {
        let mut app = app_with(&["secret"]);
        app.hidden = true;
        app.input.set("1234".into());
        let s = screen(&mut app, Theme::Dark, 80, 20);
        for word in ["secret", "lounge", "bob", "1234"] {
            assert!(!s.contains(word), "{word}");
        }
    }

    #[test]
    fn every_theme_and_size_draws() {
        let mut app = app_with(&["hi `code` and ```a\nblock```", "你好 👩‍💻", "`"]);
        app.on_event(IpcEvent::Files { room_id: "a".into(), list: Vec::new() });
        app.show_files = true;
        app.show_ids = true;
        app.input.set("line one\nline two 你好".into());
        for t in [Theme::Dark, Theme::Light, Theme::Mono, Theme::Plain] {
            for (w, h) in [(80, 24), (30, 8), (21, 5), (5, 3), (1, 1)] {
                for sel in [0, 1] {
                    app.sel = sel;
                    screen(&mut app, t, w, h);
                }
            }
        }
        app.sel = 1;
        let s = screen(&mut app, Theme::Plain, 80, 24);
        assert!(s.contains("bob: hi") && !s.contains('│') && !s.contains('╭'), "{s}");
    }

    #[test]
    fn the_cursor_follows_wide_characters() {
        let mut app = app_with(&[]);
        app.input.set("你好👍a".into());
        assert_eq!(input_rows(&app, 40).1, (7, 0));
        assert_eq!(input_rows(&app, 4).0, ["你好", "👍a"]);
        app.input.left();
        assert_eq!(input_rows(&app, 40).1, (6, 0));
        app.input.set("one\ntwo".into());
        assert_eq!(input_rows(&app, 40).1, (3, 1));
    }

    #[test]
    fn qr_codes_hold_a_long_invite() {
        let code = format!("cx1:{}", "aB3_-".repeat(70));
        let rows = qr_rows(&code).unwrap();
        let wide = rows[0].chars().count();
        assert!(rows.iter().all(|r| r.chars().count() == wide));
        assert_eq!(rows.len(), wide.div_ceil(2));
        assert!(rows[0].trim().is_empty() && rows[2].starts_with("    █▀▀▀▀▀█"));
    }
}
