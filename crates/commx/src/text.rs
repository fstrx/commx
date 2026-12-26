//! Fitting text into a pane: widths, wrapping, and local dates.

use ratatui::style::Style;
use ratatui::text::{Line, Span};

/// Columns a character takes.
pub fn width(c: char) -> usize {
    let mut b = [0; 4];
    Span::raw(&*c.encode_utf8(&mut b)).width()
}

/// Wrap at spaces (or inside words that don't fit), and at line breaks. Rows
/// after the first start with `indent` spaces. What this returns is exactly
/// what's drawn, so counting rows is counting lines.
pub fn wrap(spans: Vec<Span<'static>>, cols: usize, indent: usize) -> Vec<Line<'static>> {
    let cols = cols.max(4);
    let indent = indent.min(cols / 2);
    let mut chars: Vec<(char, Style, usize)> = Vec::new();
    for s in &spans {
        for c in s.content.chars() {
            let mut w = width(c);
            // An emoji selector makes a narrow character wide.
            if c == '\u{FE0F}' && chars.last().is_some_and(|(_, _, w)| *w == 1) {
                w = 1;
            }
            chars.push((c, s.style, w));
        }
    }
    let mut rows = Vec::new();
    let mut start = 0;
    loop {
        let pad = if rows.is_empty() { 0 } else { indent };
        let (mut used, mut i, mut space) = (pad, start, None);
        while i < chars.len() && chars[i].0 != '\n' && used + chars[i].2 <= cols {
            if chars[i].0 == ' ' {
                space = Some(i);
            }
            used += chars[i].2;
            i += 1;
        }
        // Full, and more to come on this line: break after the last space.
        let full = i < chars.len() && chars[i].0 != '\n';
        let (end, next) = match (full, space) {
            (true, _) if chars[i].0 == ' ' => (i, i + 1),
            (true, Some(s)) if s > start => (s, s + 1),
            (true, _) => (i.max(start + 1), i.max(start + 1)),
            (false, _) => (i, i + 1),
        };
        rows.push(row(&chars[start..end], pad));
        if next > chars.len() || (next == chars.len() && full) {
            return rows;
        }
        start = next;
    }
}

fn row(chars: &[(char, Style, usize)], pad: usize) -> Line<'static> {
    let mut spans: Vec<Span<'static>> = Vec::new();
    if pad > 0 {
        spans.push(Span::raw(" ".repeat(pad)));
    }
    for part in chars.chunk_by(|a, b| a.1 == b.1) {
        let s: String = part.iter().map(|(c, ..)| if *c == '\t' { ' ' } else { *c }).collect();
        spans.push(Span::styled(s, part[0].1));
    }
    Line::from(spans)
}

/// Local date and time of a unix minute. The number comes from other people:
/// anything is possible.
fn local(ts_min: u64) -> Option<libc::tm> {
    let t = libc::time_t::try_from(ts_min.checked_mul(60)?).ok()?;
    // SAFETY: tm is plain numbers (and a pointer the C library fills in), and
    // both calls only write to it.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    #[cfg(unix)]
    let ok = !unsafe { libc::localtime_r(&t, &mut tm) }.is_null();
    #[cfg(windows)]
    let ok = unsafe { libc::localtime_s(&mut tm, &t) } == 0;
    ok.then_some(tm)
}

pub fn hhmm(ts_min: u64) -> String {
    local(ts_min).map_or_else(|| "--:--".into(), |t| format!("{:02}:{:02}", t.tm_hour, t.tm_min))
}

/// Local `YYYY-MM-DD`.
pub fn day(ts_min: u64) -> String {
    local(ts_min).map_or_else(
        || "?".into(),
        |t| format!("{:04}-{:02}-{:02}", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday),
    )
}

pub fn base64(data: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = c.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len()));
        for i in 0..4 {
            let sextet = (n >> (18 - 6 * i)) as usize & 63;
            out.push(if i <= c.len() { ABC[sextet] as char } else { '=' });
        }
    }
    out
}

/// How well `want` matches `name`; higher is better.
pub fn fuzzy(name: &str, want: &str) -> Option<usize> {
    let (name, want) = (name.to_lowercase(), want.to_lowercase());
    if name == want {
        return Some(1000);
    }
    if name.starts_with(&want) {
        return Some(500);
    }
    if name.contains(&want) {
        return Some(100);
    }
    let mut it = name.chars();
    want.chars().all(|c| it.any(|n| n == c)).then_some(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(s: &str, cols: usize, indent: usize) -> Vec<String> {
        wrap(vec![Span::raw(s.to_string())], cols, indent)
            .iter()
            .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect())
            .collect()
    }

    #[test]
    fn wraps_at_words_and_breaks_long_ones() {
        assert_eq!(rows("aa bb cc", 5, 0), ["aa bb", "cc"]);
        assert_eq!(rows("aaaaaaaa b", 5, 0), ["aaaaa", "aaa b"]);
        assert_eq!(rows("aa bbbbbb", 6, 2), ["aa", "  bbbb", "  bb"]);
        assert_eq!(rows("a\n\nb", 9, 0), ["a", "", "b"]);
        assert_eq!(rows("", 9, 0), [""]);
        assert_eq!(rows("你好吗", 4, 0), ["你好", "吗"]);
        assert_eq!(rows("aaaa", 4, 0), ["aaaa"]);
        assert_eq!(rows("aaaa\n", 4, 0), ["aaaa", ""]);
    }

    #[test]
    fn no_row_is_wider_than_the_pane() {
        let nasty = "❤️❤️❤️ a👩‍💻b \u{301}\u{301} ｗｉｄｅ\ttab\n x  y   ".repeat(20);
        for cols in 4..40 {
            for indent in [0, 6, 100] {
                for l in wrap(vec![Span::raw(nasty.clone())], cols, indent) {
                    assert!(l.width() <= cols, "{} > {cols}", l.width());
                }
            }
        }
    }

    #[test]
    fn dates_survive_any_number() {
        for t in [0, u64::MAX, u64::MAX / 60, 1 << 40, commx_core::now_minute()] {
            assert_eq!(hhmm(t).len(), 5);
            day(t);
        }
    }

    #[test]
    fn base64_matches_the_rfc() {
        for (a, b) in
            [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg==")]
        {
            assert_eq!(base64(a.as_bytes()), b);
        }
    }

    #[test]
    fn fuzzy_prefers_closer_names() {
        assert!(fuzzy("lounge", "lo") > fuzzy("hello", "lo"));
        assert!(fuzzy("war room", "wrm").is_some());
        assert!(fuzzy("lounge", "zz").is_none());
    }
}
