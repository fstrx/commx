//! Sanitizing strings that came from other people.

/// Invisible / direction-changing characters that enable spoofing
/// (e.g. U+202E flips text so "gnp.exe" reads as "exe.png").
fn is_format(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{180B}'..='\u{180F}'
        // Letters and symbols that draw nothing.
        | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}' | '\u{2800}' | '\u{3164}' | '\u{FFA0}'
        | '\u{2028}' | '\u{2029}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}'
        | '\u{FEFF}'
        | '\u{FFF9}'..='\u{FFFB}'
        | '\u{1D173}'..='\u{1D17A}'
        // Tag characters: an invisible copy of ASCII.
        | '\u{E0000}'..='\u{E0FFF}')
}

/// Replace control and formatting characters so remote text can't inject
/// terminal escape sequences or reorder what's displayed.
pub fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() || is_format(c) { '\u{FFFD}' } else { c }).collect()
}

/// `clean`, for message text: line breaks survive (at most one blank line in
/// a row, so a message can't be a screenful of nothing) and tabs become
/// spaces. U+200D stays between emoji, where it joins them into one.
pub fn clean_text(s: &str) -> String {
    let s = s.replace("\r\n", "\n");
    let mut out = String::with_capacity(s.len());
    let mut breaks = 0;
    let mut chars = s.trim_end().chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\n' {
            breaks += 1;
            if breaks <= 2 {
                out.push(c);
            }
            continue;
        }
        breaks = 0;
        let joins = c == '\u{200D}'
            && out.chars().next_back().is_some_and(is_emoji_part)
            && chars.peek().is_some_and(|n| is_emoji_part(*n));
        match c {
            '\t' => out.push_str("    "),
            _ if joins => out.push(c),
            c if c.is_control() || is_format(c) => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}

fn is_emoji_part(c: char) -> bool {
    matches!(c, '\u{FE0F}' | '\u{2600}'..='\u{27BF}' | '\u{2B00}'..='\u{2BFF}' | '\u{1F000}'..='\u{1FAFF}')
}

/// Longest file name kept from a peer (characters).
pub const MAX_FILE_NAME: usize = 128;
/// ...and in bytes: most filesystems stop at 255, and a browser or the user
/// may still add " (1)" or an extension.
pub const MAX_FILE_NAME_BYTES: usize = 200;

/// Cut to a byte length without splitting a character, keeping a short
/// extension: `very long….pdf` must stay a PDF.
fn cut_name(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let ext = match s.rfind('.') {
        Some(i) if i > 0 && s.len() - i <= 16 => &s[i..],
        _ => "",
    };
    let mut end = max - ext.len();
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{ext}", &s[..end])
}

/// Reduce a peer-supplied file name to one harmless path component.
///
/// The name comes from another room member and ends up in `dir.join(name)`
/// on export, so it must never be able to reach outside `dir`. Separators of
/// *every* platform are treated as such (a Windows peer's `..\x` must be as
/// dead on macOS as on Windows), only the last component survives, and names
/// that are special to some filesystem are defused.
pub fn safe_file_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    let mut s: String = clean(last)
        .chars()
        .map(|c| if matches!(c, ':' | '\0' | '<' | '>' | '"' | '|' | '?' | '*') { '_' } else { c })
        .collect();
    // Windows silently drops trailing dots/spaces, which can turn names into
    // other names; leading dots make hidden/dot files (".zshenv").
    s = s.trim().trim_end_matches(['.', ' ']).to_string();
    if s.starts_with('.') {
        s = format!("_{}", s.trim_start_matches('.'));
    }
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        s = format!("_{s}");
    }
    let s: String = if s.chars().count() > MAX_FILE_NAME {
        let bytes = s.char_indices().nth(MAX_FILE_NAME).map_or(s.len(), |(i, _)| i);
        cut_name(&s, bytes.min(MAX_FILE_NAME_BYTES))
    } else {
        cut_name(&s, MAX_FILE_NAME_BYTES)
    };
    if s.is_empty() || s == "_" {
        "file".into()
    } else {
        s
    }
}

/// Names (aliases, rooms) must already be clean, non-empty and bounded.
pub fn valid_name(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.len() <= max && s == s.trim() && clean(s) == s
}

/// Longest alias, in bytes.
pub const MAX_ALIAS: usize = 32;

/// `90` → `1m30s`.
pub fn human_secs(n: u64) -> String {
    let parts = [(n / 86400, "d"), (n / 3600 % 24, "h"), (n / 60 % 60, "m"), (n % 60, "s")];
    let s: String = parts.iter().filter(|(n, _)| *n > 0).map(|(n, u)| format!("{n}{u}")).collect();
    if s.is_empty() {
        "0s".into()
    } else {
        s
    }
}

/// May this be a person's name in a room? Stricter than `valid_name`: people
/// tell each other apart by it, so only letters, digits and `_ - . +`.
/// (`is_alphanumeric` alone lets through letters that draw nothing; `clean`
/// catches those.)
pub fn valid_alias(s: &str) -> bool {
    valid_name(s, MAX_ALIAS)
        && s.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '+'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_escapes_and_bidi() {
        assert_eq!(clean("hi\x1b[2J"), "hi\u{FFFD}[2J");
        assert_eq!(clean("a\u{202E}b"), "a\u{FFFD}b");
        assert_eq!(clean("normal text ✓"), "normal text ✓");
        assert!(valid_name("ghost", 32));
        assert!(!valid_name("gh\u{200B}ost", 32));
        assert!(!valid_name(" ghost", 32));
        assert!(!valid_name("", 32));
    }

    #[test]
    fn aliases_have_no_room_for_invisible_characters() {
        for ok in ["alice", "Bob_2", "zoë", "李雷", "a-b.c+d", "мария"] {
            assert!(valid_alias(ok), "{ok:?}");
        }
        for c in [
            '\u{3164}',
            '\u{2800}',
            '\u{034F}',
            '\u{E0061}',
            '\u{00A0}',
            '\u{115F}',
            '\u{FFA0}',
            '\u{180B}',
            '\u{2028}',
            '\u{17B4}',
            '\u{200D}',
            '\u{FE0F}',
            ' ',
            '#',
            '@',
            '*',
            '~',
        ] {
            assert!(!valid_alias(&format!("ali{c}ce")), "{c:?} accepted");
        }
        assert!(!valid_alias(""));
        assert!(!valid_alias(&"a".repeat(33)));
    }

    #[test]
    fn message_text_keeps_lines_but_not_tricks() {
        assert_eq!(clean_text("a\nb\r\nc"), "a\nb\nc");
        assert_eq!(clean_text("a\n\n\n\n\nb\n\n"), "a\n\nb");
        assert_eq!(clean_text("\tx"), "    x");
        assert_eq!(clean_text("a\x1b[2Jb\rc\u{202E}"), "a\u{FFFD}[2Jb\u{FFFD}c\u{FFFD}");
        // A joined emoji survives; a joiner between letters doesn't.
        assert_eq!(clean_text("👩\u{200D}💻"), "👩\u{200D}💻");
        assert_eq!(clean_text("a\u{200D}b"), "a\u{FFFD}b");
    }

    #[test]
    fn long_names_fit_the_disk_and_keep_their_extension() {
        let jp = "議".repeat(120) + ".pdf";
        let out = safe_file_name(&jp);
        assert!(out.len() <= MAX_FILE_NAME_BYTES, "{}", out.len());
        assert!(out.ends_with(".pdf"));
        assert!(safe_file_name(&("b".repeat(500) + ".txt")).ends_with("b.txt"));
    }

    #[test]
    fn file_names_cannot_escape_or_trick_the_filesystem() {
        for (evil, want) in [
            ("../Library/LaunchAgents/com.apple.update.plist", "com.apple.update.plist"),
            (
                "..\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\x.bat",
                "x.bat",
            ),
            ("/etc/passwd", "passwd"),
            ("C:\\Windows\\evil.dll", "evil.dll"),
            ("C:evil.dll", "C_evil.dll"),
            ("../.ssh/authorized_keys", "authorized_keys"),
            (".zshenv", "_zshenv"),
            ("..", "file"),
            (".", "file"),
            ("", "file"),
            ("a/b/", "file"),
            ("CON", "_CON"),
            ("com1.txt", "_com1.txt"),
            ("report.pdf. . ", "report.pdf"),
            ("invoice.pdf\u{202E}fdp.exe", "invoice.pdf\u{FFFD}fdp.exe"),
            ("ok name (1).txt", "ok name (1).txt"),
        ] {
            assert_eq!(safe_file_name(evil), want, "{evil:?}");
        }
        let long = "a".repeat(500) + "/../x";
        assert_eq!(safe_file_name(&long), "x");
        assert_eq!(safe_file_name(&"b".repeat(500)).chars().count(), MAX_FILE_NAME);
        // Whatever goes in, the result is exactly one normal path component.
        for evil in ["../../x", "/abs", "\\\\server\\share\\f", "x/..", "./.", "~/.bashrc"] {
            let out = safe_file_name(evil);
            let comps: Vec<_> = std::path::Path::new(&out).components().collect();
            assert!(
                matches!(comps.as_slice(), [std::path::Component::Normal(_)]),
                "{evil:?} -> {out:?}"
            );
        }
    }
}
