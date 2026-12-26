//! Squeezes short chat messages for the radio. General compressors need more
//! text than one message has; this one brings its dictionary along: common
//! English pieces, each sent as one byte. Text in other languages passes
//! through at almost no cost, or uncompressed when that's shorter.

/// Codes 1.. stand for these. The order is part of the protocol.
const PIECES: &[&str] = &[
    " ", "e", "t", "a", "o", "i", "n", "s", "r", "h", "l", "d", "u", "c", "m", "f", "w", "g", "y",
    "p", "b", "v", "k", ".", ",", "?", "!", "'", "\n", "-", ":", "0", "1", "2", "3", "4", "5", "6",
    "7", "8", "9", "I", "T", "A", "W", "S", "H", "N", "O", "e ", "s ", "t ", "d ", "y ", "n ",
    "r ", "o ", "a ", "l ", "f ", "g ", "m ", "h ", "k ", ". ", ", ", "? ", "! ", " t", " a", " s",
    " w", " i", " o", " b", " c", " m", " f", " h", " d", " p", " l", " n", " r", " g", "th", "he",
    "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or", "te", "of", "ed", "is", "it",
    "al", "ar", "st", "to", "nt", "ng", "se", "ha", "as", "ou", "io", "le", "ve", "co", "me", "de",
    "hi", "ri", "ro", "ic", "ne", "ea", "ra", "ce", "li", "ch", "ll", "be", "ma", "si", "om", "ur",
    "ee", "oo", "wh", "wi", "wa", "ow", "ot", "us", "ut", "ho", "no", "so", "do", "go", "my", "we",
    "up", "ck", "ay", "ly", "un", "ho", "the", "ing", "and", "you", "ion", "ent", "for", "hat",
    "tha", "her", "are", "all", "not", "was", "our", "ear", "ill", "out", "ght", "ere", "one",
    "ith", "can", "n't", "'s ", "'m ", "'re ", "'ll ", "the ", " the ", "and ", " and ", "ing ",
    " to ", " in ", " is ", " of ", " on ", " at ", " it ", " me ", " we ", " a ", " you ", "you ",
    "I'm ", "I ", " for ", " are ", " have ", " that ", " this ", " with ", " not ", " be ",
    " what ", " when ", " where ", "here", "there", "that ", "meet", "need", "help", "come",
    "wait", "okay", "yes", "good", "going", "back", "now", "time", "minute", "hour", "north",
    "south", "east", "west", "water", "battery", "camp", "road", "safe", "home", "tomorrow",
    "today", "radio", "copy", "ok",
];

/// Marks a compressed body: never the first byte of UTF-8 text.
const MARK: u8 = 0xFF;
/// The next byte is itself.
const ONE: u8 = 254;
/// A length byte, then that many bytes as they are.
const RUN: u8 = 255;

/// The shortest form of `text`. Holds no zero bytes, which padding uses.
pub fn pack(text: &str) -> Vec<u8> {
    let src = text.as_bytes();
    // best[i]: fewest bytes for src[i..], and the first step on the way.
    let mut best: Vec<(usize, Step)> = vec![(0, Step::Run(0)); src.len() + 1];
    for i in (0..src.len()).rev() {
        let mut b = (best[i + 1].0 + 2, Step::Run(1));
        for (code, p) in PIECES.iter().enumerate() {
            if src[i..].starts_with(p.as_bytes()) && best[i + p.len()].0 + 1 < b.0 {
                b = (best[i + p.len()].0 + 1, Step::Piece(code));
            }
        }
        for n in 2..=(src.len() - i).min(255) {
            if best[i + n].0 + 2 + n < b.0 {
                b = (best[i + n].0 + 2 + n, Step::Run(n));
            }
        }
        best[i] = b;
    }
    if best[0].0 + 1 >= src.len() {
        return src.to_vec();
    }
    let mut out = vec![MARK];
    let mut i = 0;
    while i < src.len() {
        match best[i].1 {
            Step::Piece(code) => {
                out.push(code as u8 + 1);
                i += PIECES[code].len();
            }
            Step::Run(n) => {
                if n == 1 {
                    out.push(ONE);
                } else {
                    out.extend_from_slice(&[RUN, n as u8]);
                }
                out.extend_from_slice(&src[i..i + n]);
                i += n;
            }
        }
    }
    out
}

#[derive(Clone, Copy)]
enum Step {
    Piece(usize),
    Run(usize),
}

/// Undo [`pack`]. `None` if it isn't something `pack` could have made. The
/// result is at most a few times longer than the packet it came in.
pub fn unpack(body: &[u8]) -> Option<String> {
    let Some((&MARK, mut rest)) = body.split_first() else {
        return String::from_utf8(body.to_vec()).ok();
    };
    let mut out = Vec::new();
    while let Some((&code, tail)) = rest.split_first() {
        rest = match code {
            ONE => {
                out.push(*tail.first()?);
                &tail[1..]
            }
            RUN => {
                let (&n, tail) = tail.split_first()?;
                out.extend_from_slice(tail.get(..n as usize)?);
                &tail[n as usize..]
            }
            c => {
                out.extend_from_slice(PIECES.get((c as usize).checked_sub(1)?)?.as_bytes());
                tail
            }
        };
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_never_grows() {
        assert!(PIECES.len() < ONE as usize);
        for s in [
            "a",
            "are you there? meet at the north road in 20 minutes",
            "Ça va? 你好 👍🏽 naïve café",
            "ALL CAPS AND $YMB@LS #42",
            "line one\nline two\n",
            &"ж".repeat(67),
            &"x".repeat(134),
        ] {
            let p = pack(s);
            assert!(p.len() <= s.len(), "{s}");
            assert!(!p.contains(&0));
            assert_eq!(unpack(&p).as_deref(), Some(s));
        }
    }

    #[test]
    fn ordinary_english_shrinks_a_lot() {
        let s = "we are going to wait at the water until you come back, then head home together";
        let p = pack(s);
        assert!(p.len() * 10 < s.len() * 6, "{} of {}", p.len(), s.len());
    }

    #[test]
    fn garbage_is_refused_not_fatal() {
        for bad in [
            &[MARK, 0][..],
            &[MARK, ONE],
            &[MARK, RUN],
            &[MARK, RUN, 9, 1],
            &[MARK, 253],
            &[0x80],
            &[MARK, ONE, 0x80],
        ] {
            assert_eq!(unpack(bad), None, "{bad:?}");
        }
        for seed in 0..5000u32 {
            let h = blake3::hash(&seed.to_be_bytes());
            let mut b = h.as_bytes()[..(seed % 32) as usize].to_vec();
            b.insert(0, MARK);
            if let Some(s) = unpack(&b) {
                assert!(s.len() < 32 * 10);
            }
        }
    }
}
