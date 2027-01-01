//! Remove what a camera hides inside a photo (place, time, device, thumbnail)
//! before it's shared. The picture itself is copied byte for byte; nothing is
//! decoded or re-compressed.

use zeroize::Zeroizing;

/// Bigger photos aren't cleaned.
pub const MAX_PHOTO: u64 = 64 * 1024 * 1024;

/// Enough of a file's beginning to tell what it is.
pub const HEAD: usize = 16;

/// Is this a photo that [`strip`] may be able to clean? By its contents: the
/// name can say anything.
pub fn is_photo(head: &[u8]) -> bool {
    head.starts_with(&[0xFF, 0xD8, 0xFF])
        || head.starts_with(b"\x89PNG\r\n\x1a\n")
        || head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WEBP")
}

/// Can this file carry a place, a time or a camera? If it can, and [`strip`]
/// couldn't clean it, it's up to the person to send it anyway.
pub fn may_say_where(head: &[u8], name: &str) -> bool {
    // HEIC, AVIF, CR3, MP4, MOV and 3GP are all the same kind of container.
    let boxes = [b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip"];
    // They start with a length, which no text does.
    let container = head.first().is_some_and(|b| *b < 9)
        && head.get(4..8).is_some_and(|t| boxes.iter().any(|b| t == *b));
    // TIFF, and the raw formats made from it or like it.
    let raw: [&[u8]; 7] =
        [b"II*\0", b"MM\0*", b"II+\0", b"MM\0+", b"IIRO", b"IIU\0", b"FUJIFILMCCD-RAW"];
    let ext = name.rsplit_once('.').map_or("", |(_, e)| e).to_ascii_lowercase();
    let named = [
        "jpg", "jpeg", "jpe", "jfif", "png", "webp", "heic", "heif", "avif", "tif", "tiff", "dng",
        "cr2", "cr3", "nef", "arw", "orf", "rw2", "raf", "mp4", "mov", "m4v", "3gp",
    ];
    is_photo(head)
        || container
        || raw.iter().any(|r| head.starts_with(r))
        || named.contains(&ext.as_str())
}

/// Why a file wasn't sent.
pub fn refusal(name: &str) -> String {
    format!("'{name}' may say where and when it was made, and commx can't remove that")
}

/// The photo without its metadata, or `None` if this isn't a photo we know
/// or it's damaged (the caller then says so instead of guessing).
pub fn strip(b: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let out = if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
        jpeg(b)
    } else if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        png(b)
    } else if b.starts_with(b"RIFF") && b.get(8..12) == Some(b"WEBP") {
        webp(b)
    } else {
        None
    };
    out.map(Zeroizing::new)
}

fn jpeg(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(b.len());
    out.extend_from_slice(&b[..2]);
    let mut i = 2;
    loop {
        if *b.get(i)? != 0xFF {
            return None;
        }
        // Any number of FF may pad a marker.
        while *b.get(i + 1)? == 0xFF {
            i += 1;
        }
        let marker = b[i + 1];
        if marker == 0x00 || marker == 0xD8 {
            // Not segments, and other software would read on differently.
            return None;
        }
        if marker == 0xD9 {
            // End of image. What follows (a video, a second picture with its
            // own metadata) is dropped.
            out.extend_from_slice(&[0xFF, 0xD9]);
            return Some(out);
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            out.extend_from_slice(&[0xFF, marker]);
            i += 2;
            continue;
        }
        let len = u16::from_be_bytes([*b.get(i + 2)?, *b.get(i + 3)?]) as usize;
        if len < 2 {
            return None;
        }
        let seg = b.get(i..i + 2 + len)?;
        i += 2 + len;
        match marker {
            0xE1 => {
                // Which way up is the one thing worth keeping.
                if let Some(o) = orientation(&seg[4..]).filter(|o| (2..=8).contains(o)) {
                    out.extend_from_slice(&[0xFF, 0xE1, 0, 34]);
                    out.extend_from_slice(
                        b"Exif\0\0MM\0*\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0",
                    );
                    out.extend_from_slice(&[o, 0, 0, 0, 0, 0, 0]);
                }
            }
            // JFIF, colour profile and Adobe's colour transform change how the
            // picture looks. Other APPn and comments don't.
            0xE0 | 0xEE => out.extend_from_slice(seg),
            0xE2 if seg[4..].starts_with(b"ICC_PROFILE\0") => out.extend_from_slice(seg),
            0xE2..=0xEF | 0xFE => {}
            _ => out.extend_from_slice(seg),
        }
        if marker == 0xDA {
            // Picture data runs until a real marker (FF 00 is an escaped FF).
            let start = i;
            while *b.get(i)? != 0xFF || matches!(*b.get(i + 1)?, 0x00 | 0xD0..=0xD7) {
                i += 1;
            }
            out.extend_from_slice(&b[start..i]);
        }
    }
}

/// Orientation (tag 0x0112) from an Exif segment.
fn orientation(seg: &[u8]) -> Option<u8> {
    let t = seg.strip_prefix(b"Exif\0\0")?;
    let le = t.starts_with(b"II");
    let u16_at = |i: usize| {
        let x = [*t.get(i)?, *t.get(i.checked_add(1)?)?];
        Some(if le { u16::from_le_bytes(x) } else { u16::from_be_bytes(x) })
    };
    let ifd = {
        let x: [u8; 4] = t.get(4..8)?.try_into().ok()?;
        if le {
            u32::from_le_bytes(x)
        } else {
            u32::from_be_bytes(x)
        }
    } as usize;
    let n = u16_at(ifd)? as usize;
    (0..n)
        .find_map(|k| {
            let e = ifd.checked_add(2 + 12 * k)?;
            (u16_at(e)? == 0x0112).then(|| u16_at(e + 8)).flatten()
        })
        .and_then(|v| u8::try_from(v).ok())
}

fn png(b: &[u8]) -> Option<Vec<u8>> {
    const KEEP: [&[u8; 4]; 16] = [
        b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"cICP",
        b"sBIT", b"bKGD", b"pHYs", b"acTL", b"fcTL", b"fdAT",
    ];
    let mut out = b[..8].to_vec();
    let mut i = 8;
    loop {
        let len = u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?) as usize;
        let chunk = b.get(i..i.checked_add(len)?.checked_add(12)?)?;
        let kind: &[u8; 4] = chunk[4..8].try_into().ok()?;
        if KEEP.contains(&kind) {
            out.extend_from_slice(chunk);
        }
        if kind == b"IEND" {
            return Some(out);
        }
        i += chunk.len();
    }
}

fn webp(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = b[..12].to_vec();
    let end = 8usize.checked_add(u32::from_le_bytes(b[4..8].try_into().ok()?) as usize)?;
    let b = b.get(..end)?;
    let mut i = 12;
    while i < b.len() {
        let len = u32::from_le_bytes(b.get(i + 4..i + 8)?.try_into().ok()?) as usize;
        let chunk = b.get(i..i.checked_add(8 + len)?.checked_add(len & 1)?)?;
        i += chunk.len();
        match &chunk[..4] {
            b"EXIF" | b"XMP " => {}
            b"VP8X" if len >= 1 => {
                let at = out.len();
                out.extend_from_slice(chunk);
                // Clear "has EXIF" and "has XMP".
                out[at + 8] &= !0b0000_1100;
            }
            _ => out.extend_from_slice(chunk),
        }
    }
    let size = u32::try_from(out.len() - 8).ok()?;
    out[4..8].copy_from_slice(&size.to_le_bytes());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(marker: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![0xFF, marker];
        v.extend_from_slice(&(body.len() as u16 + 2).to_be_bytes());
        v.extend_from_slice(body);
        v
    }

    fn has(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn damaged_jpegs_are_refused_not_guessed_at() {
        for marker in [0x00, 0xD8] {
            let mut j = vec![0xFF, 0xD8];
            j.extend(seg(0xDA, b"scan"));
            j.extend_from_slice(b"\x12\xFF");
            j.extend(seg(marker, b"?"));
            j.extend_from_slice(&[0xFF, 0xD9]);
            assert!(strip(&j).is_none());
        }
    }

    #[test]
    fn jpeg_loses_everything_but_picture_and_orientation() {
        let mut exif = b"Exif\0\0II*\0\x08\0\0\0\x02\0".to_vec();
        exif.extend_from_slice(b"\x0f\x01\x02\0\x04\0\0\0CAM\0");
        exif.extend_from_slice(b"\x12\x01\x03\0\x01\0\0\0\x06\0\0\0");
        exif.extend_from_slice(b"GPSGPS");
        let mut j = vec![0xFF, 0xD8];
        j.extend(seg(0xE0, b"JFIF\0"));
        j.extend(seg(0xE1, &exif));
        j.extend(seg(0xE1, b"http://ns.adobe.com/xap/1.0/\0where"));
        j.extend(seg(0xED, b"Photoshop"));
        j.extend(seg(0xFE, b"comment"));
        j.extend(seg(0xDB, b"tables"));
        j.extend(seg(0xDA, b"scan"));
        j.extend_from_slice(&[1, 2, 0xFF, 0x00, 3, 0xFF, 0xD1, 4]);
        j.extend(seg(0xDA, b"scan2"));
        j.extend_from_slice(&[5, 6, 0xFF, 0xD9]);
        j.extend_from_slice(b"trailing video GPS");
        let out = strip(&j).unwrap();
        for gone in [&b"GPS"[..], b"CAM", b"where", b"Photoshop", b"comment", b"trailing"] {
            assert!(!has(&out, gone));
        }
        for kept in [&b"JFIF"[..], b"tables", b"scan2", &[1, 2, 0xFF, 0, 3, 0xFF, 0xD1, 4]] {
            assert!(has(&out, kept));
        }
        assert!(out.ends_with(&[5, 6, 0xFF, 0xD9]));
        // The rewritten Exif reads back as the same orientation, and is stable.
        let at = out.windows(4).position(|w| w == b"Exif").unwrap();
        assert_eq!(orientation(&out[at..]), Some(6));
        assert_eq!(strip(&out).unwrap(), out);
    }

    /// Found by fuzzing: too short to be right, but it can be read. The proper
    /// block we write instead is longer.
    #[test]
    fn a_stunted_exif_still_says_which_way_up() {
        let mut j = vec![0xFF, 0xD8];
        j.extend(seg(0xE1, b"Exif\0\0\xff\x5b\x01\x12\0\0\0\0\0\0\0\x05"));
        j.extend_from_slice(&[0xFF, 0xD9]);
        let out = strip(&j).unwrap();
        let at = out.windows(4).position(|w| w == b"Exif").unwrap();
        assert_eq!(orientation(&out[at..]), Some(5));
        assert!(out.len() > j.len() && out.len() <= 2 * j.len());
        assert_eq!(strip(&out).unwrap(), out);
    }

    #[test]
    fn png_and_webp_lose_text_and_exif() {
        let chunk =
            |k: &[u8], d: &[u8]| [&(d.len() as u32).to_be_bytes()[..], k, d, &[0; 4]].concat();
        let mut p = b"\x89PNG\r\n\x1a\n".to_vec();
        for (k, d) in
            [("IHDR", "h"), ("tEXt", "secret"), ("eXIf", "gps"), ("IDAT", "px"), ("IEND", "")]
        {
            p.extend(chunk(k.as_bytes(), d.as_bytes()));
        }
        p.extend_from_slice(b"after");
        let out = strip(&p).unwrap();
        assert!(
            has(&out, b"px") && !has(&out, b"secret") && !has(&out, b"gps") && !has(&out, b"after")
        );

        let riff = |k: &[u8], d: &[u8]| {
            let mut v = [k, &(d.len() as u32).to_le_bytes()[..], d].concat();
            if d.len() % 2 == 1 {
                v.push(0);
            }
            v
        };
        let body =
            [riff(b"VP8X", &[0x0C, 0, 0]), riff(b"VP8 ", b"px"), riff(b"EXIF", b"gps")].concat();
        let mut w = b"RIFF".to_vec();
        w.extend_from_slice(&(body.len() as u32 + 4).to_le_bytes());
        w.extend_from_slice(b"WEBP");
        w.extend(body);
        let out = strip(&w).unwrap();
        assert!(!has(&out, b"gps") && has(&out, b"px"));
        assert_eq!(out[20], 0, "flags cleared");
        assert_eq!(u32::from_le_bytes(out[4..8].try_into().unwrap()) as usize, out.len() - 8);
    }

    #[test]
    fn damaged_or_unknown_files_are_left_alone() {
        assert!(strip(b"hello").is_none());
        let mut j = vec![0xFF, 0xD8];
        j.extend(seg(0xE1, b"Exif\0\0MM\0*\xff\xff\xff\xff"));
        assert!(strip(&j).is_none(), "cut short");
        j.extend_from_slice(&[0xFF, 0xD9]);
        assert!(strip(&j).is_some(), "absurd offsets are ignored");
        assert!(strip(b"\x89PNG\r\n\x1a\n\xff\xff\xff\xffIHDR").is_none());
        assert!(strip(b"RIFF\xff\xff\xff\xffWEBPVP8 ").is_none());
    }

    #[test]
    fn what_a_file_is_doesnt_depend_on_its_name() {
        let jpeg = [0xFF, 0xD8, 0xFF, 0xE1];
        assert!(is_photo(&jpeg) && may_say_where(&jpeg, "holiday"));
        assert!(is_photo(b"RIFF\x10\0\0\0WEBPVP8 ") && !is_photo(b"RIFF\x10\0\0\0WAVEfmt "));
        for head in [&b"\0\0\0\x18ftypheic"[..], b"\0\0\0\x14ftypqt  ", b"II*\0\x08\0\0\0"] {
            assert!(!is_photo(head) && may_say_where(head, "notes.txt"));
        }
        assert!(may_say_where(b"", "a.HEIC") && may_say_where(b"not one", "a.jpg"));
        for head in [&b"%PDF-1.7"[..], b"get free stuff", b"", b"PK\x03\x04"] {
            assert!(!may_say_where(head, "a.txt"));
        }
    }
}
