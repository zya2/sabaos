//! Japanese 16x16 bitmap font (JIS X 0208 level 1+2, kana, symbols).
//!
//! Glyphs generated from Noto Sans CJK JP (SIL Open Font License 1.1)
//! and stored in jpfont.bin: u32 count, sorted u32 codepoints, then
//! 32 bytes per glyph (16 rows, big-endian u16, bit 15 = leftmost).

static JPFONT: &[u8] = include_bytes!("jpfont.bin");

fn count() -> usize {
    u32::from_le_bytes(JPFONT[0..4].try_into().unwrap()) as usize
}

fn codepoint_at(index: usize) -> u32 {
    let offset = 4 + index * 4;
    u32::from_le_bytes(JPFONT[offset..offset + 4].try_into().unwrap())
}

/// 16 rows of 16 pixels for `codepoint`, if present.
pub fn glyph(codepoint: u32) -> Option<&'static [u8]> {
    let total = count();
    let mut low = 0usize;
    let mut high = total;
    while low < high {
        let mid = (low + high) / 2;
        let value = codepoint_at(mid);
        if value < codepoint {
            low = mid + 1;
        } else if value > codepoint {
            high = mid;
        } else {
            let offset = 4 + total * 4 + mid * 32;
            return Some(&JPFONT[offset..offset + 32]);
        }
    }
    None
}

/// Decode one UTF-8 character. Returns (codepoint, bytes consumed).
/// Invalid bytes decode as U+FFFD consuming one byte.
pub fn decode_utf8(bytes: &[u8]) -> (u32, usize) {
    if bytes.is_empty() {
        return (0xfffd, 0);
    }
    let first = bytes[0];
    if first < 0x80 {
        return (first as u32, 1);
    }
    let (mut codepoint, length) = if first & 0xe0 == 0xc0 {
        ((first & 0x1f) as u32, 2)
    } else if first & 0xf0 == 0xe0 {
        ((first & 0x0f) as u32, 3)
    } else if first & 0xf8 == 0xf0 {
        ((first & 0x07) as u32, 4)
    } else {
        return (0xfffd, 1);
    };
    if bytes.len() < length {
        return (0xfffd, bytes.len());
    }
    for &byte in &bytes[1..length] {
        if byte & 0xc0 != 0x80 {
            return (0xfffd, 1);
        }
        codepoint = (codepoint << 6) | (byte & 0x3f) as u32;
    }
    (codepoint, length)
}

/// Display width in pixels: ASCII 10, everything else 16.
pub fn char_width(codepoint: u32) -> usize {
    if codepoint < 0x80 {
        10
    } else {
        16
    }
}

/// Width of a UTF-8 byte string in pixels.
pub fn text_width(bytes: &[u8]) -> usize {
    let mut width = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        let (codepoint, consumed) = decode_utf8(&bytes[index..]);
        width += char_width(codepoint);
        index += consumed.max(1);
    }
    width
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glyphs_exist_for_common_kanji() {
        for ch in ['日', '本', '語', 'あ', 'ア', '漢', '字', '。', '、'] {
            assert!(glyph(ch as u32).is_some(), "missing {ch}");
        }
        assert!(glyph(0x1f600).is_none()); // emoji not included
    }

    #[test]
    fn utf8_decode_and_width() {
        let (cp, len) = decode_utf8("日".as_bytes());
        assert_eq!((cp, len), (0x65e5, 3));
        assert_eq!(text_width("a日b".as_bytes()), 36);
    }
}
