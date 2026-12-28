//! How wide a string draws.
//!
//! Host names are ASCII, one cell per character. Comments, paths and aliases
//! need not be, and one wide character pushes everything after it out of place.
//!
//! A compact table, not the full Unicode width database. The same one sits in
//! fsctl, copied and not shared: improvements travel by hand. A character we
//! guess wrong costs one cell of alignment, never correctness.

/// Cells a single character occupies, ignoring what follows it.
///
/// A control character counts as one: `Frame::set` draws a picture in its place.
pub fn char_width(c: char) -> usize {
    let cp = c as u32;
    // Combining marks and zero-width joiners ride along with the character
    // before them.
    const ZERO: &[(u32, u32)] = &[
        (0x0300, 0x036F), // combining diacritics — "é" typed as e + accent
        (0x200B, 0x200F), // zero-width space through the direction marks
        (0xFE00, 0xFE0F), // variation selectors
        (0x1AB0, 0x1AFF),
        (0x20D0, 0x20FF),
    ];
    // Anything that a terminal draws across two cells.
    const WIDE: &[(u32, u32)] = &[
        (0x1100, 0x115F), // Hangul Jamo
        (0x2E80, 0x303E), // CJK radicals, Kangxi, punctuation
        (0x3041, 0x33FF), // kana through CJK compatibility
        (0x3400, 0x4DBF), // CJK extension A
        (0x4E00, 0x9FFF), // CJK unified
        (0xA000, 0xA4CF), // Yi
        (0xAC00, 0xD7A3), // Hangul syllables
        (0xF900, 0xFAFF), // CJK compatibility ideographs
        (0xFE30, 0xFE6F), // CJK compatibility forms
        (0xFF00, 0xFF60), // fullwidth forms
        (0xFFE0, 0xFFE6),
        (0x1F300, 0x1F5FF), // symbols and pictographs
        (0x1F600, 0x1F64F), // emoticons
        (0x1F680, 0x1F6FF), // transport
        (0x1F900, 0x1F9FF), // supplemental symbols
        (0x1FA70, 0x1FAFF), // extended-A
        (0x26A1, 0x26A1),   // ⚡
        (0x2705, 0x2705),   // ✅
        (0x274C, 0x274C),   // ❌
        (0x2B50, 0x2B50),   // ⭐
        (0x1F7E0, 0x1F7EB), // coloured circles and squares
        (0x20000, 0x2FFFD), // CJK extension B and beyond
    ];
    if ZERO.iter().any(|(lo, hi)| (*lo..=*hi).contains(&cp)) {
        return 0;
    }
    if WIDE.iter().any(|(lo, hi)| (*lo..=*hi).contains(&cp)) {
        2
    } else {
        1
    }
}

/// A string in the pieces a break must leave whole: a character with the marks
/// that ride on it, and the cells they take together.
///
/// A variation selector after a symbol is what turns "✂" into an emoji, and
/// with it the terminal switches to two cells — so the selector is not merely
/// zero width, it widens what came before.
pub fn glyphs(s: &str) -> impl Iterator<Item = (&str, usize)> {
    let mut rest = s;
    std::iter::from_fn(move || {
        let first = rest.chars().next()?;
        let after = &rest[first.len_utf8()..];
        let marks = after.find(|c| char_width(c) != 0).unwrap_or(after.len());
        let mut width = char_width(first);
        if width == 1 && after.starts_with('\u{FE0F}') {
            width = 2;
        }
        let (glyph, next) = rest.split_at(first.len_utf8() + marks);
        rest = next;
        Some((glyph, width))
    })
}

/// Cells a string occupies.
pub fn str_width(s: &str) -> usize {
    glyphs(s).map(|(_, w)| w).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_string_is_as_wide_as_it_draws() {
        for (text, cells) in [
            ("bastion", 7),
            ("中文", 4),
            ("cafe\u{301}", 4),
            ("✂", 1),
            ("✂\u{fe0f}", 2),
            ("✅", 2),
            ("\u{1b}[2J", 4),
        ] {
            assert_eq!(str_width(text), cells, "{text:?}");
        }
    }
}
