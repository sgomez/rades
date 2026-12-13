//! `WinAnsiEncoding` (ISO 32000-1, annex D).

/// The characters from 0x80 to 0x9F, with a period for those that are not used.
const SYMBOLS: &str = "€.‚ƒ„…†‡ˆ‰Š‹Œ.Ž..‘’“”•–—˜™š›œ.žŸ";

pub(super) fn encode(text: &str) -> Vec<u8> {
    text.chars().map(|c| byte(c).unwrap_or(b'?')).collect()
}

fn byte(c: char) -> Option<u8> {
    match c {
        '\t' => Some(b' '),
        ' '..='~' | '\u{a0}'..='\u{ff}' => u8::try_from(u32::from(c)).ok(),
        _ => {
            let at = SYMBOLS.chars().position(|symbol| symbol == c)?;
            u8::try_from(0x80 + at).ok()
        }
    }
}
