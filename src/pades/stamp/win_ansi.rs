//! `WinAnsiEncoding` (ISO 32000-1, annex D).

/// The characters from 0x80 to 0x9F, with a period for those that are not used.
const SYMBOLS: &str = "€.‚ƒ„…†‡ˆ‰Š‹Œ.Ž..‘’“”•–—˜™š›œ.žŸ";

pub(super) fn encode(text: &str) -> Vec<u8> {
    text.chars().map(|c| byte(c).unwrap_or(b'?')).collect()
}

/// The characters of `text` that `encode` draws as `?`, each once, in order of appearance.
pub(super) fn missing(text: &str) -> Vec<char> {
    let mut found = Vec::new();
    for c in text.chars().filter(|c| !matches!(c, '\r' | '\n')) {
        if byte(c).is_none() && !found.contains(&c) {
            found.push(c);
        }
    }
    found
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
