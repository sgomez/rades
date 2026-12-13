//! Text strings (ISO 32000-1, section 7.9.2.2 and annex D; UTF-8 from ISO 32000-2).

/// The characters of `PDFDocEncoding` from 0x18 to 0x1F.
const ACCENTS: [char; 8] = ['˘', 'ˇ', 'ˆ', '˙', '˝', '˛', '˚', '˜'];

/// The characters of `PDFDocEncoding` from 0x80 to 0xA0.
const SYMBOLS: [char; 33] = [
    '•', '†', '‡', '…', '—', '–', 'ƒ', '⁄', '‹', '›', '−', '‰', '„', '“', '”', '‘', '’', '‚', '™',
    'ﬁ', 'ﬂ', 'Ł', 'Œ', 'Š', 'Ÿ', 'Ž', 'ı', 'ł', 'œ', 'š', 'ž', '\u{fffd}', '€',
];

pub(crate) fn decode_text(bytes: &[u8]) -> String {
    if let Some(utf16) = bytes.strip_prefix(b"\xfe\xff") {
        let units = utf16.chunks(2).map(|unit| match *unit {
            [high, low] => u16::from_be_bytes([high, low]),
            _ => 0xfffd,
        });
        let chars = char::decode_utf16(units);
        return chars.map(|c| c.unwrap_or('\u{fffd}')).collect();
    }
    if let Some(utf8) = bytes.strip_prefix(b"\xef\xbb\xbf") {
        return String::from_utf8_lossy(utf8).into_owned();
    }
    bytes.iter().map(|b| decode_byte(*b)).collect()
}

/// `text` in `PDFDocEncoding`, as passwords are up to revision 4; none if it lacks a character.
pub(super) fn encode_pdf_doc(text: &str) -> Option<Vec<u8>> {
    let byte = |c| (0..=u8::MAX).find(|byte| decode_byte(*byte) == c);
    text.chars().map(byte).collect()
}

/// ASCII as it is, which reads the same in `PDFDocEncoding`, and anything else as UTF-16.
pub(crate) fn encode_text(text: &str) -> Vec<u8> {
    if text.bytes().all(|b| matches!(b, b' '..=b'~')) {
        return text.as_bytes().to_vec();
    }
    let units = text.encode_utf16().flat_map(u16::to_be_bytes);
    b"\xfe\xff".iter().copied().chain(units).collect()
}

fn decode_byte(byte: u8) -> char {
    match byte {
        0x18..=0x1f => ACCENTS[usize::from(byte - 0x18)],
        0x80..=0xa0 => SYMBOLS[usize::from(byte - 0x80)],
        _ => char::from(byte),
    }
}
