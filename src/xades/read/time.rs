//! `xs:dateTime` values, as `SigningTime` holds them.

use der::DateTime;

use crate::SigningTime;

/// `YYYY-MM-DDThh:mm:ss[.s+][Z|±hh:mm]`, to the second; a time with no zone is taken as UTC.
pub(super) fn signing_time(text: &str) -> Option<SigningTime> {
    let text = text.trim();
    let number = |range: std::ops::Range<usize>| -> Option<u16> {
        let digits = text.get(range)?;
        digits
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| digits.parse().ok())?
    };
    let separators = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if separators
        .iter()
        .any(|&(at, byte)| text.as_bytes().get(at) != Some(&byte))
    {
        return None;
    }
    let date = DateTime::new(
        number(0..4)?,
        u8::try_from(number(5..7)?).ok()?,
        u8::try_from(number(8..10)?).ok()?,
        u8::try_from(number(11..13)?).ok()?,
        u8::try_from(number(14..16)?).ok()?,
        u8::try_from(number(17..19)?).ok()?,
    )
    .ok()?;
    let mut rest = &text[19..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        rest = &fraction[digits..];
    }
    let offset: i64 = match rest {
        "" | "Z" => 0,
        zone => {
            let sign = match zone.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            if zone.len() != 6 || !zone.is_ascii() || zone.as_bytes()[3] != b':' {
                return None;
            }
            let hours = i64::from(zone[1..3].parse::<u8>().ok()?);
            let minutes = i64::from(zone[4..6].parse::<u8>().ok()?);
            sign * (hours * 3600 + minutes * 60)
        }
    };
    let local = i64::try_from(date.unix_duration().as_secs()).ok()?;
    SigningTime::from_unix_seconds(u64::try_from(local - offset).ok()?).ok()
}
