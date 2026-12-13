//! PDF dates (ISO 32000-1, section 7.9.4): `D:YYYYMMDDHHmmSSOHH'mm'`, all but the year optional.

use der::DateTime;

/// Seconds since the Unix epoch, or `None` if the text is not a date or is before 1970.
pub(crate) fn unix_seconds(text: &str) -> Option<u64> {
    let mut rest = text.strip_prefix("D:").unwrap_or(text);
    let year = u16::try_from(take(&mut rest, 4)?).ok()?;
    let mut part = |default| take(&mut rest, 2).unwrap_or(default);
    let (month, day) = (part(1), part(1));
    let (hour, minute, second) = (part(0), part(0), part(0));
    let sign = match rest.chars().next() {
        Some('+' | 'Z') => 1,
        Some('-') => -1,
        None => 0,
        Some(_) => return None,
    };
    rest = rest.get(1..).unwrap_or_default();
    let offset_hours = take(&mut rest, 2).unwrap_or(0);
    rest = rest.strip_prefix('\'').unwrap_or(rest);
    let offset_minutes = take(&mut rest, 2).unwrap_or(0);
    rest = rest.strip_prefix('\'').unwrap_or(rest);
    if !rest.is_empty() {
        return None;
    }
    let time = DateTime::new(
        year,
        month.try_into().ok()?,
        day.try_into().ok()?,
        hour.try_into().ok()?,
        minute.try_into().ok()?,
        second.try_into().ok()?,
    )
    .ok()?;
    let local = i64::try_from(time.unix_duration().as_secs()).ok()?;
    let offset = sign * i64::from(offset_hours * 3600 + offset_minutes * 60);
    u64::try_from(local - offset).ok()
}

/// The `length` digits at the start of `rest`, which are consumed.
fn take(rest: &mut &str, length: usize) -> Option<u32> {
    let digits = rest.get(..length)?;
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    *rest = &rest[length..];
    digits.parse().ok()
}
