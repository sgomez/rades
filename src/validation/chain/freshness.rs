//! Whether revocation data is recent enough for the time judged (EN 319 102-1, section 5.2.5).

use std::time::Duration;

/// The maximum age of data that does not say when newer is due.
const UNDATED: Duration = Duration::from_secs(24 * 60 * 60);

/// When data issued at `this_update` stops being fresh, by the `maximum` age of the caller if any.
pub(super) fn fresh_until(
    this_update: Duration,
    next_update: Option<Duration>,
    maximum: Option<Duration>,
) -> Duration {
    if let Some(maximum) = maximum {
        return this_update.saturating_add(maximum);
    }
    let undated = this_update.saturating_add(UNDATED);
    next_update.map_or(undated, |next_update| next_update.max(this_update))
}

/// Whether it is fresh at `at`: issued later than `at` less its maximum age.
pub(super) fn is_fresh(
    this_update: Duration,
    next_update: Option<Duration>,
    maximum: Option<Duration>,
    at: Duration,
) -> bool {
    at < fresh_until(this_update, next_update, maximum)
}
