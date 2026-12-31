//! The validation constraints that the caller sets.

use std::time::Duration;

use super::FindingKind;
use super::end_dates::{end_date_of, is_past};

const DAY: u64 = 86_400;

/// The conditions that a signature is held to, strict by default, of which the caller may relax or
/// tighten a few.
///
/// What a relaxed one forgives is still found, and listed in
/// [`Verdict::waived`](super::Verdict::waived) and not among the causes. Nothing else can be
/// relaxed: neither SHA-1, RSA under 1900 bits nor what gives
/// [`TotalFailed`](super::Indication::TotalFailed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Constraints {
    maximum_age: Option<Duration>,
    requires_revocation_data: bool,
    rsa: Duration,
    sha224: Duration,
}

/// A time to judge at and the constraints to judge by.
#[derive(Clone, Copy)]
pub(crate) struct Terms {
    pub(crate) at: Duration,
    pub(super) constraints: Constraints,
}

impl Terms {
    /// The same with nothing relaxed.
    pub(super) fn strict(&self) -> Self {
        Self {
            constraints: Constraints::default(),
            ..*self
        }
    }
}

/// An algorithm that TS 119 312 holds reliable until a date, which the caller may change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DatedAlgorithm {
    /// RSA with a modulus of 1900 to 2999 bits, until 2026-12-31.
    Rsa1900To2999,
    /// SHA-224, until 2028-12-31.
    Sha224,
}

impl DatedAlgorithm {
    /// That of a [`WeakAlgorithm`](FindingKind::WeakAlgorithm) with this name and size of its key.
    pub(super) fn of(algorithm: &str, key_size: Option<usize>) -> Option<Self> {
        match (algorithm, key_size) {
            ("RSA", Some(1900..=2999)) => Some(Self::Rsa1900To2999),
            ("SHA-224", None) => Some(Self::Sha224),
            _ => None,
        }
    }
}

impl Default for Constraints {
    fn default() -> Self {
        Self {
            maximum_age: None,
            requires_revocation_data: true,
            rsa: end_date_of(DatedAlgorithm::Rsa1900To2999),
            sha224: end_date_of(DatedAlgorithm::Sha224),
        }
    }
}

impl Constraints {
    /// The strict ones.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accepts revocation data about the certificate of a signer or a TSA while less than `age` has
    /// passed since its `thisUpdate`, whether that is more or less than until its `nextUpdate`. Data
    /// about a CA or an OCSP responder keeps the default.
    #[must_use]
    pub fn with_maximum_age(mut self, age: Duration) -> Self {
        self.maximum_age = Some(age);
        self
    }

    /// Forgives revocation data that is missing or not fresh, for the whole chain. A certificate known
    /// to be revoked or on hold still counts, so the verdict may change with more data, which
    /// [`missing`](super::ValidationReport::missing) still asks for.
    #[must_use]
    pub fn with_optional_revocation_data(mut self) -> Self {
        self.requires_revocation_data = false;
        self
    }

    /// Holds `algorithm` reliable through the UTC day of `last_day`, since the Unix epoch, earlier or
    /// later than TS 119 312 does, wherever it is used.
    #[must_use]
    pub fn with_end_date(mut self, algorithm: DatedAlgorithm, last_day: Duration) -> Self {
        let last_day = Duration::from_secs(last_day.as_secs() / DAY * DAY);
        match algorithm {
            DatedAlgorithm::Rsa1900To2999 => self.rsa = last_day,
            DatedAlgorithm::Sha224 => self.sha224 = last_day,
        }
        self
    }

    /// The maximum age of revocation data about a signer or a TSA; `None` for the default: until its
    /// `nextUpdate` or, without one, 24 hours.
    #[must_use]
    pub fn maximum_age(&self) -> Option<Duration> {
        self.maximum_age
    }

    /// Whether revocation data has to be there and fresh.
    #[must_use]
    pub fn requires_revocation_data(&self) -> bool {
        self.requires_revocation_data
    }

    /// The last day `algorithm` is held reliable, at 00:00 UTC since the Unix epoch.
    #[must_use]
    pub fn end_date(&self, algorithm: DatedAlgorithm) -> Duration {
        match algorithm {
            DatedAlgorithm::Rsa1900To2999 => self.rsa,
            DatedAlgorithm::Sha224 => self.sha224,
        }
    }

    /// Whether what `kind` finds weak is so at `at` by these end dates.
    pub(super) fn is_weak(&self, kind: &FindingKind, at: Duration) -> bool {
        let FindingKind::WeakAlgorithm {
            algorithm,
            key_size,
            end_date,
            ..
        } = kind
        else {
            return true;
        };
        let dated = DatedAlgorithm::of(algorithm, *key_size);
        let end_date = dated.map(|dated| self.end_date(dated)).or(*end_date);
        is_past(end_date, at)
    }
}
