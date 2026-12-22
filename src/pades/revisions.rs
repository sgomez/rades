//! What each revision after the first signature changed (ADR-0009).

mod active;
mod annotations;
mod change;
mod classify;
mod earlier;
mod explain;
mod fields;
mod form;
mod judge;
mod pages;
mod reached;
mod routine;
mod signatures;

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use super::Document;
use super::fields::{Form, SignatureField, read as read_form};
use classify::changes;
use judge::Later;
use reached::Reached;
use signatures::{made, placed, signatures};

pub use change::{Change, Edit, Routine};
pub(super) use judge::History;

use crate::pdf::{self, Budget, Memory, Pdf, PdfError, Reader};

/// One revision of a PDF and what it changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revision {
    signature_field: Option<String>,
    changes: Result<Vec<Change>, PdfError>,
    reached: Reached,
}

impl Revision {
    fn not_analysed(error: PdfError) -> Self {
        Self {
            signature_field: None,
            changes: Err(error),
            reached: Reached::default(),
        }
    }

    /// The full name of the field with the signature or document time stamp made in this revision;
    /// `None` if it holds none.
    #[must_use]
    pub fn signature_field(&self) -> Option<&str> {
        self.signature_field.as_deref()
    }

    /// What changed since the last revision before it that could be read.
    ///
    /// # Errors
    /// [`PdfError`] if this revision could not be analysed.
    pub fn changes(&self) -> Result<&[Change], &PdfError> {
        self.changes.as_deref()
    }
}

/// The PDF as it stood at the end of a revision.
struct State<'a> {
    pdf: Pdf<'a>,
    memory: Memory,
    form: Form,
    /// Where the revision ends that the signature of each field of the form covers, if it does one.
    covered: Vec<Option<usize>>,
}

impl State<'_> {
    fn reader(&self) -> Reader<'_> {
        self.pdf.reader_with(&self.memory)
    }

    /// Whether it has a signature that covers no revision, so that where it was made is not known.
    fn has_unplaced(&self) -> bool {
        placed(&self.form.fields, &self.covered).any(|(_, _, end)| end.is_none())
    }
}

impl Document<'_> {
    /// The revisions after that of the first signature or document time stamp, the oldest first,
    /// each with its changes: it reports them and never judges whether they are allowed.
    ///
    /// Before co-signing, ask for them and warn the person of those that matter to your application.
    /// They do not stop the signature: [`sign`](Self::sign) refuses only what a certification or a
    /// field lock forbids. [`validate`](Self::validate) says which ones are not allowed.
    ///
    /// ```
    /// use rades::pades::{Change, Document};
    ///
    /// fn warnings_before_co_signing(pdf: &[u8]) -> Result<Vec<String>, rades::Error> {
    ///     let mut warnings = Vec::new();
    ///     for revision in Document::open(pdf)?.revisions_after_signing() {
    ///         match revision.changes() {
    ///             Ok(changes) => warnings.extend(changes.iter().filter_map(|change| match change {
    ///                 Change::SignatureAdded { .. }
    ///                 | Change::DocumentTimeStampAdded { .. }
    ///                 | Change::ValidationDataAdded
    ///                 | Change::Routine(_) => None,
    ///                 other => Some(format!("changed after signing: {other:?}")),
    ///             })),
    ///             Err(error) => warnings.push(format!("a revision cannot be analysed: {error}")),
    ///         }
    ///     }
    ///     Ok(warnings)
    /// }
    /// ```
    #[must_use]
    pub fn revisions_after_signing(&self) -> Vec<Revision> {
        let later = self.history().later.into_iter();
        later.map(|later| later.revision).collect()
    }

    pub(super) fn history(&self) -> History<'_> {
        let covered = match covered(&self.pdf, &self.pdf.reader(), &self.fields) {
            Ok(covered) => covered,
            // Not even which revisions there are is known.
            Err(error) => {
                let revision = Revision::not_analysed(error);
                let later = vec![Later { revision, base: 0 }];
                let covered = vec![None; self.fields.len()];
                return History::new(&self.fields, &covered, &[], later);
            }
        };
        let mut signed: BTreeSet<usize> = covered.iter().flatten().copied().collect();
        let mut ends = signed.clone();
        ends.extend(&self.pdf.ends);
        ends.extend(pdf::revision_end(self.pdf.bytes).0);
        if ends.len() < 2 {
            return History::default();
        }
        let states = self.states(ends, &mut signed);
        let holds_one = |state: &State<'_>| signatures(&state.form.fields).next().is_some();
        let found = states
            .iter()
            .find(|(_, state)| state.as_ref().is_ok_and(holds_one));
        let first = found.map(|(end, state)| {
            let unplaced = state.as_ref().is_ok_and(State::has_unplaced);
            // It may have been made in any of the revisions right before that cannot be read.
            let before = states.range(..end).rev();
            let unread = before.take_while(|(_, state)| unplaced && state.is_err());
            unread.last().map_or(*end, |(end, _)| *end)
        });
        // A signature may be in a revision that cannot be read, or in none that can.
        let first = first.into_iter().chain(signed.first().copied()).min();
        let first = first.or_else(|| {
            let signed = signatures(&self.fields).next().is_some();
            states.keys().next().copied().filter(|_| signed)
        });
        let Some(first) = first else {
            return History::default();
        };
        let states: Vec<_> = states.range(first..).map(|(end, s)| (*end, s)).collect();
        let later = later(&states);
        History::new(&self.fields, &covered, &states, later)
    }

    /// The revisions with these `ends` and any other that they name, by where they end. The ends of
    /// those that a signature covers are added to `signed`.
    ///
    /// The chain of sections of the last one may skip the others, so they are looked for in all.
    fn states(
        &self,
        mut pending: BTreeSet<usize>,
        signed: &mut BTreeSet<usize>,
    ) -> BTreeMap<usize, Result<State<'_>, PdfError>> {
        let budget = Rc::new(Budget::for_many_openings());
        let mut states = BTreeMap::new();
        while let Some(end) = pending.pop_last() {
            let state = self.state(end, &budget);
            if let Ok(state) = &state {
                signed.extend(state.covered.iter().flatten());
                let ends = state.pdf.ends.iter().chain(state.covered.iter().flatten());
                pending.extend(ends.copied().filter(|other| *other < end));
            }
            states.insert(end, state);
        }
        states
    }

    /// The PDF as it stood at `end`.
    fn state(&self, end: usize, budget: &Rc<Budget>) -> Result<State<'_>, PdfError> {
        // Once it is spent, nothing else is read.
        budget.spend(0)?;
        let memory = Memory::new(budget);
        let password = self.password.as_ref().map(|password| password.0.as_str());
        // Its signature may cover the blanks after it too.
        let end = end + pdf::blanks_after(self.pdf.bytes, end);
        let pdf = Pdf::open_with(&self.pdf.bytes[..end], password, &memory)?;
        let form = read_form(&pdf, pdf.reader_with(&memory))?;
        let covered = covered(&pdf, &pdf.reader_with(&memory), &form.fields)?;
        Ok(State {
            pdf,
            memory,
            form,
            covered,
        })
    }
}

/// Where the revision ends that the signature of each of these fields covers, if it covers one.
fn covered(
    pdf: &Pdf<'_>,
    reader: &Reader<'_>,
    fields: &[SignatureField],
) -> Result<Vec<Option<usize>>, PdfError> {
    let covered = fields.iter().map(|field| {
        let Some((_, signature)) = signatures(std::slice::from_ref(field)).next() else {
            return Ok(None);
        };
        let offset = field.holder().and_then(|id| reader.offset(id));
        signature.covered_revision(pdf.bytes, offset, &reader.budget)
    });
    covered.collect()
}

/// What each state but the first changed since the last one before it that could be read.
fn later(states: &[(usize, &Result<State<'_>, PdfError>)]) -> Vec<Later> {
    let mut later = Vec::new();
    let mut base = 0;
    for (at, (_, state)) in states.iter().enumerate().skip(1) {
        let before = states[base].1;
        let revision = match (before, state) {
            (Ok(before), Ok(after)) => revision(before, after, states[at - 1].0),
            (Err(error), Ok(_)) | (_, Err(error)) => Revision::not_analysed(error.clone()),
        };
        let compared = revision.changes.is_ok();
        later.push(Later { revision, base });
        let unusable = match (before, state) {
            (Err(_), _) => true,
            // Which of both could not be read.
            (Ok(before), Ok(_)) if !compared => changes(before, before).is_err(),
            _ => false,
        };
        if compared || unusable {
            base = at;
        }
    }
    later
}

/// What `after` changed, `end` being where the revision before it ends.
fn revision(before: &State<'_>, after: &State<'_>, end: usize) -> Revision {
    let read = || {
        let changes = changes(before, after)?;
        // Its section is one of an earlier revision.
        if changes.is_empty() && after.pdf.section_start() < end {
            return Err(PdfError::NoRevision);
        }
        let reached = reached::find(before, after, &changes)?;
        Ok((changes, reached))
    };
    match read() {
        Ok((changes, reached)) => Revision {
            signature_field: made(before, after)
                .next()
                .map(|field| field.name().to_owned()),
            changes: Ok(changes),
            reached,
        },
        Err(error) => Revision::not_analysed(error),
    }
}
