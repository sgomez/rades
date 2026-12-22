//! What each revision after the first signature changed (ADR-0009).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::rc::Rc;

use super::fields::{self, SignatureField};
use super::{Document, FieldSignature, SignatureContent};
use crate::pdf::{self, Budget, Memory, Pdf, PdfError, Reader};

/// What a revision did to the PDF since the one before; a fact, whether allowed or not.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Change {
    /// One that rades gives no meaning to.
    Unrecognized {
        /// The keys, and the indices from 0 of arrays, that lead to it from the catalog, or from
        /// the trailer if the first one is `Info`.
        path: Vec<String>,
    },
}

/// One revision of a PDF and what it changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revision {
    signature_field: Option<String>,
    changes: Result<Vec<Change>, PdfError>,
}

impl Revision {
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
    fields: Vec<SignatureField>,
}

impl State<'_> {
    fn reader(&self) -> Reader<'_> {
        self.pdf.reader_with(&self.memory)
    }
}

impl Document<'_> {
    /// The revisions after that of the first signature or document time stamp, the oldest first,
    /// each with its changes: it reports them and never judges whether they are allowed.
    #[must_use]
    pub fn revisions_after_signing(&self) -> Vec<Revision> {
        let mut covered = signed_ends(&self.pdf, &self.pdf.reader(), &self.fields);
        let mut ends = covered.clone();
        ends.extend(&self.pdf.ends);
        ends.extend(pdf::revision_end(self.pdf.bytes));
        if ends.len() < 2 {
            return Vec::new();
        }
        let states = self.states(ends, &mut covered);
        let holds_one = |state: &State<'_>| signatures(&state.fields).next().is_some();
        let found = states
            .iter()
            .find(|(_, state)| state.as_ref().is_ok_and(holds_one));
        let first = found.map(|(end, _)| *end);
        // A signature may be in a revision that cannot be read, or in none that can.
        let first = first.into_iter().chain(covered.first().copied()).min();
        let first = first.or_else(|| {
            let signed = signatures(&self.fields).next().is_some();
            states.keys().next().copied().filter(|_| signed)
        });
        let Some(first) = first else {
            return Vec::new();
        };
        let mut states = states.range(first..).map(|(_, state)| state);
        let Some(mut before) = states.next().map(Result::as_ref) else {
            return Vec::new();
        };
        let mut revisions = Vec::new();
        for state in states {
            revisions.push(match (before, state) {
                (Ok(before), Ok(state)) => revision(before, state),
                (Err(error), Ok(_)) | (_, Err(error)) => Revision {
                    signature_field: None,
                    changes: Err(error.clone()),
                },
            });
            let compared = revisions.last().is_some_and(|last| last.changes.is_ok());
            let unread = |before: &State<'_>| changes(&before.reader(), &before.reader()).is_err();
            if compared || before.map_or(true, unread) {
                before = state.as_ref();
            }
        }
        revisions
    }

    /// The revisions with these `ends` and any other that they name, by where they end. The ends of
    /// those that a signature covers are added to `covered`.
    ///
    /// The chain of sections of the last one may skip the others, so they are looked for in all.
    fn states(
        &self,
        mut pending: BTreeSet<usize>,
        covered: &mut BTreeSet<usize>,
    ) -> BTreeMap<usize, Result<State<'_>, PdfError>> {
        let budget = Rc::new(Budget::for_many_openings());
        let mut states = BTreeMap::new();
        while let Some(end) = pending.pop_last() {
            let state = self.state(end, &budget);
            if let Ok(state) = &state {
                let signed = signed_ends(&state.pdf, &state.reader(), &state.fields);
                covered.extend(&signed);
                let ends = state.pdf.ends.iter().copied().chain(signed);
                pending.extend(ends.filter(|other| *other < end));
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
        let pdf = Pdf::open_with(&self.pdf.bytes[..end], password, &memory)?;
        let fields = fields::read(&pdf, pdf.reader_with(&memory))?.fields;
        Ok(State {
            pdf,
            memory,
            fields,
        })
    }
}

/// The names of the fields that hold a signature or a document time stamp, and what they hold.
fn signatures(fields: &[SignatureField]) -> impl Iterator<Item = (&str, &FieldSignature)> {
    let signed = fields
        .iter()
        .filter_map(|field| Some((field.name(), field.signature()?)));
    signed.filter(|(_, signature)| *signature.content() != SignatureContent::Unfilled)
}

/// Where the revisions end that the signatures of these fields cover.
fn signed_ends(pdf: &Pdf<'_>, reader: &Reader<'_>, fields: &[SignatureField]) -> BTreeSet<usize> {
    let covered = fields.iter().filter_map(|field| {
        let offset = field.holder().and_then(|id| reader.offset(id));
        field.signature()?.covered_revision(pdf.bytes, offset)
    });
    covered.collect()
}

fn revision(before: &State<'_>, after: &State<'_>) -> Revision {
    let earlier: HashSet<_> = signatures(&before.fields)
        .map(|(_, signature)| signature.contents())
        .collect();
    let mut made =
        signatures(&after.fields).filter(|(_, signature)| !earlier.contains(signature.contents()));
    Revision {
        signature_field: made.next().map(|(name, _)| name.to_owned()),
        changes: changes(&before.reader(), &after.reader()),
    }
}

fn changes(before: &Reader<'_>, after: &Reader<'_>) -> Result<Vec<Change>, PdfError> {
    let mut paths = pdf::compare(before, after, "Root")?;
    for mut path in pdf::compare(before, after, "Info")? {
        path.insert(0, "Info".to_owned());
        paths.push(path);
    }
    let changes = paths.into_iter();
    Ok(changes.map(|path| Change::Unrecognized { path }).collect())
}
