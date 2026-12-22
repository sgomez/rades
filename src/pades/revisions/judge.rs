//! Which changes the limits of a signature allow: the closed list of ADR-0009 and its locks.

use std::collections::HashMap;
use std::rc::Rc;

use super::change::Change;
use super::classify::may_bring_others;
use super::reached::is_of_fields;
use super::signatures::placed;
use super::{Revision, State};
use crate::pades::certification::permission;
use crate::pades::fields::SignatureField;
use crate::pades::lock::Locks;
use crate::pades::{CertificationLevel, FieldSignature, SignatureContent};
use crate::pdf::{Budget, PdfError};
use crate::validation::{ChangeRule, FindingKind};

/// A revision after the first signature. The states are those from the first signature on, so that
/// the one a revision makes has the next index.
pub(super) struct Later {
    pub(super) revision: Revision,
    /// The index of the state it was compared with.
    pub(super) base: usize,
}

/// Where a signature is among the states, and the limits that it had there.
#[derive(Debug, Clone)]
struct Origin {
    state: usize,
    certification: Option<CertificationLevel>,
    locks: Rc<Result<Locks, PdfError>>,
}

/// A change to judge, or a revision that was not analysed.
#[derive(Clone, Copy)]
struct Entry {
    revision: usize,
    /// The index of the change and the lowest `/P` that allows it, 4 if none does.
    change: Option<(usize, i64)>,
}

/// What each signature has against the revisions after it.
#[derive(Default)]
pub(in crate::pades) struct History<'a> {
    pub(super) later: Vec<Later>,
    /// Of each signature that the PDF still has, by its `/Contents`.
    origins: HashMap<&'a [u8], Origin>,
    entries: Vec<Entry>,
    /// Those that each `/P` does not allow.
    broken: [Vec<Entry>; 3],
    /// Of each revision, the first one from it on that was analysed.
    analysed: Vec<Option<usize>>,
    /// For the findings, since many signatures may have many changes after them, and what it takes to judge
    /// their locks.
    budget: Budget,
}

impl<'a> History<'a> {
    /// `covered` has where the revision ends that the signature of each of the `fields` covers.
    pub(super) fn new(
        fields: &'a [SignatureField],
        covered: &[Option<usize>],
        states: &[(usize, &Result<State<'_>, PdfError>)],
        later: Vec<Later>,
    ) -> Self {
        let mut entries = Vec::new();
        for (at, Later { revision, .. }) in later.iter().enumerate() {
            let entry = |change| Entry {
                revision: at,
                change,
            };
            let Ok(changes) = revision.changes() else {
                entries.push(entry(None));
                continue;
            };
            let lowest = |change| lowest_permission(change, changes).unwrap_or(4);
            let judged = changes.iter().map(lowest).enumerate();
            entries.extend(judged.map(|change| entry(Some(change))));
        }
        let broken = [1, 2, 3].map(|permission| {
            let broken = |entry: &&Entry| entry.change.is_none_or(|(_, p)| p > permission);
            entries.iter().filter(broken).copied().collect()
        });
        let mut analysed = vec![None; later.len()];
        let mut next = None;
        for (at, Later { revision, .. }) in later.iter().enumerate().rev() {
            next = revision.changes.is_ok().then_some(at).or(next);
            analysed[at] = next;
        }
        Self {
            later,
            origins: origins(fields, covered, states),
            entries,
            broken,
            analysed,
            budget: Budget::default(),
        }
    }

    /// The changes after `signature` that its limits do not allow, one for each rule broken, and the
    /// revisions that could not be analysed. Once the budget is spent, it gets only the first.
    pub(in crate::pades) fn findings(
        &self,
        field: &SignatureField,
        signature: &FieldSignature,
    ) -> Vec<FindingKind> {
        let mut found = Found {
            kinds: Vec::new(),
            budget: &self.budget,
        };
        let Some(origin) = self.origins.get(signature.contents()) else {
            // With no later revision, its locks are still those of its own one.
            let error = field.locks().err();
            found
                .kinds
                .extend(error.map(|error| FindingKind::LockUnreadable { error }));
            return found.kinds;
        };
        // Those after the first only add to it.
        let _ = self.judge(origin, &mut found);
        found.kinds
    }

    fn judge(&self, origin: &Origin, found: &mut Found<'_>) -> Result<(), PdfError> {
        let (permission, rule) = match origin.certification {
            // A /P that the standard does not define allows as little as 1.
            Some(level) => (
                permission(level).unwrap_or(1),
                ChangeRule::Certification(level),
            ),
            None => (3, ChangeRule::General),
        };
        let locks = match origin.locks.as_ref() {
            Ok(locks) => Some(locks).filter(|locks| !locks.is_empty()),
            Err(error) => {
                let error = error.clone();
                found.push(FindingKind::LockUnreadable { error })?;
                None
            }
        };
        // The first one analysed after the signature may be compared with a state before it: its
        // changes and those the signature covers cannot be told apart.
        let first = self.analysed.get(origin.state).copied().flatten();
        let mixed = first.filter(|first| self.later[*first].base < origin.state);
        if mixed.is_some() {
            found.push(FindingKind::RevisionNotAnalysed {
                revision: origin.state - 1,
            })?;
        }
        let column = usize::try_from(permission - 1).unwrap_or_default();
        let entries = match locks {
            Some(_) => &self.entries,
            None => &self.broken[column.min(2)],
        };
        let after = entries.partition_point(|entry| entry.revision < origin.state);
        let mut gone = Gone::default();
        for &Entry {
            revision: at,
            change,
        } in &entries[after..]
        {
            let Some((index, lowest)) = change else {
                found.push(FindingKind::RevisionNotAnalysed { revision: at })?;
                continue;
            };
            if Some(at) == mixed {
                continue;
            }
            let revision = &self.later[at].revision;
            let Some(change) = revision.changes().unwrap_or_default().get(index) else {
                continue;
            };
            let locked = match locks {
                None => false,
                Some(locks) => {
                    let locked = locked(locks, (at, revision), (index, change), &mut gone, found);
                    if locked.is_err() && found.kinds.is_empty() {
                        // Whether it breaks a lock is not known.
                        found
                            .kinds
                            .push(FindingKind::RevisionNotAnalysed { revision: at });
                    }
                    locked? || locks.permission().is_some_and(|p| lowest > p)
                }
            };
            let broken = [
                (lowest > permission).then_some(rule),
                locked.then_some(ChangeRule::Lock),
            ];
            for rule in broken.into_iter().flatten() {
                found.push(FindingKind::ChangeNotAllowed {
                    revision: at,
                    change: change.clone(),
                    rule,
                })?;
            }
        }
        Ok(())
    }
}

/// Of the last revision asked for, whether the locks reach a field that is no longer there.
#[derive(Default)]
struct Gone(Option<(usize, bool)>);

/// Whether a change, with its index in its `revision`, is to a field that the `locks` reach.
fn locked(
    locks: &Locks,
    (at, revision): (usize, &Revision),
    (index, change): (usize, &Change),
    gone: &mut Gone,
    found: &Found<'_>,
) -> Result<bool, PdfError> {
    found.budget.spend(locks.size())?;
    let within = match change {
        // Its field breaks no lock, as when creating one.
        Change::DocumentTimeStampAdded { .. } => return Ok(false),
        Change::Unrecognized { path } if is_of_fields(path) => {
            let any = match gone.0 {
                Some((known, any)) if known == at => any,
                _ => {
                    let any = reach_any(locks, &revision.reached.gone, found)?;
                    gone.0 = Some((at, any));
                    any
                }
            };
            if any {
                return Ok(true);
            }
            revision.reached.within.get(&index)
        }
        _ => revision.reached.within.get(&index),
    };
    if change.field().is_some_and(|field| locks.reaches(field)) {
        return Ok(true);
    }
    within.map_or(Ok(false), |fields| reach_any(locks, fields, found))
}

/// Whether the `locks` reach one of these fields.
fn reach_any<'f>(
    locks: &Locks,
    fields: impl IntoIterator<Item = &'f String, IntoIter: ExactSizeIterator>,
    found: &Found<'_>,
) -> Result<bool, PdfError> {
    let mut fields = fields.into_iter();
    let size = fields.len().saturating_mul(locks.size());
    found.budget.spend(size)?;
    Ok(fields.any(|field| locks.reaches(field)))
}

/// The findings of a signature so far.
struct Found<'h> {
    kinds: Vec<FindingKind>,
    budget: &'h Budget,
}

impl Found<'_> {
    /// Adds one, unless the budget is spent and it is not the first.
    fn push(&mut self, kind: FindingKind) -> Result<(), PdfError> {
        let room = self.budget.spend(size(&kind));
        if room.is_ok() || self.kinds.is_empty() {
            self.kinds.push(kind);
        }
        room
    }
}

/// About how many bytes a finding takes in memory.
fn size(kind: &FindingKind) -> usize {
    let held = match kind {
        FindingKind::ChangeNotAllowed { change, .. } => change.size(),
        _ => 0,
    };
    size_of::<FindingKind>() + held
}

/// Where each signature in `fields` is first or, if a revision altered it, the one that it was.
fn origins<'a>(
    fields: &'a [SignatureField],
    covered: &[Option<usize>],
    states: &[(usize, &Result<State<'_>, PdfError>)],
) -> HashMap<&'a [u8], Origin> {
    let index = |end: &usize| states.binary_search_by_key(end, |(end, _)| *end).ok();
    let mut origins: HashMap<&[u8], Origin> = HashMap::new();
    let mut before: HashMap<&str, Origin> = HashMap::new();
    let mut last_read = None;
    // The first of the states right before one that cannot be read, or itself.
    let mut unread = 0;
    for (at, (_, state)) in states.iter().enumerate() {
        let Ok(state) = state else {
            continue;
        };
        let mut found = HashMap::new();
        for (field, signature, end) in placed(&state.form.fields, &state.covered) {
            let made = end.as_ref().and_then(index);
            let new = || Origin {
                // It may be first in a state that cannot be read.
                state: match made {
                    Some(made) if states[made].1.is_err() => made.min(at),
                    Some(_) => at,
                    None => unread,
                },
                certification: certification(signature),
                locks: Rc::new(field.locks().cloned()),
            };
            // Unless it signs a revision after the last one read, it is the one that its field had,
            // altered.
            let made_since = made.is_some_and(|made| last_read.is_none_or(|last| made > last));
            let earlier = before.get(field.name()).filter(|_| !made_since);
            let first = origins.entry(signature.contents());
            let origin = first.or_insert_with(|| earlier.cloned().unwrap_or_else(new));
            let origin = origin.clone();
            found.insert(field.name(), origin);
        }
        before = found;
        last_read = Some(at);
        unread = at + 1;
    }
    let mut kept = HashMap::new();
    for (field, signature, end) in placed(fields, covered) {
        let contents = signature.contents();
        kept.entry(contents).or_insert_with(|| {
            origins.get(contents).cloned().unwrap_or_else(|| Origin {
                // Without a place, all of them may be after it.
                state: end.as_ref().and_then(index).unwrap_or(0),
                certification: certification(signature),
                locks: Rc::new(field.locks().cloned()),
            })
        });
    }
    kept
}

/// A document time stamp certifies nothing.
fn certification(signature: &FieldSignature) -> Option<CertificationLevel> {
    let certifies = matches!(signature.content(), SignatureContent::Cms(_));
    signature.certification().filter(|_| certifies)
}

/// The lowest `/P` that allows a change among the others of its revision, 3 being also the limit
/// without a certification; `None` if nothing allows it.
fn lowest_permission(change: &Change, revision: &[Change]) -> Option<i64> {
    match change {
        // DocMDP applies to no validation data nor document time stamp (EN 319 142-1, 5.4.2.3 and 5.4.3).
        Change::ValidationDataAdded
        | Change::ValidationDataReplaced
        | Change::ValidationDataRemoved
        | Change::DocumentTimeStampAdded { .. }
        | Change::Routine(_) => Some(1),
        Change::SignatureAdded { .. }
        | Change::SignatureFieldAdded { .. }
        | Change::FieldFilled { .. } => Some(2),
        Change::FieldAppearanceChanged { .. }
        | Change::FieldAdded { .. }
        | Change::AnnotationAdded { .. }
        | Change::AnnotationModified { .. }
        | Change::AnnotationRemoved { .. } => Some(3),
        Change::StructureTree | Change::FormResources => revision
            .iter()
            .filter(|other| may_bring_others(other))
            .filter_map(|other| lowest_permission(other, &[]))
            .min(),
        Change::Script(_)
        | Change::AutomaticAction(_)
        | Change::Attachment(_)
        | Change::OptionalContent(_)
        | Change::OutputIntent(_)
        | Change::PageAdded { .. }
        | Change::PageRemoved { .. }
        | Change::PageAltered { .. }
        | Change::SignatureAltered { .. }
        | Change::SignatureRemoved { .. }
        | Change::CertificationAltered { .. }
        | Change::CertificationRemoved { .. }
        | Change::Unrecognized { .. } => None,
    }
}
