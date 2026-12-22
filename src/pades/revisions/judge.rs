//! Which changes the limits of a signature allow: the closed list of ADR-0009.

use std::collections::HashMap;

use super::change::Change;
use super::classify::may_bring_others;
use super::signatures::placed;
use super::{Revision, State};
use crate::pades::certification::permission;
use crate::pades::fields::SignatureField;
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
#[derive(Debug, Clone, Copy)]
struct Origin {
    state: usize,
    certification: Option<CertificationLevel>,
}

/// What each signature has against the revisions after it.
#[derive(Default)]
pub(in crate::pades) struct History<'a> {
    pub(super) later: Vec<Later>,
    /// Of each signature that the PDF still has, by its `/Contents`.
    origins: HashMap<&'a [u8], Origin>,
    /// What each `/P` does not allow: the revision and the index of its change, or none if it was
    /// not analysed.
    broken: [Vec<(usize, Option<usize>)>; 3],
    /// Of each revision, the first one from it on that was analysed.
    analysed: Vec<Option<usize>>,
    /// For the findings, since many signatures may have many changes after them.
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
        let mut broken = [const { Vec::new() }; 3];
        for (at, Later { revision, .. }) in later.iter().enumerate() {
            let Ok(changes) = revision.changes() else {
                for broken in &mut broken {
                    broken.push((at, None));
                }
                continue;
            };
            for (index, change) in changes.iter().enumerate() {
                let lowest = lowest_permission(change, changes).unwrap_or(4);
                for (_, broken) in (1..).zip(&mut broken).filter(|(p, _)| *p < lowest) {
                    broken.push((at, Some(index)));
                }
            }
        }
        let mut analysed = vec![None; later.len()];
        let mut next = None;
        for (at, Later { revision, .. }) in later.iter().enumerate().rev() {
            next = revision.changes.is_ok().then_some(at).or(next);
            analysed[at] = next;
        }
        Self {
            later,
            origins: origins(fields, covered, states),
            broken,
            analysed,
            budget: Budget::default(),
        }
    }

    /// The changes after `signature` that its limits do not allow, and the revisions that could not
    /// be analysed. Once all the findings take too much memory, a signature gets only its first.
    pub(in crate::pades) fn findings(&self, signature: &FieldSignature) -> Vec<FindingKind> {
        let Some(origin) = self.origins.get(signature.contents()) else {
            return Vec::new();
        };
        let (permission, rule) = match origin.certification {
            // A /P that the standard does not define allows as little as 1.
            Some(level) => (
                permission(level).unwrap_or(1),
                ChangeRule::Certification(level),
            ),
            None => (3, ChangeRule::General),
        };
        // The first one analysed after the signature may be compared with a state before it: its
        // changes and those the signature covers cannot be told apart.
        let first = self.analysed.get(origin.state).copied().flatten();
        let mixed = first.filter(|first| self.later[*first].base < origin.state);
        let own = mixed.map(|_| FindingKind::RevisionNotAnalysed {
            revision: origin.state - 1,
        });

        let column = usize::try_from(permission - 1).unwrap_or_default();
        let broken = &self.broken[column.min(2)];
        let after = broken.partition_point(|(at, _)| *at < origin.state);
        let after = broken[after..].iter();
        let after = after.filter(|(at, change)| change.is_none() || Some(*at) != mixed);
        let after = after.map(|(at, change)| match change {
            None => FindingKind::RevisionNotAnalysed { revision: *at },
            Some(change) => FindingKind::ChangeNotAllowed {
                revision: *at,
                change: self.later[*at].revision.changes().unwrap_or_default()[*change].clone(),
                rule,
            },
        });
        let mut kinds: Vec<FindingKind> = Vec::new();
        for kind in own.into_iter().chain(after) {
            let room = self.budget.spend(size(&kind)).is_ok();
            if room || kinds.is_empty() {
                kinds.push(kind);
            }
            if !room {
                break;
            }
        }
        kinds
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
            let new = Origin {
                // It may be first in a state that cannot be read.
                state: match made {
                    Some(made) if states[made].1.is_err() => made.min(at),
                    Some(_) => at,
                    None => unread,
                },
                certification: certification(signature),
            };
            // Unless it signs a revision after the last one read, it is the one that its field had,
            // altered.
            let made_since = made.is_some_and(|made| last_read.is_none_or(|last| made > last));
            let earlier = before.get(field.name()).filter(|_| !made_since);
            let first = origins.entry(signature.contents());
            let origin = *first.or_insert_with(|| *earlier.unwrap_or(&new));
            found.insert(field.name(), origin);
        }
        before = found;
        last_read = Some(at);
        unread = at + 1;
    }
    let mut kept = HashMap::new();
    for (_, signature, end) in placed(fields, covered) {
        let contents = signature.contents();
        kept.entry(contents).or_insert_with(|| {
            origins.get(contents).copied().unwrap_or_else(|| Origin {
                // Without a place, all of them may be after it.
                state: end.as_ref().and_then(index).unwrap_or(0),
                certification: certification(signature),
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
        Change::PageAdded { .. }
        | Change::PageRemoved { .. }
        | Change::PageAltered { .. }
        | Change::SignatureAltered { .. }
        | Change::SignatureRemoved { .. }
        | Change::CertificationAltered { .. }
        | Change::CertificationRemoved { .. }
        | Change::Unrecognized { .. } => None,
    }
}
