//! Which changes the limits of a signature allow: the closed list of ADR-0009 and its locks.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::change::Change;
use super::classify::may_bring_others;
use super::reached::of_fields;
use super::signatures::signatures;
use super::{Revision, State};
use crate::pades::certification::permission;
use crate::pades::lock::Locks;
use crate::pades::{CertificationLevel, SignatureContent};
use crate::pdf::PdfError;
use crate::validation::{ChangeRule, FindingKind};

/// Where a signature is among the revisions, and the limits that it had there.
#[derive(Debug, Clone)]
pub(super) struct Origin {
    /// How many of the revisions after the first signature are not after this one.
    pub(super) revisions: usize,
    pub(super) certification: Option<CertificationLevel>,
    pub(super) locks: Rc<Result<Locks, PdfError>>,
}

/// Where each of these `/Contents` is first, `states` being those from the first signature on.
pub(super) fn origins<'c>(
    contents: &HashSet<&'c [u8]>,
    states: &[&Result<State<'_>, PdfError>],
) -> HashMap<&'c [u8], Origin> {
    let mut origins = HashMap::new();
    let mut before: HashMap<&str, Origin> = HashMap::new();
    for (revisions, state) in states.iter().enumerate() {
        let Ok(state) = state else {
            continue;
        };
        let reader = state.reader();
        let mut fields = HashMap::new();
        for (field, signature) in signatures(&state.form.fields) {
            // A document time stamp certifies nothing.
            let certifies = matches!(signature.content(), SignatureContent::Cms(_));
            let new = Origin {
                revisions,
                certification: signature.certification().filter(|_| certifies),
                locks: Rc::new(field.locks().cloned()),
            };
            let offset = field.holder().and_then(|id| reader.offset(id));
            let file = state.pdf.bytes;
            let made_here = signature.covered_revision(file, offset) == Some(file.len());
            // Unless it signs this revision, it is the one that its field had, altered.
            let earlier = before.get(field.name()).filter(|_| !made_here);
            let first = origins.entry(signature.contents());
            let origin = first
                .or_insert_with(|| earlier.cloned().unwrap_or(new))
                .clone();
            fields.insert(field.name(), origin);
        }
        before = fields;
    }
    let kept = contents
        .iter()
        .filter_map(|c| Some((*c, origins.get(c)?.clone())));
    kept.collect()
}

impl Origin {
    /// The changes after the signature that its limits do not allow, one for each rule broken.
    pub(super) fn not_allowed(&self, revisions: &[Revision]) -> Vec<FindingKind> {
        let (permission, rule) = match self.certification {
            // A /P that the standard does not define allows as little as 1.
            Some(level) => (
                permission(level).unwrap_or(1),
                ChangeRule::Certification(level),
            ),
            None => (3, ChangeRule::General),
        };
        let mut kinds = Vec::new();
        let locks = match self.locks.as_ref() {
            Ok(locks) => Some(locks),
            Err(error) => {
                let error = error.clone();
                kinds.push(FindingKind::LockUnreadable { error });
                None
            }
        };
        for (at, revision) in revisions.iter().enumerate().skip(self.revisions) {
            let changes = revision.changes().unwrap_or_default();
            // Once for them all.
            let gone =
                locks.is_some_and(|locks| revision.reached.gone.iter().any(|f| locks.reaches(f)));
            for (index, change) in changes.iter().enumerate() {
                let lowest = lowest_permission(change, changes);
                let above = |p| lowest.is_none_or(|lowest| lowest > p);
                let locked = locks.is_some_and(|locks| {
                    let reached = match change {
                        // Its field breaks no lock, as when creating one.
                        Change::DocumentTimeStampAdded { .. } => false,
                        Change::Unrecognized { path } if of_fields(path).is_some() => {
                            let within = revision.reached.within.get(&index);
                            gone || within.is_some_and(|field| locks.reaches(field))
                        }
                        _ => change.field().is_some_and(|field| locks.reaches(field)),
                    };
                    reached || locks.permission().is_some_and(above)
                });
                let broken = [
                    above(permission).then_some(rule),
                    locked.then_some(ChangeRule::Lock),
                ];
                for rule in broken.into_iter().flatten() {
                    kinds.push(FindingKind::ChangeNotAllowed {
                        revision: at,
                        change: change.clone(),
                        rule,
                    });
                }
            }
        }
        kinds
    }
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
