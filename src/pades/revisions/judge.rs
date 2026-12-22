//! Which changes the limits of a signature allow: the closed list of ADR-0009.

use std::collections::{HashMap, HashSet};

use super::change::Change;
use super::classify::may_bring_others;
use super::signatures::signatures;
use super::{Revision, State};
use crate::pades::certification::permission;
use crate::pades::{CertificationLevel, SignatureContent};
use crate::pdf::PdfError;
use crate::validation::{ChangeRule, FindingKind};

/// Where a signature is among the revisions, and the limits that it had there.
#[derive(Debug, Clone, Copy)]
pub(super) struct Origin {
    /// How many of the revisions after the first signature are not after this one.
    pub(super) revisions: usize,
    pub(super) certification: Option<CertificationLevel>,
}

/// Where each of these `/Contents` is first, `states` being those from the first signature on.
pub(super) fn origins<'c>(
    contents: &HashSet<&'c [u8]>,
    states: &[&Result<State<'_>, PdfError>],
) -> HashMap<&'c [u8], Origin> {
    let mut origins = HashMap::new();
    for (revisions, state) in states.iter().enumerate() {
        let fields = state.as_ref().map_or(&[][..], |state| &state.form.fields);
        for (_, signature) in signatures(fields) {
            let Some(contents) = contents.get(signature.contents()) else {
                continue;
            };
            // A document time stamp certifies nothing.
            let certifies = matches!(signature.content(), SignatureContent::Cms(_));
            origins.entry(*contents).or_insert_with(|| Origin {
                revisions,
                certification: signature.certification().filter(|_| certifies),
            });
        }
    }
    origins
}

impl Origin {
    /// The changes after the signature that its limits do not allow.
    pub(super) fn not_allowed(self, revisions: &[Revision]) -> Vec<FindingKind> {
        let (permission, rule) = match self.certification {
            // A /P that the standard does not define allows as little as 1.
            Some(level) => (
                permission(level).unwrap_or(1),
                ChangeRule::Certification(level),
            ),
            None => (3, ChangeRule::General),
        };
        let mut kinds = Vec::new();
        for (at, revision) in revisions.iter().enumerate().skip(self.revisions) {
            let changes = revision.changes().unwrap_or_default();
            for change in changes {
                if lowest_permission(change, changes).is_none_or(|lowest| lowest > permission) {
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
        | Change::Unrecognized { .. } => None,
    }
}
