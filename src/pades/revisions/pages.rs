//! Pages that a revision adds, removes or alters.

use super::State;
use super::change::Change;
use super::classify::Findings;
use crate::pdf::{self, PdfError};

/// Gives the index in `before` of each page of `after` that was there.
pub(super) fn find(
    before: &State<'_>,
    after: &State<'_>,
    findings: &mut Findings,
) -> Result<Option<Vec<Option<usize>>>, PdfError> {
    // Without both page trees, what differs in them is unrecognized.
    let Some(pages) = pdf::compare_pages(&before.reader(), &after.reader())? else {
        return Ok(None);
    };
    let removed = pages.removed.into_iter();
    let added = pages.added.into_iter();
    let altered = pages.altered.into_iter();
    let changes = removed
        .map(|page| Change::PageRemoved { page: page + 1 })
        .chain(added.map(|page| Change::PageAdded { page: page + 1 }))
        .chain(altered.map(|page| Change::PageAltered { page: page + 1 }));
    findings.changes.extend(changes);
    findings.rules.pair_pages(pages.partners);
    Ok(Some(pages.paired))
}
