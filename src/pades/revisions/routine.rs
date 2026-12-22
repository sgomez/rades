//! What a save updates on its own, validation data, and what only comes with other changes.

use super::State;
use super::change::{Change, Routine};
use super::classify::{Findings, Part};
use crate::pdf::{self, Cursor, PdfError, Spot};

const OF_CATALOG: [(&str, Part); 6] = [
    ("DSS", Part::ValidationData),
    ("StructTreeRoot", Part::StructureTree),
    ("Metadata", Part::Routine(Routine::Metadata)),
    ("Version", Part::Routine(Routine::Version)),
    ("Extensions", Part::Routine(Routine::Extensions)),
    ("PieceInfo", Part::Routine(Routine::PieceInfo)),
];
const OF_FORM: [(&str, Part); 3] = [
    ("SigFlags", Part::SignatureFlags),
    ("DR", Part::FormResources),
    ("DA", Part::FormResources),
];
const OF_PAGE: [(&str, Part); 5] = [
    ("Metadata", Part::Routine(Routine::Metadata)),
    ("PieceInfo", Part::Routine(Routine::PieceInfo)),
    // Required with /PieceInfo, whose dates are compared with it.
    ("LastModified", Part::Routine(Routine::PieceInfo)),
    // A tagged PDF gets them with the first field or annotation of the page.
    ("StructParents", Part::StructureTree),
    ("Tabs", Part::StructureTree),
];

pub(super) fn find(after: &State<'_>, findings: &mut Findings) -> Result<(), PdfError> {
    let reader = after.reader();
    let catalog = Cursor::catalog(&reader)?;
    for (key, part) in OF_CATALOG {
        findings.rules.set_apart(catalog.entry(key), part);
    }
    if let Some(form) = catalog.child(&reader, "AcroForm")? {
        for (key, part) in OF_FORM {
            findings.rules.set_apart(form.entry(key), part);
        }
    }
    if let Some(names) = catalog.child(&reader, "Names")? {
        findings
            .rules
            .set_apart(names.entry("AP"), Part::FormResources);
    }
    // Without its pages, a change in them is unrecognized.
    let pages = pdf::pages(&reader, &after.pdf.catalog).unwrap_or_default();
    for page in pages {
        for (key, part) in OF_PAGE {
            findings.rules.set_apart(Spot::entry(page.id, key), part);
        }
    }
    Ok(())
}

/// The change of validation data that differs.
pub(super) fn validation_data(before: &State<'_>, after: &State<'_>) -> Result<Change, PdfError> {
    let has = |state: &State<'_>| -> Result<bool, PdfError> {
        Ok(state.reader().lookup(&state.pdf.catalog, "DSS")?.is_some())
    };
    Ok(match (has(before)?, has(after)?) {
        (false, _) => Change::ValidationDataAdded,
        (true, true) => Change::ValidationDataReplaced,
        (true, false) => Change::ValidationDataRemoved,
    })
}
