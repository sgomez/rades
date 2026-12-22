//! The findings about scripts, actions, attachments, optional content and output intents.

use crate::common;
use crate::pades_revisions::update;
use crate::pades_validate_changes::{golden, judged, last, reference, signed};

use common::pades::sign;
use common::pdf::{PdfBuilder, one_page};
use rades::pades::{CertificationLevel, Change, Edit, Options};
use rades::validation::ChangeRule;

const PERMS: &str = "/Perms << /DocMDP 4 0 R >>";
const EXTENSIONS: &str = "/Extensions << /ADBE << /BaseVersion /1.7 /ExtensionLevel 8 >> >>";
const SCRIPT: &str = "/Names << /JavaScript << /Names [(a) << /S /JavaScript /JS (app.alert\\(1\\)) >>] >> >>";
const ATTACHMENT: &str = "/Names << /EmbeddedFiles << /Names [(a) << /Type /Filespec /F (a.txt) >>] >> >>";
const CONTENT: &str = "/OCProperties << /OCGs [] /D << >> >>";
const INTENT: &str = "/OutputIntents [<< /Type /OutputIntent /S /GTS_PDFA1 /OutputConditionIdentifier (sRGB) >>]";

#[test]
fn no_certification_allows_any_of_them() {
    use CertificationLevel::{Annotations, FormFilling, NoChanges};
    let columns = [
        (reference("/P 1"), ChangeRule::Certification(NoChanges)),
        (reference("/P 2"), ChangeRule::Certification(FormFilling)),
        (reference("/P 3"), ChangeRule::Certification(Annotations)),
        (String::new(), ChangeRule::General),
    ];
    for (entry, change) in [
        (SCRIPT, Change::Script(Edit::Added)),
        ("/OpenAction [3 0 R /Fit]", Change::AutomaticAction(Edit::Added)),
        (ATTACHMENT, Change::Attachment(Edit::Added)),
        (CONTENT, Change::OptionalContent(Edit::Added)),
        (INTENT, Change::OutputIntent(Edit::Added)),
    ] {
        let catalog = format!("<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R {entry} >>");
        for (entries, rule) in &columns {
            let (changes, found) = last(signed(entries), &[vec![(1, catalog.clone())]]);
            assert_eq!(changes, std::slice::from_ref(&change));
            assert_eq!(found, [(change.clone(), *rule)], "{entries}");
        }
    }
}

/// A blank PDF certified by rades, whose field is 5, with these entries added to its catalog and
/// these objects.
fn certified(level: CertificationLevel, more: &str, objects: &[(u32, &str)]) -> Vec<u8> {
    let blank = one_page("", &[]).build();
    let pdf = sign(&blank, &Options::default().certify(level));
    let form = "/AcroForm << /Fields [5 0 R] /SigFlags 3 >>";
    let catalog = format!("<< /Type /Catalog /Pages 2 0 R {form} {EXTENSIONS} {PERMS} {more} >>");
    let objects = [&[(1, catalog.as_str())], objects].concat();
    update(PdfBuilder::after(pdf), &objects).build()
}

#[test]
fn what_a_certification_forbids_of_them_matches_its_golden_vectors() {
    use CertificationLevel::{Annotations, FormFilling, NoChanges};
    let check = |name: &str, level, pdf: &[u8], change: Change| {
        golden(name, pdf);
        let found = vec![(0, change, ChangeRule::Certification(level))];
        assert_eq!(judged(pdf), [("Signature1".to_owned(), found)], "{name}");
    };
    for (name, level, entry, change) in [
        ("certified-1-script", NoChanges, SCRIPT, Change::Script(Edit::Added)),
        ("certified-2-open-action", FormFilling, "/OpenAction [3 0 R /Fit]", Change::AutomaticAction(Edit::Added)),
        ("certified-3-script", Annotations, SCRIPT, Change::Script(Edit::Added)),
        ("certified-3-attachment", Annotations, ATTACHMENT, Change::Attachment(Edit::Added)),
        ("certified-3-optional-content", Annotations, CONTENT, Change::OptionalContent(Edit::Added)),
        ("certified-3-output-intent", Annotations, INTENT, Change::OutputIntent(Edit::Added)),
    ] {
        check(name, level, &certified(level, entry, &[]), change);
    }

    // The annotation is allowed, its action is not.
    let page = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> \
                /Annots [5 0 R 20 0 R] >>";
    let note = "<< /Type /Annot /Subtype /Highlight /Rect [10 10 50 50] /F 4 \
                /AA << /E << /S /URI /URI (https://example.org) >> >> >>";
    let pdf = certified(Annotations, "", &[(3, page), (20, note)]);
    let action = Change::AutomaticAction(Edit::Added);
    check("certified-3-action", Annotations, &pdf, action);
}
