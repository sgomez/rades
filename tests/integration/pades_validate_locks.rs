//! What `Document::validate` finds of the changes that break the field locks of a signature.

use crate::cades_validate::NOW;
use crate::common;
use crate::pades_revisions::update;
use crate::pades_revisions_fields::unrecognized;
use crate::pades_validate_changes::{NotAllowed, judged, reference};
use crate::pades_warnings::{BYTE_RANGE, SPACE, fill};

use common::pdf::{PdfBuilder, one_page};
use common::token::Token;
use rades::pades::{CertificationLevel, Change, Document, Edit, PdfError};
use rades::validation::{ChangeRule, Context, FindingKind, Indication, SubIndication};

pub const FIELDS: &str = "<< /Fields [4 0 R 6 0 R 7 0 R 9 0 R] /SigFlags 3 >>";
pub const PAGE: &str = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>";
const ALL: &str = "/Action /All";

pub type Objects<'a> = &'a [(u32, &'a str)];

/// A PDF with a signature in the field `Approval`, whose field and signature have these entries,
/// the text field `Notes` (6), the group `Form` (7) with the text field `Name` (8) and the empty
/// signature field `Review` (9). The form is 10.
pub fn signed(field: &str, signature: &str) -> PdfBuilder {
    let field = format!("<< /FT /Sig /T (Approval) /V 5 0 R {field} >>");
    let signature = dictionary(signature);
    let pdf = one_page(
        "/AcroForm 10 0 R",
        &[
            (4, &field),
            (5, &signature),
            (6, "<< /FT /Tx /T (Notes) >>"),
            (7, "<< /T (Form) /Kids [8 0 R] >>"),
            (8, "<< /FT /Tx /T (Name) /Parent 7 0 R >>"),
            (9, "<< /FT /Sig /T (Review) >>"),
            (10, FIELDS),
        ],
    );
    PdfBuilder::after(fill(&pdf.build()))
}

/// A signature dictionary with these entries, to be filled.
pub fn dictionary(entries: &str) -> String {
    format!(
        "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached \
         /M (D:20261021120000Z) {entries} /ByteRange {BYTE_RANGE} /Contents <{}> >>",
        "0".repeat(SPACE * 2)
    )
}

pub fn lock(entries: &str) -> String {
    format!("/Lock << /Type /SigFieldLock {entries} >>")
}

fn field_mdp(entries: &str) -> String {
    format!("/Reference [<< /TransformMethod /FieldMDP /TransformParams << {entries} >> >>]")
}

/// The findings about changes of the signature in `Approval` after this revision.
pub fn of_approval(pdf: PdfBuilder, objects: Objects<'_>) -> Vec<NotAllowed> {
    let judged = judged(&update(pdf, objects).build());
    let found = judged.into_iter().find(|(name, _)| name == "Approval");
    found.unwrap().1
}

fn locked(change: Change) -> NotAllowed {
    (0, change, ChangeRule::Lock)
}

fn filled(field: &str) -> Change {
    let field = field.to_owned();
    Change::FieldFilled { field }
}

const NOTES: (u32, &str) = (6, "<< /FT /Tx /T (Notes) /V (One) >>");
const NAME: (u32, &str) = (8, "<< /FT /Tx /T (Name) /Parent 7 0 R /V (One) >>");

#[test]
fn a_change_to_a_field_that_a_lock_reaches_is_a_finding() {
    for (entries, notes, name) in [
        (ALL, true, true),
        ("/Action /Include /Fields [(Notes)]", true, false),
        ("/Action /Include /Fields [(Form)]", false, true),
        ("/Action /Include /Fields [(Form.Name)]", false, true),
        ("/Action /Include /Fields [(Fo) (Name)]", false, false),
        ("/Action /Exclude /Fields [(Notes)]", false, true),
        ("/Action /Exclude /Fields [(Form)]", true, false),
        ("/Action /Exclude /Fields []", true, true),
    ] {
        // Whether the signature applies it or not.
        for (field, signature) in [(lock(entries), String::new()), (String::new(), field_mdp(entries))] {
            for (object, change, reached) in
                [(NOTES, filled("Notes"), notes), (NAME, filled("Form.Name"), name)]
            {
                let found = of_approval(signed(&field, &signature), &[object]);
                let expected: Vec<_> = reached.then(|| locked(change)).into_iter().collect();
                assert_eq!(found, expected, "{field}{signature}");
            }
        }
    }
}

#[test]
fn every_lock_of_a_signature_counts_and_a_change_has_one_finding() {
    let field = lock("/Action /Include /Fields [(Notes)]");
    let signature = field_mdp("/Action /Include /Fields [(Notes) (Form)]");
    let found = of_approval(signed(&field, &signature), &[NOTES, NAME]);
    assert_eq!(found, [locked(filled("Notes")), locked(filled("Form.Name"))]);
}

#[test]
fn what_rades_does_not_recognize_in_a_locked_field_breaks_the_lock() {
    let general = |change: &Change| (0, change.clone(), ChangeRule::General);
    let include = lock("/Action /Include /Fields [(Notes) (Form.Name)]");
    for (object, path) in [
        ((6, "<< /FT /Tx /T (Notes) /TU (Pay) >>"), "AcroForm/Fields/1/TU"),
        ((8, "<< /FT /Tx /T (Name) /Parent 7 0 R /TU (Pay) >>"), "AcroForm/Fields/2/Kids/0/TU"),
    ] {
        let change = unrecognized(path);
        let found = of_approval(signed(&include, ""), &[object]);
        assert_eq!(found, [general(&change), locked(change.clone())], "{path}");
        let unlocked = lock("/Action /Include /Fields []");
        let found = of_approval(signed(&unlocked, ""), &[object]);
        assert_eq!(found, [general(&change)], "{path}");
    }
    // A locked field that is gone.
    let fields = FIELDS.replace("6 0 R ", "");
    let found = of_approval(signed(&include, ""), &[(10, &fields)]);
    assert!(found.iter().any(|(.., rule)| *rule == ChangeRule::Lock), "{found:?}");
    let found = of_approval(signed(&lock("/Action /Include /Fields [(Form)]"), ""), &[(10, &fields)]);
    assert!(found.iter().all(|(.., rule)| *rule == ChangeRule::General), "{found:?}");
}

#[test]
fn the_p_of_a_lock_allows_what_that_of_a_certification_does() {
    let annotated = PAGE.replace(">> >>", ">> /Annots [11 0 R] >>");
    let annotation: Objects<'_> = &[(3, &annotated), (11, "<< /Subtype /Text /Rect [0 0 9 9] >>")];
    let fill: Objects<'_> = &[NOTES];
    let routine: Objects<'_> = &[(1, "<< /Type /Catalog /Pages 2 0 R /AcroForm 10 0 R /Version /2.0 >>")];
    for (p, forbidden) in [
        ("/P 1", [true, true, false]),
        ("/P 2", [true, false, false]),
        ("/P 3", [false, false, false]),
        ("/P 0", [true, true, false]),
        ("/P 4", [true, true, false]),
        ("", [false, false, false]),
    ] {
        let field = lock(&format!("/Action /Include /Fields [] {p}"));
        for (objects, forbidden) in [annotation, fill, routine].into_iter().zip(forbidden) {
            let found = of_approval(signed(&field, ""), objects);
            assert_eq!(found.len(), usize::from(forbidden), "{p}: {found:?}");
            assert!(found.iter().all(|(.., rule)| *rule == ChangeRule::Lock), "{found:?}");
        }
    }
}

#[test]
fn a_change_that_breaks_the_certification_and_a_lock_has_a_finding_for_each() {
    let certified = reference("/P 1");
    let both = certified.replace(">>]", &format!(">> << /TransformMethod /FieldMDP /TransformParams << {ALL} >> >>]"));
    let found = of_approval(signed("", &both), &[NOTES]);
    let level = ChangeRule::Certification(CertificationLevel::NoChanges);
    assert_eq!(found, [(0, filled("Notes"), level), locked(filled("Notes"))]);
}

#[test]
fn signing_in_a_locked_field_is_a_finding_but_not_a_document_time_stamp() {
    let review = (9, "<< /FT /Sig /T (Review) /V 11 0 R >>");
    let signature = (11, "<< /SubFilter /ETSI.CAdES.detached /Contents <3001> >>");
    let added = Change::SignatureAdded {
        field: "Review".to_owned(),
        new_field: false,
    };
    let found = of_approval(signed(&lock(ALL), ""), &[review, signature]);
    assert_eq!(found, [locked(added)]);

    let token = common::hex(&Token::of("content", "tsa").sign());
    let stamp = format!("<< /SubFilter /ETSI.RFC3161 /Contents <{token}> >>");
    let found = of_approval(signed(&lock(&format!("{ALL} /P 1")), ""), &[review, (11, &stamp)]);
    assert_eq!(found, []);
}

#[test]
fn the_locks_that_judge_are_those_of_the_revision_of_the_signature() {
    let free = "<< /FT /Sig /T (Approval) /V 5 0 R >>";
    let found = of_approval(signed(&lock(ALL), ""), &[(4, free), NOTES]);
    assert!(found.contains(&locked(filled("Notes"))), "{found:?}");

    let added = format!("<< /FT /Sig /T (Approval) /V 5 0 R {} >>", lock(ALL));
    let found = of_approval(signed("", ""), &[(4, &added), NOTES]);
    assert!(found.iter().all(|(.., rule)| *rule == ChangeRule::General), "{found:?}");
}

#[test]
fn a_lock_that_cannot_be_read_is_a_finding_of_its_own() {
    for (field, signature, error) in [
        ("/Lock /All".to_owned(), String::new(), PdfError::InvalidEntry("/Lock")),
        (lock(""), String::new(), PdfError::MissingEntry("/Action")),
        (lock(&format!("{ALL} /P /One")), String::new(), PdfError::InvalidEntry("/P")),
        (String::new(), field_mdp("/Action /Some"), PdfError::InvalidEntry("/Action")),
    ] {
        let alone = signed(&field, &signature);
        let changed = update(alone.clone(), &[NOTES]);
        for pdf in [alone, changed] {
            let pdf = pdf.build();
            let document = Document::open(&pdf).unwrap();
            let anchors = [common::certificate("signer-rsa")];
            let report = document.validate(&Context::new(NOW).trust_anchors(&anchors));
            let findings = report.signatures()[0].1.findings();
            let kind = FindingKind::LockUnreadable { error: error.clone() };
            let found = findings.iter().filter(|finding| *finding.kind() == kind);
            assert_eq!(found.count(), 1, "{field}{signature}: {findings:?}");
            let custom = Indication::Indeterminate(SubIndication::Custom);
            assert_eq!(report.signatures()[0].1.verdict().indication(), custom);
        }
    }
    // The lock of the revision of the signature, whatever a later one wrote.
    let pdf = update(signed(&lock(ALL), ""), &[(4, "<< /FT /Sig /T (Approval) /V 5 0 R /Lock /All >>")]);
    assert!(of_approval(pdf, &[NOTES]).contains(&(1, filled("Notes"), ChangeRule::Lock)));
}

/// Checks the findings of the signature of `lock-<of>.pdf` after `change`, and the golden vector.
fn golden(name: &str, of: &str, objects: Objects<'_>, expected: &[(Change, ChangeRule)]) {
    let pdf = PdfBuilder::after(common::read(&format!("pades/{of}.pdf")));
    let mut pdf = update(pdf, objects).build();
    if pdf.windows(BYTE_RANGE.len()).any(|window| window == BYTE_RANGE.as_bytes()) {
        pdf = fill(&pdf);
    }
    common::assert_golden(&format!("pades/not-allowed-{name}.pdf"), &pdf);
    let judged = judged(&pdf);
    let (_, found) = judged.iter().find(|(field, _)| field == "Approval").unwrap();
    let expected = expected.iter().map(|(change, rule)| (0, change.clone(), *rule));
    assert_eq!(*found, expected.collect::<Vec<_>>(), "{name}");
}

#[test]
fn what_a_lock_forbids_matches_its_golden_vectors() {
    let notes: Objects<'_> = &[(6, "<< /FT /Tx /T (Notes) /V (One) >>")];
    for name in ["all", "include"] {
        let change = [(filled("Notes"), ChangeRule::Lock)];
        golden(&format!("locked-{name}"), &format!("lock-{name}"), notes, &change);
    }
    let certified = [(filled("Notes"), ChangeRule::Lock)];
    golden("locked-certified", "lock-certified", notes, &certified);

    let signature = dictionary("");
    let widget = "/Type /Annot /Subtype /Widget /FT /Sig /F 132 /Rect [0 0 0 0] /P 3 0 R";
    let review = format!("<< {widget} /T (Review) /V 20 0 R >>");
    let added = Change::SignatureAdded {
        field: "Review".to_owned(),
        new_field: false,
    };
    let objects: Objects<'_> = &[(5, &review), (20, &signature)];
    golden("locked-field-signed", "lock-all", objects, &[(added, ChangeRule::Lock)]);
}

#[test]
fn the_vectors_with_locks_from_before_give_a_finding_only_for_the_field_added() {
    let level = ChangeRule::Certification(CertificationLevel::NoChanges);
    let notes = Change::FieldAdded {
        field: "Notes".to_owned(),
    };
    let expected = vec![(0, notes.clone(), level), locked(notes)];
    let after = judged(&common::read("pades/field-after-lock.pdf"));
    assert_eq!(after, [("Author".to_owned(), expected)]);
    // The field of its document time stamp breaks no lock.
    let stamped = judged(&common::read("pades/bt-doc-locked-all.pdf"));
    assert!(stamped.iter().all(|(_, found)| found.is_empty()), "{stamped:?}");
}

#[test]
fn a_page_change_breaks_the_p_of_a_lock_as_it_does_a_certification() {
    let taller = PAGE.replace("200 200", "200 300");
    let altered = Change::PageAltered { page: 1 };
    let general = (0, altered.clone(), ChangeRule::General);
    let found = of_approval(signed(&lock(&format!("{ALL} /P 3")), ""), &[(3, &taller)]);
    assert_eq!(found, [general.clone(), locked(altered)]);
    // A page is no field, so the lock alone does not reach it.
    let found = of_approval(signed(&lock(ALL), ""), &[(3, &taller)]);
    assert_eq!(found, [general]);
}

#[test]
fn a_change_that_does_not_name_its_field_breaks_the_lock_that_reaches_it() {
    let text = |more: &str| format!("<< /Subtype /Widget /FT /Tx /T (Notes) /Rect [0 0 9 9] {more} >>");
    let page = |annotations: &str| PAGE.replace(">> >>", &format!(">> /Annots [{annotations}] >>"));
    let order = |body: &str| body.replace("/SigFlags", "/CO [6 0 R] /SigFlags");
    let (aa, script) = (
        text("/AA << /K << /S /URI /URI (a) >> >>"),
        text("/A << /S /JavaScript /JS (a) >>"),
    );
    let (required, moved, form) = (text("/Ff 1"), page(""), order(FIELDS));
    for (object, change) in [
        ((6, &aa), Change::AutomaticAction(Edit::Added)),
        ((6, &script), Change::Script(Edit::Added)),
        ((3, &moved), unrecognized("Pages/Kids/0/Annots/0")),
        ((6, &required), unrecognized("AcroForm/CO/0/Ff")),
    ] {
        for (fields, reached) in [("(Notes)", true), ("(Form)", false)] {
            let lock = lock(&format!("/Action /Include /Fields [{fields}]"));
            let field = format!("<< /FT /Sig /T (Approval) /V 5 0 R {lock} >>");
            let (notes, page) = (text(""), page("6 0 R"));
            let signature = dictionary("");
            let pdf = update(
                one_page("", &[]),
                &[
                    (1, "<< /Type /Catalog /Pages 2 0 R /AcroForm 10 0 R >>"),
                    (3, &page),
                    (4, &field),
                    (5, &signature),
                    (6, &notes),
                    (7, "<< /T (Form) /Kids [8 0 R] >>"),
                    (8, "<< /FT /Tx /T (Name) /Parent 7 0 R >>"),
                    (9, "<< /FT /Sig /T (Review) >>"),
                    (10, &form),
                ],
            );
            let pdf = PdfBuilder::after(fill(&pdf.build()));
            let found = of_approval(pdf, &[(object.0, object.1)]);
            let mut expected = vec![(0, change.clone(), ChangeRule::General)];
            expected.extend(reached.then(|| locked(change.clone())));
            assert_eq!(found, expected, "{fields}");
        }
    }
}

/// The findings after object 8, which the text fields `One` (6) and `Two` (7) share, goes from one
/// body to another; the signature locks `Two`.
fn of_shared(entry: &str, before: &str, after: &str) -> Vec<NotAllowed> {
    let lock = lock("/Action /Include /Fields [(Two)]");
    let approval = format!("<< /FT /Sig /T (Approval) /V 5 0 R {lock} >>");
    let field = |name: &str| format!("<< /Subtype /Widget /FT /Tx /T ({name}) /Rect [0 0 9 9] {entry} >>");
    let signature = dictionary("");
    let objects = [
        (4, &*approval),
        (5, &*signature),
        (6, &*field("One")),
        (7, &*field("Two")),
        (8, before),
        (10, "<< /Fields [4 0 R 6 0 R 7 0 R] >>"),
    ];
    let pdf = PdfBuilder::after(fill(&one_page("/AcroForm 10 0 R", &objects).build()));
    of_approval(pdf, &[(8, after)])
}

#[test]
fn a_change_to_what_two_fields_share_is_held_against_the_lock_of_each() {
    let stream = |body: &str| format!("<< /Length 3 >>\nstream\n{body}\nendstream");
    let look = Change::FieldAppearanceChanged {
        field: "Two".to_owned(),
    };
    let (one, two) = (stream("1 g"), stream("0 g"));
    for entry in ["/AP << /N 8 0 R >>", "/AP << /N << /Off 8 0 R >> >>"] {
        assert_eq!(of_shared(entry, &one, &two), [locked(look.clone())], "{entry}");
    }
    assert_eq!(of_shared("/MK 8 0 R", "<< /CA (1) >>", "<< /CA (2) >>"), [locked(look)]);

    let options = unrecognized("AcroForm/Fields/1/Opt/0");
    let general = (0, options.clone(), ChangeRule::General);
    assert_eq!(of_shared("/Opt 8 0 R", "[(a)]", "[(b)]"), [general, locked(options)]);
    // The date of a widget that does not change its look.
    let dates = of_shared("/M 8 0 R", "(D:2026)", "(D:2027)");
    assert!(dates.contains(&locked(unrecognized("AcroForm/Fields/2/M"))), "{dates:?}");
}

#[test]
fn a_widget_that_leaves_its_page_breaks_its_lock_only_there() {
    let lock = lock("/Action /Include /Fields [(Notes)]");
    let approval = format!("<< /FT /Sig /T (Approval) /V 5 0 R {lock} >>");
    let page = PAGE.replace(">> >>", ">> /Annots 11 0 R >>");
    let signature = dictionary("");
    let objects = [
        (1, "<< /Type /Catalog /Pages 2 0 R /AcroForm 10 0 R /Extra 12 0 R >>"),
        (3, &*page),
        (4, &*approval),
        (5, &*signature),
        (6, "<< /Subtype /Widget /FT /Tx /T (Notes) /Rect [0 0 9 9] >>"),
        (10, "<< /Fields [4 0 R 6 0 R] >>"),
        (11, "[6 0 R]"),
        (12, "1"),
    ];
    let pdf = PdfBuilder::after(fill(&update(one_page("", &[]), &objects).build()));
    let mut found = of_approval(pdf, &[(11, "[]"), (12, "2")]);
    let extra = (0, unrecognized("Extra"), ChangeRule::General);
    assert!(found.contains(&extra), "{found:?}");
    found.retain(|found| *found != extra);
    let gone = unrecognized("Pages/Kids/0/Annots/0");
    assert_eq!(found, [(0, gone.clone(), ChangeRule::General), locked(gone)]);
}
