//! What `Document::validate` finds of the changes after each signature and document time stamp.

use crate::cades_validate::NOW;
use crate::common;
use crate::pades_revisions::{ROOT, update};
use crate::pades_warnings::{BYTE_RANGE, SPACE, fill};

use common::foreign::{Foreign, cms};
use common::pades::sign;
use common::pdf::{PdfBuilder, one_page};
use common::token::Token;
use rades::pades::{CertificationLevel, Change, Document, Options, Routine};
use rades::validation::{ChangeRule, Context, Finding, FindingKind, Indication};

const FIELD: &str = "/Type /Annot /Subtype /Widget /FT /Sig /T (Other) /Rect [0 0 0 0] /P 3 0 R /F 132";
const TEXT: &str = "/FT /Tx /T (Other)";
const TREE: &str = "/StructTreeRoot << /K [] >>";
const RESOURCES: &str = "/DA (/Helv 0 Tf)";
const TWO_FIELDS: &str = "<< /Fields [4 0 R 7 0 R] /SigFlags 3 >>";
const OTHER_SIGNATURE: &str = "<< /SubFilter /ETSI.CAdES.detached /Contents <3001> >>";

/// The index of the revision, the change and the rule of a finding.
pub type NotAllowed = (usize, Change, ChangeRule);
pub type Objects = Vec<(u32, String)>;

fn not_allowed(findings: &[Finding]) -> Vec<NotAllowed> {
    let found = findings.iter().filter_map(|finding| match finding.kind() {
        FindingKind::ChangeNotAllowed {
            revision,
            change,
            rule,
        } => Some((*revision, change.clone(), *rule)),
        _ => None,
    });
    found.collect()
}

/// The changes not allowed of each signature and then of each document time stamp.
pub fn judged(pdf: &[u8]) -> Vec<(String, Vec<NotAllowed>)> {
    let report = Document::open(pdf).unwrap().validate(&Context::new(NOW));
    let signatures = report.signatures().iter();
    let signatures = signatures.map(|(name, node)| (name.clone(), not_allowed(node.findings())));
    let stamps = report.document_time_stamps().iter();
    let stamps = stamps.map(|(name, stamp)| (name.clone(), not_allowed(stamp.findings())));
    signatures.chain(stamps).collect()
}

pub fn reference(p: &str) -> String {
    format!("/Reference [<< /TransformMethod /DocMDP /TransformParams << {p} >> >>]")
}

/// A PDF with a signature in the field `Foreign`, object 4, with these entries. The form is 6.
pub fn signed(entries: &str) -> PdfBuilder {
    let entries = format!("/M (D:20261021120000Z) {entries}");
    let foreign = Foreign {
        entries: &entries,
        ..Foreign::default()
    };
    PdfBuilder::after(foreign.build(cms))
}

fn with(pdf: PdfBuilder, objects: &Objects) -> PdfBuilder {
    let objects: Vec<_> = objects.iter().map(|(n, body)| (*n, body.as_str())).collect();
    update(pdf, &objects)
}

fn catalog(more: &str) -> (u32, String) {
    (1, format!("<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R {more} >>"))
}

fn form(more: &str) -> (u32, String) {
    (6, TWO_FIELDS.replace(">>", &format!("{more} >>")))
}

pub fn unrecognized(path: &str) -> Change {
    let path = path.split('/').map(str::to_owned).collect();
    Change::Unrecognized { path }
}

/// Revisions, the changes of the last one and the lowest `/P` that allows them.
struct Case(Vec<Objects>, Vec<Change>, Option<u8>);

fn tree(kids: &str, count: usize) -> String {
    format!("<< /Type /Pages /Kids [{kids}] /Count {count} >>")
}

fn page(more: &str) -> String {
    let page = "/Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >>";
    format!("<< {page} {more} >>")
}

/// A second page, with what the first one has.
fn two_pages() -> Objects {
    vec![(2, tree("3 0 R 9 0 R", 2)), (9, page(""))]
}

/// A revision of each kind of change.
fn cases() -> Vec<Case> {
    let other = || "Other".to_owned();
    let empty = || (7, format!("<< {FIELD} >>"));
    let filled = || (7, format!("<< {FIELD} /V 8 0 R >>"));
    let signature = || (8, OTHER_SIGNATURE.to_owned());
    let token = common::hex(&Token::of("content", "tsa").sign());
    let token = || (8, format!("<< /SubFilter /ETSI.RFC3161 /Contents <{token}> >>"));
    let stamped = Change::DocumentTimeStampAdded { field: other() };
    let field_added = Change::SignatureFieldAdded { field: other() };
    let signature_added = |new_field| Change::SignatureAdded {
        field: other(),
        new_field,
    };
    let (one, two) = ("/DSS << /Certs [1] >>", "/DSS << /Certs [1 2] >>");
    let mut cases = vec![
        Case(vec![vec![catalog(one)]], vec![Change::ValidationDataAdded], Some(1)),
        Case(
            vec![vec![catalog(one)], vec![catalog(two)]],
            vec![Change::ValidationDataReplaced],
            Some(1),
        ),
        Case(
            vec![vec![catalog(one)], vec![catalog("")]],
            vec![Change::ValidationDataRemoved],
            Some(1),
        ),
        Case(vec![vec![form(""), filled(), token()]], vec![stamped.clone()], Some(1)),
        Case(
            vec![vec![catalog(TREE), form(RESOURCES), filled(), token()]],
            vec![stamped, Change::FormResources, Change::StructureTree],
            Some(1),
        ),
        Case(vec![vec![form(""), filled(), signature()]], vec![signature_added(true)], Some(2)),
        Case(
            vec![vec![form(""), empty()], vec![filled(), signature()]],
            vec![signature_added(false)],
            Some(2),
        ),
        Case(vec![vec![form(""), empty()]], vec![field_added.clone()], Some(2)),
        Case(
            vec![vec![catalog(TREE), form(RESOURCES), empty()]],
            vec![field_added, Change::FormResources, Change::StructureTree],
            Some(2),
        ),
        Case(vec![vec![(3, page("/Rotate 90"))]], vec![Change::PageAltered { page: 1 }], None),
        Case(vec![two_pages()], vec![Change::PageAdded { page: 2 }], None),
        Case(
            vec![two_pages(), vec![(2, tree("3 0 R", 1))]],
            vec![Change::PageRemoved { page: 2 }],
            None,
        ),
        Case(vec![vec![catalog("/Extra 1")]], vec![unrecognized("Extra")], None),
        Case(vec![vec![catalog(TREE)]], vec![unrecognized("StructTreeRoot")], None),
    ];
    let text = |more: &str| (7, format!("<< {TEXT} {more} >>"));
    let brought = || vec![catalog(TREE), form(RESOURCES)];
    let xfa = |value| form(&format!("/XFA ({value})"));
    let form_filled = Change::FieldFilled { field: other() };
    let redrawn = Change::FieldAppearanceChanged { field: other() };
    let text_added = Change::FieldAdded { field: other() };
    for (before, after, change, lowest) in [
        (Some(vec![form(""), text("")]), text("/V (One)"), form_filled, 2),
        (Some(vec![form(""), text("")]), text("/AS /On"), redrawn, 3),
        (None, text("/V (One)"), text_added, 3),
    ] {
        let mut revisions: Vec<_> = before.into_iter().collect();
        revisions.push(vec![form(""), after.clone()]);
        cases.push(Case(revisions.clone(), vec![change.clone()], Some(lowest)));
        revisions.pop();
        revisions.push([brought(), vec![after]].concat());
        let changes = vec![change, Change::FormResources, Change::StructureTree];
        cases.push(Case(revisions, changes, Some(lowest)));
    }
    let data = vec![vec![xfa("One")], vec![xfa("Two")]];
    cases.push(Case(data, vec![unrecognized("AcroForm/XFA")], None));
    for (entry, routine) in [
        ("/Metadata << >>", Routine::Metadata),
        ("/Version /2.0", Routine::Version),
        ("/Extensions << >>", Routine::Extensions),
        ("/PieceInfo << >>", Routine::PieceInfo),
    ] {
        cases.push(Case(vec![vec![catalog(entry)]], vec![Change::Routine(routine)], Some(1)));
    }
    cases
}

/// The changes of the last of these revisions after `pdf`, and the findings about them.
pub fn last(pdf: PdfBuilder, revisions: &[Objects]) -> (Vec<Change>, Vec<(Change, ChangeRule)>) {
    let pdf = revisions.iter().fold(pdf, with).build();
    let last = revisions.len() - 1;
    let listed = Document::open(&pdf).unwrap().revisions_after_signing();
    let judged = judged(&pdf);
    let (name, found) = &judged[0];
    assert_eq!(name, "Foreign");
    let found = found.iter().filter(|(revision, ..)| *revision == last);
    let found = found.map(|(_, change, rule)| (change.clone(), *rule));
    (listed[last].changes().unwrap().to_vec(), found.collect())
}

#[test]
fn each_kind_of_change_is_judged_by_its_row_and_the_column_of_the_signature() {
    use CertificationLevel::{Annotations, FormFilling, NoChanges, Unknown};
    let certified = |p: u8, level| (reference(&format!("/P {p}")), p, ChangeRule::Certification(level));
    let columns = [
        certified(1, NoChanges),
        certified(2, FormFilling),
        certified(3, Annotations),
        (String::new(), 3, ChangeRule::General),
        (reference(""), 2, ChangeRule::Certification(FormFilling)),
        (reference("/P 0"), 1, ChangeRule::Certification(Unknown(0))),
        (reference("/P 4"), 1, ChangeRule::Certification(Unknown(4))),
    ];
    for Case(revisions, expected, lowest) in cases() {
        for (entries, permission, rule) in &columns {
            let (changes, found) = last(signed(entries), &revisions);
            assert_eq!(changes, expected);
            let allowed = lowest.is_some_and(|lowest| lowest <= *permission);
            let broken = expected.iter().filter(|_| !allowed);
            let broken: Vec<_> = broken.map(|change| (change.clone(), *rule)).collect();
            assert_eq!(found, broken, "{entries}");
        }
    }
}

#[test]
fn the_information_dictionary_is_routine_under_any_certification() {
    let pdf = signed(&reference("/P 1")).object(7, "<< /Producer (Another) >>");
    let pdf = pdf.table(&format!("{ROOT} /Info 7 0 R")).build();
    let revisions = Document::open(&pdf).unwrap().revisions_after_signing();
    let information = Change::Routine(Routine::Information);
    assert_eq!(revisions[0].changes(), Ok(&[information][..]));
    assert_eq!(judged(&pdf), [("Foreign".to_owned(), vec![])]);
}

#[test]
fn a_change_not_allowed_leaves_the_rest_of_the_report() {
    let pdf = signed("");
    let changed = with(pdf.clone(), &vec![catalog("/Extra 1")]).build();
    let report = |pdf: &[u8]| Document::open(pdf).unwrap().validate(&Context::new(NOW));
    let (before, after) = (report(&pdf.build()), report(&changed));
    let (before, after) = (&before.signatures()[0].1, &after.signatures()[0].1);
    let (added, others) = after.findings().split_last().unwrap();
    assert_eq!(others, before.findings());
    assert!(after.verdict().causes().contains(added));
    assert!(!matches!(after.verdict().indication(), Indication::TotalFailed(_)));
    assert_eq!(after.summary(), before.summary());
}

#[test]
fn the_certification_that_judges_is_that_of_the_revision_of_the_signature() {
    let original = signed(&reference("/P 1"));
    let bytes = original.clone().build();
    let text: String = bytes.iter().map(|b| char::from(*b)).collect();
    let dictionary = text.split_once("5 0 obj\n").unwrap().1;
    let dictionary = dictionary.split_once("\nendobj").unwrap().0;
    let laxer = dictionary.replace("/P 1", "/P 3");
    let pdf = with(original, &vec![(5, laxer)]);
    let empty = vec![form(""), (7, format!("<< {FIELD} >>"))];
    let judged = judged(&with(pdf, &empty).build());
    let rule = ChangeRule::Certification(CertificationLevel::NoChanges);
    let added = Change::SignatureFieldAdded {
        field: "Other".to_owned(),
    };
    assert!(judged[0].1.contains(&(1, added, rule)), "{judged:?}");
    assert!(judged[0].1.iter().all(|(.., broken)| *broken == rule));
}

/// The catalog of a PDF that rades signed, whose field is 5, with these fields and entries.
pub fn catalog_of(fields: &str, more: &str) -> (u32, String) {
    let form = format!("<< /Fields [{fields}] /SigFlags 3 >>");
    let extensions = "/Extensions << /ADBE << /BaseVersion /1.7 /ExtensionLevel 8 >> >>";
    (1, format!("<< /Type /Catalog /Pages 2 0 R /AcroForm {form} {extensions} {more} >>"))
}

pub fn golden(name: &str, pdf: &[u8]) {
    common::assert_golden(&format!("pades/not-allowed-{name}.pdf"), pdf);
}

#[test]
fn only_what_came_before_a_change_has_its_finding() {
    let pdf = sign(&one_page("", &[]).build(), &Options::default());
    let changed = with(PdfBuilder::after(pdf), &vec![catalog_of("5 0 R", "/Extra 1")]).build();
    let twice = sign(&changed, &Options::default());
    golden("between-signatures", &twice);
    let finding = (0, unrecognized("Extra"), ChangeRule::General);
    let expected = [
        ("Signature1".to_owned(), vec![finding.clone()]),
        ("Signature2".to_owned(), vec![]),
    ];
    assert_eq!(judged(&twice), expected);

    // The same change again, undone and redone, is one of another revision.
    let undone = with(PdfBuilder::after(changed), &vec![catalog_of("5 0 R", "")]);
    let redone = with(undone, &vec![catalog_of("5 0 R", "/Extra 1")]).build();
    let findings = [0, 1, 2].map(|revision| (revision, finding.1.clone(), finding.2));
    assert_eq!(judged(&redone), [("Signature1".to_owned(), findings.to_vec())]);
}

#[test]
fn a_document_time_stamp_is_judged_by_the_general_rule() {
    let stamped = |name: &str| PdfBuilder::after(common::read(&format!("pades/{name}.pdf")));
    // Its catalog has the certification, whose signature is 4.
    let perms = "/Perms << /DocMDP 4 0 R >>";
    let changed = with(stamped("bt-doc-certified"), &vec![catalog_of("5 0 R 7 0 R", &format!("{perms} /Extra 1"))]);
    let judged = judged(&changed.build());
    let rules = |at: usize| {
        let about_extra = |found: &&NotAllowed| found.1 == unrecognized("Extra");
        let found = judged[at].1.iter().filter(about_extra);
        found.map(|(at, _, rule)| (*at, *rule)).collect::<Vec<_>>()
    };
    let certified = ChangeRule::Certification(CertificationLevel::NoChanges);
    assert_eq!(rules(0), [(1, certified)]);
    assert_eq!(rules(1), [(1, ChangeRule::General)]);
}

#[test]
fn what_a_certification_forbids_matches_its_golden_vectors() {
    let certify = |pdf: &[u8], level| PdfBuilder::after(sign(pdf, &Options::default().certify(level)));
    let blank = one_page("", &[]).build();
    let page = |annotations: &str| {
        let page = "/Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >>";
        (3, format!("<< {page} /Annots [{annotations}] >>"))
    };
    let perms = "/Perms << /DocMDP 4 0 R >>";
    let with_other = catalog_of("5 0 R 7 0 R", perms);
    let signature = format!(
        "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached \
         /M (D:20261021120000Z) /ByteRange {BYTE_RANGE} /Contents <{}> >>",
        "0".repeat(SPACE * 2)
    );
    let no_changes = CertificationLevel::NoChanges;
    let field = || "Other".to_owned();
    let check = |name: &str, pdf: &[u8], level, expected: &[Change]| {
        golden(name, pdf);
        let rule = ChangeRule::Certification(level);
        let expected = expected.iter().map(|change| (0, change.clone(), rule));
        let judged = judged(pdf);
let (_, found) = judged.iter().find(|(field, _)| field == "Signature1").unwrap();
assert_eq!(*found, expected.collect::<Vec<_>>(), "{name}");
    };

    let filled = (7, format!("<< {FIELD} /V 8 0 R >>"));
    let new = vec![with_other.clone(), page("5 0 R 7 0 R"), filled, (8, signature.clone())];
    let pdf = fill(&with(certify(&blank, no_changes), &new).build());
    let added = |new_field| Change::SignatureAdded { field: field(), new_field };
    check("certified-1-signature", &pdf, no_changes, &[added(true)]);

    let empty = one_page(
        "/AcroForm << /Fields [4 0 R] >>",
        &[(3, &page("4 0 R").1), (4, &format!("<< {FIELD} >>"))],
    );
    let certified = certify(&empty.build(), no_changes);
    let existing = vec![(4, format!("<< {FIELD} /V 8 0 R >>")), (8, signature)];
    let pdf = fill(&with(certified, &existing).build());
    check("certified-1-existing-field", &pdf, no_changes, &[added(false)]);

    let tree = catalog_of("5 0 R 7 0 R", &format!("{perms} /StructTreeRoot << /Type /StructTreeRoot >>"));
    let tree = (1, tree.1.replace("/SigFlags 3", "/SigFlags 3 /DA (/Helv 0 Tf 0 g)"));
    let tagged = vec![tree, page("5 0 R 7 0 R"), (7, format!("<< {FIELD} >>"))];
    let pdf = with(certify(&blank, no_changes), &tagged).build();
    let brought = [
        Change::SignatureFieldAdded { field: field() },
        Change::FormResources,
        Change::StructureTree,
    ];
    check("certified-1-empty-field-tagged", &pdf, no_changes, &brought);

    for (p, level) in [
        (1, no_changes),
        (2, CertificationLevel::FormFilling),
        (3, CertificationLevel::Annotations),
    ] {
        let extra = catalog_of("5 0 R", &format!("{perms} /Extra 1"));
        let pdf = with(certify(&blank, level), &vec![extra]).build();
        let name = format!("certified-{p}-unrecognized");
        check(&name, &pdf, level, &[unrecognized("Extra")]);
    }
}
