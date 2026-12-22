//! How `Document::validate` judges an earlier signature or certification altered or removed.

use crate::common;
use crate::pades_validate_changes::{NotAllowed, Objects, judged, last, reference, signed};
use crate::pades_revisions::update;

use common::pades::sign;
use common::pdf::{PdfBuilder, one_page};
use rades::pades::{CertificationLevel, Change, Options, Place, Rect, Stamp};
use rades::validation::ChangeRule;

const LEVELS: [(u8, CertificationLevel); 3] = [
    (1, CertificationLevel::NoChanges),
    (2, CertificationLevel::FormFilling),
    (3, CertificationLevel::Annotations),
];
const BLANK: &str = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>";
const APPEARANCE: &str = "<< /Type /XObject /Subtype /Form /BBox [0 0 90 40] /Resources << >> /Length 24 >>\n\
                          stream\n1 0 0 rg 0 0 90 40 re f \nendstream";

fn altered(field: &str) -> Change {
    let field = field.to_owned();
    Change::SignatureAltered { field }
}

fn removed(field: &str) -> Change {
    let field = field.to_owned();
    Change::SignatureRemoved { field }
}

/// The body of the last object of `pdf` with this number.
fn body(pdf: &[u8], number: u32) -> String {
    let text: String = pdf.iter().map(|b| char::from(*b)).collect();
    let body = text.rsplit_once(&format!("\n{number} 0 obj\n")).unwrap().1;
    body.split_once("\nendobj").unwrap().0.to_owned()
}

/// `pdf` after a revision that changes the text `from` of each of these objects.
pub fn edited(pdf: Vec<u8>, edits: &[(u32, &str, &str)]) -> Vec<u8> {
    let mut objects = Vec::new();
    for (number, from, to) in edits {
        let body = body(&pdf, *number);
        assert!(body.contains(from), "{from} is not in {body}");
        objects.push((*number, body.replacen(from, to, 1)));
    }
    let objects: Vec<_> = objects.iter().map(|(n, body)| (*n, &body[..])).collect();
    update(PdfBuilder::after(pdf), &objects).build()
}

/// Whether the judgement of each signature is these changes, each with its revision and rule.
fn check(name: &str, pdf: &[u8], expected: &[(&str, Vec<NotAllowed>)]) {
    common::assert_golden(&format!("pades/not-allowed-{name}.pdf"), pdf);
    let expected: Vec<_> = expected.iter().map(|(n, found)| ((*n).to_owned(), found.clone())).collect();
    assert_eq!(judged(pdf), expected, "{name}");
}

fn certified(level: CertificationLevel) -> Vec<u8> {
    let options = Options::default().certify(level).reason("Agreed");
    sign(&one_page("", &[]).build(), &options)
}

fn signed_twice() -> Vec<u8> {
    let once = sign(&one_page("", &[]).build(), &Options::default().reason("Agreed"));
    sign(&once, &Options::default())
}

#[test]
fn no_certification_allows_what_a_revision_does_to_an_earlier_signature() {
    let signature = "<< /SubFilter /ETSI.CAdES.detached /Contents <3000> >>";
    let field = "<< /Subtype /Widget /FT /Sig /T (Other) /V 8 0 R /P 3 0 R >>";
    let form = |fields: &str| (6, format!("<< /Fields [{fields}] /SigFlags 3 >>"));
    let second: Objects = vec![
        form("4 0 R 7 0 R"),
        (7, field.to_owned()),
        (8, signature.to_owned()),
    ];
    let reason = signature.replacen("<<", "<< /Reason (Other)", 1);
    let cases = [
        (vec![(8, reason)], altered("Other")),
        (vec![(7, field.replace("/P 3", "/F 2 /P 3"))], altered("Other")),
        (vec![form("4 0 R")], removed("Other")),
    ];
    let columns = LEVELS.map(|(p, level)| (reference(&format!("/P {p}")), ChangeRule::Certification(level)));
    for (entries, rule) in columns.into_iter().chain([(String::new(), ChangeRule::General)]) {
        for (objects, expected) in &cases {
            let revisions = [second.clone(), objects.clone()];
            let (changes, found) = last(signed(&entries), &revisions);
            assert_eq!(changes, std::slice::from_ref(expected));
            assert_eq!(found, [(expected.clone(), rule)], "{entries}");
        }
    }
}

#[test]
fn a_replaced_reason_is_a_finding_on_the_signature_that_has_it() {
    for (p, level) in LEVELS {
        let pdf = edited(certified(level), &[(4, "(Agreed)", "(Refused)")]);
        let finding = (0, altered("Signature1"), ChangeRule::Certification(level));
        check(&format!("certified-{p}-reason"), &pdf, &[("Signature1", vec![finding])]);
    }
}

#[test]
fn a_replaced_stamp_is_a_finding_though_the_signature_verifies() {
    let place = Place::new(0, Rect::new(10.0, 10.0, 100.0, 50.0));
    let options = Options::default().stamp(Stamp::new([place]).text("Approved"));
    let signed = sign(&one_page("", &[]).build(), &options);
    let text: String = signed.iter().map(|b| char::from(*b)).collect();
    let widget = text.split_once("/Subtype /Widget").unwrap().1;
    let shown = widget.split_once("/N ").unwrap().1.split_once(' ').unwrap().0;
    let shown = shown.parse().unwrap();
    let pdf = update(PdfBuilder::after(signed), &[(shown, APPEARANCE)]).build();
    let finding = (0, altered("Signature1"), ChangeRule::General);
    check("stamp-replaced", &pdf, &[("Signature1", vec![finding])]);
}

#[test]
fn an_altered_signature_is_a_finding_on_every_one_before_that_revision() {
    // The fields are 5 and 7.
    let pdf = edited(signed_twice(), &[(5, "/F ", "/TU (Other) /F ")]);
    let pdf = sign(&pdf, &Options::default());
    let finding = (1, altered("Signature1"), ChangeRule::General);
    let expected = [
        ("Signature1", vec![finding.clone()]),
        ("Signature2", vec![finding]),
        ("Signature3", vec![]),
    ];
    check("field-altered", &pdf, &expected);
}

#[test]
fn a_removed_signature_is_a_finding_on_the_others() {
    let pdf = edited(
        signed_twice(),
        &[(1, "/Fields [5 0 R 7 0 R]", "/Fields [7 0 R]"), (3, "5 0 R", "")],
    );
    let finding = (1, removed("Signature1"), ChangeRule::General);
    check("signature-removed", &pdf, &[("Signature2", vec![finding])]);
}

#[test]
fn the_only_signature_removed_is_in_the_list_and_has_no_report() {
    let signed = sign(&one_page("", &[]).build(), &Options::default());
    let catalog = "<< /Type /Catalog /Pages 2 0 R >>";
    let pdf = update(PdfBuilder::after(signed), &[(1, catalog), (3, BLANK)]).build();
    let document = rades::pades::Document::open(&pdf).unwrap();
    let revisions = document.revisions_after_signing();
    let changes: Vec<_> = revisions.iter().map(|r| r.changes().unwrap()).collect();
    let extensions = Change::Routine(rades::pades::Routine::Extensions);
    assert_eq!(changes, [&[removed("Signature1"), extensions][..]]);
    assert_eq!(judged(&pdf), []);
}

#[test]
fn an_altered_document_time_stamp_is_a_finding_on_it_and_on_what_is_before() {
    let stamped = common::read("pades/bt-doc-rsa.pdf");
    let pdf = edited(stamped, &[(7, "/F ", "/TU (Other) /F ")]);
    let finding = (1, altered("Signature2"), ChangeRule::General);
    let expected = [
        ("Signature1", vec![finding.clone()]),
        ("Signature2", vec![finding]),
    ];
    check("time-stamp-altered", &pdf, &expected);
}

#[test]
fn an_altered_certification_is_judged_by_what_it_was() {
    let level = CertificationLevel::NoChanges;
    let field = || "Signature1".to_owned();
    let expected = |change| [("Signature1", vec![(0, change, ChangeRule::Certification(level))])];
    let altered = expected(Change::CertificationAltered { field: field() });
    let removed = expected(Change::CertificationRemoved { field: field() });

    let looser = edited(certified(level), &[(4, "/P 1", "/P 3")]);
    check("certification-altered", &looser, &altered);
    let perms = "/Perms << /DocMDP 4 0 R >>";
    let gone = edited(certified(level), &[(1, perms, "")]);
    check("certification-removed", &gone, &removed);
}

#[test]
fn another_value_in_the_place_of_a_signature_does_not_free_it_from_its_finding() {
    let certified = signed(&reference("/P 1"));
    let signature = body(&certified.clone().build(), 5);
    let end = signature.rfind(|c| !"0> ".contains(c)).unwrap();
    let last_digit = if &signature[end..=end] == "1" { "2" } else { "1" };
    let other = format!("{}{last_digit}{}", &signature[..end], &signature[end + 1..]);
    let (changes, found) = last(certified, &[vec![(5, other)]]);
    let rule = ChangeRule::Certification(CertificationLevel::NoChanges);
    assert_eq!(changes, [altered("Foreign")]);
    assert_eq!(found, [(altered("Foreign"), rule)]);
}

#[test]
fn a_signature_made_in_the_place_of_another_is_not_blamed_for_it() {
    let empty = edited(signed_twice(), &[(5, "/V 4 0 R", "")]);
    let again = sign(&empty, &Options::default().field("Signature1"));
    let finding = (1, removed("Signature1"), ChangeRule::General);
    let expected = [
        ("Signature1".to_owned(), vec![]),
        ("Signature2".to_owned(), vec![finding]),
    ];
    assert_eq!(judged(&again), expected);
}
