//! From which revision on `Document::validate` holds changes against a signature, and with which limits.

use crate::common;
use crate::pades_revisions::{CATALOG, update};
use crate::pades_revisions_fields::unrecognized;
use crate::pades_validate_changes::{NotAllowed, judged, reference, signed};
use crate::pades_validate_locks::dictionary;
use crate::pades_warnings::fill;

use common::pdf::PdfBuilder;
use rades::pades::CertificationLevel;
use rades::validation::ChangeRule;

const TWO_FIELDS: &str = "<< /Fields [4 0 R 7 0 R] /SigFlags 3 >>";
const LATE: &str = "<< /FT /Sig /T (Late) /V 8 0 R >>";
const RESIGNED: &str = "<< /FT /Sig /T (Foreign) /V 8 0 R >>";

fn found(pdf: PdfBuilder, field: &str) -> Vec<NotAllowed> {
    let judged = judged(&pdf.build());
    judged.into_iter().find(|(name, _)| name == field).unwrap().1
}

fn extra() -> String {
    CATALOG.replace(">>", "/Extra 1 >>")
}

/// `pdf` after a revision with these objects and a signature in object 8 that covers it.
fn signing(pdf: PdfBuilder, objects: &[(u32, &str)]) -> PdfBuilder {
    let signature = dictionary("");
    let pdf = update(pdf, &[objects, &[(8, &*signature)]].concat());
    PdfBuilder::after(fill(&pdf.build()))
}

#[test]
fn a_signature_that_covers_no_revision_has_no_finding_for_the_one_it_came_in() {
    let cms = common::hex(&common::read("cades/bb-detached-rsa-sha256.p7m"));
    let signature = format!("<< /SubFilter /ETSI.CAdES.detached /Contents <{cms}> >>");
    let objects = [(1, &*extra()), (6, TWO_FIELDS), (7, LATE), (8, &signature)];
    let pdf = update(signed(""), &objects);
    let change = (0, unrecognized("Extra"), ChangeRule::General);
    assert_eq!(found(pdf.clone(), "Foreign"), [change]);
    assert_eq!(found(pdf, "Late"), []);
}

#[test]
fn a_signature_that_the_form_lists_later_is_judged_from_the_revision_it_covers() {
    let pdf = signing(signed(""), &[(7, LATE)]);
    let pdf = update(pdf, &[(1, &extra()), (6, TWO_FIELDS)]);
    let change = (1, unrecognized("Extra"), ChangeRule::General);
    assert_eq!(found(pdf, "Late"), [change]);
}

#[test]
fn a_new_signature_in_a_field_does_not_have_the_limits_of_the_one_it_replaces() {
    let pdf = signing(signed(&reference("/P 1")), &[(1, &extra()), (4, RESIGNED)]);
    assert_eq!(found(pdf, "Foreign"), []);
}

#[test]
fn an_older_signature_put_in_a_field_has_the_limits_of_the_one_it_replaces() {
    let pdf = signing(signed(&reference("/P 1")), &[]);
    let pdf = update(pdf, &[(1, &extra()), (4, RESIGNED)]);
    let rule = ChangeRule::Certification(CertificationLevel::NoChanges);
    let found = found(pdf, "Foreign");
    assert!(found.contains(&(1, unrecognized("Extra"), rule)), "{found:?}");
}
