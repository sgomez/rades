//! The PDF signatures that only foreign software writes, read as DSS reads them.

use crate::cades_validate::{NOW, kinds};
use crate::common;

use common::cms::{children, content_info, resigned, signed_data};
use common::foreign::{Foreign, cms};
use common::pdf::replace;
use rades::cades::Defect;
use rades::pades::{Document, SignatureContent, SignatureKind};
use rades::validation::{Context, FindingKind, SignedObject};

/// The CMS of [`cms`] without `signing-time`, as EN 319 142-1 asks.
pub(crate) fn pades_cms(covered: &[u8]) -> Vec<u8> {
    let signing_time = crate::cades_validate::oid("1.2.840.113549.1.9.5");
    resigned(&cms(covered), |attributes| {
        attributes.retain(|a| children(a)[0] != signing_time);
    })
}

/// A signature of a `/SubFilter` that rades does not know.
const UNKNOWN: Foreign<'_> = Foreign {
    sub_filter: "Vendor.Custom",
    entries: "/M (D:20261021120000Z)",
    byte_range: common::foreign::whole,
};

/// The defects of the only signature, and what its validation finds.
fn read(pdf: &[u8]) -> (Vec<Defect>, Vec<FindingKind>) {
    let document = Document::open(pdf).unwrap();
    let signature = document.signature_fields()[0].signature().unwrap();
    let SignatureContent::Cms(decoded) = signature.content() else {
        panic!("{:?}", signature.content())
    };
    let report = document.validate(&Context::new(NOW));
    let [(_, node)] = report.signatures() else {
        panic!("one signature expected")
    };
    (decoded.defects().to_vec(), kinds(node))
}

fn golden(name: &str, pdf: &[u8]) {
    common::assert_golden(&format!("pades/validate-{name}.pdf"), pdf);
}

#[test]
fn a_cms_under_an_unknown_sub_filter_is_validated_with_a_defect() {
    let pdf = UNKNOWN.build(pades_cms);
    assert_eq!(read(&pdf), (vec![Defect::UnknownSubFilter], vec![]));
    golden("unknown-sub-filter", &pdf);

    let tampered = replace(&pdf, "[0 0 200 200]", "[0 0 300 200]");
    let failure = FindingKind::HashFailure {
        object: SignedObject::Content,
    };
    assert_eq!(read(&tampered).1, [failure]);

    let document = Document::open(&pdf).unwrap();
    let signature = document.signature_fields()[0].signature().unwrap();
    assert_eq!(signature.kind(), SignatureKind::Unknown);
    assert!(signature.summary().is_some());
}

#[test]
fn an_unknown_sub_filter_adds_to_the_defects_of_its_cms() {
    let pdf = UNKNOWN.build(|covered| [pades_cms(covered), vec![1]].concat());
    let both = vec![Defect::TrailingBytes, Defect::UnknownSubFilter];
    assert_eq!(read(&pdf), (both, vec![]));
}

#[test]
fn what_is_no_cms_under_an_unknown_sub_filter_stays_uninterpreted() {
    let not_signed_data = |covered: &[u8]| {
        let mut fields = signed_data(&pades_cms(covered));
        fields.truncate(1);
        content_info(&fields)
    };
    for pdf in [
        UNKNOWN.build(|_| vec![0xde, 0xad, 0xbe, 0xef]),
        UNKNOWN.build(not_signed_data),
    ] {
        let document = Document::open(&pdf).unwrap();
        let signature = document.signature_fields()[0].signature().unwrap();
        assert!(matches!(
            signature.content(),
            SignatureContent::Raw { reason } if reason.contains("/Vendor.Custom")
        ));
        let report = document.validate(&Context::new(NOW));
        assert_eq!(report.signatures(), []);
    }
}

#[test]
fn a_signature_with_a_byte_after_its_cms_is_still_validated() {
    let case = Foreign::default();
    let pdf = case.build(|covered| [pades_cms(covered), vec![1]].concat());
    assert_eq!(read(&pdf), (vec![Defect::TrailingBytes], vec![]));
    golden("trailing-bytes", &pdf);
}
