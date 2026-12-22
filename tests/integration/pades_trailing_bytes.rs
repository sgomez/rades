//! What follows the CMS in a PDF's `/Contents`.

use crate::common;

use common::pdf::one_page;
use rades::cades::Defect;
use rades::pades::{Document, FieldSignature, SignatureContent};

/// The defects of a PDF signature whose `/Contents` is a CMS followed by `padding`.
fn defects(padding: &[u8]) -> Vec<Defect> {
    let cms = common::read("cades/bt-detached-rsa-sha256.p7m");
    let contents = [cms.as_slice(), padding].concat();
    let signature = format!(
        "<< /SubFilter /ETSI.CAdES.detached /ByteRange [0 20 30 10] /Contents <{}> >>",
        common::hex(&contents)
    );
    let pdf = one_page(
        "/AcroForm 4 0 R",
        &[
            (4, "<< /Fields [5 0 R] >>"),
            (5, "<< /FT /Sig /T (First) /V 6 0 R >>"),
            (6, &signature),
        ],
    )
    .build();
    let document = Document::open(&pdf).unwrap();
    let field = &document.signature_fields()[0];
    match field.signature().map(FieldSignature::content) {
        Some(SignatureContent::Cms(decoded)) => decoded.defects().to_vec(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn zero_padding_is_no_defect() {
    assert_eq!(defects(&[0; 40]), []);
}

#[test]
fn any_other_byte_after_the_cms_is_a_defect() {
    assert_eq!(defects(&[0, 0, 1, 0]), [Defect::TrailingBytes]);
}
