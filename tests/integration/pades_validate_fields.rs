//! What `Document::validate` finds of the form fields that change after a certification or a
//! signature, over golden vectors.

use crate::common;
use crate::pades_revisions::update;
use crate::pades_revisions_fields::unrecognized;
use crate::pades_validate_changes::{golden, judged};

use common::pades::sign;
use common::pdf::{PdfBuilder, one_page};
use rades::pades::{CertificationLevel, Change, Document, Options};
use rades::validation::ChangeRule;

const FONT: &str = "/Helv << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";
const WIDGET: &str = "/Type /Annot /Subtype /Widget /P 3 0 R /F 4 /FT /Tx /DA (/Helv 12 Tf 0 g)";

/// The appearance of a text field that shows `text`.
fn drawn(text: &str) -> String {
    let data = format!("/Tx BMC BT /Helv 12 Tf 0 g 2 6 Td ({text}) Tj ET EMC");
    format!(
        "<< /Type /XObject /Subtype /Form /BBox [0 0 100 20] /Resources << /Font << {FONT} >> >> \
         /Length {} >>\nstream\n{data}\nendstream",
        data.len()
    )
}

fn page(annotations: &str) -> String {
    let page = "/Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >>";
    format!("<< {page} /Annots [{annotations}] >>")
}

fn form(fields: &str, more: &str) -> String {
    format!("<< /Fields [{fields}] /DR << /Font << {FONT} >> >> /DA (/Helv 0 Tf 0 g) {more} >>")
}

/// The text field `Notes`, drawn by this object.
fn notes(value: &str, appearance: u32) -> String {
    format!("<< {WIDGET} /T (Notes) /Rect [20 150 120 170] /V ({value}) /AP << /N {appearance} 0 R >> >>")
}

/// A PDF signed in `Signature1`, whose field is 8, with the field `Notes` and these entries in its
/// form.
fn signed(level: Option<CertificationLevel>, xfa: &str) -> PdfBuilder {
    let objects = [
        (3, page("4 0 R")),
        (4, notes("One", 5)),
        (5, drawn("One")),
        (6, form("4 0 R", xfa)),
    ];
    let objects = objects.each_ref().map(|(n, body)| (*n, body.as_str()));
    let options = Options::default();
    let options = match level {
        Some(level) => options.certify(level),
        None => options,
    };
    PdfBuilder::after(sign(&one_page("/AcroForm 6 0 R", &objects).build(), &options))
}

/// Checks the only change of `pdf`, and whether it is a finding.
fn check(name: &str, pdf: PdfBuilder, change: &Change, broken: Option<ChangeRule>) {
    let pdf = pdf.build();
    match broken {
        Some(_) => golden(name, &pdf),
        None => common::assert_golden(&format!("pades/changes-{name}.pdf"), &pdf),
    }
    let revisions = Document::open(&pdf).unwrap().revisions_after_signing();
    assert_eq!(revisions.last().unwrap().changes(), Ok(&[change.clone()][..]), "{name}");
    let found: Vec<_> = broken.map(|rule| (0, change.clone(), rule)).into_iter().collect();
    assert_eq!(judged(&pdf), [("Signature1".to_owned(), found)], "{name}");
}

#[test]
fn fields_filled_in_redrawn_or_added_match_their_golden_vectors() {
    let field = |name: &str| name.to_owned();
    let (value, drawing) = (notes("Two", 9), drawn("Two"));
    let filled = [(4, &*value), (9, &*drawing)];
    let filled = (&filled[..], Change::FieldFilled { field: field("Notes") }, "field-filled");

    let look = notes("One", 9);
    let redrawn = [(4, &*look), (9, &*drawing)];
    let change = Change::FieldAppearanceChanged { field: field("Notes") };
    let redrawn = (&redrawn[..], change, "field-redrawn");

    let (annotations, fields) = (page("4 0 R 8 0 R 9 0 R"), form("4 0 R 8 0 R 9 0 R", "/SigFlags 3"));
    let new = format!("<< {WIDGET} /T (Extra) /Rect [20 100 120 120] /V (Two) /AP << /N 10 0 R >> >>");
    let added = [(3, &*annotations), (6, &*fields), (9, &*new), (10, &*drawing)];
    let added = (&added[..], Change::FieldAdded { field: field("Extra") }, "field-added");

    let (one, two) = (CertificationLevel::NoChanges, CertificationLevel::FormFilling);
    for ((objects, change, name), allowed, forbidden) in [
        (filled, Some(two), &[one][..]),
        (redrawn, None, &[one, two]),
        (added, None, &[one, two]),
    ] {
        check(name, update(signed(allowed, ""), objects), &change, None);
        for level in forbidden {
            let p = if *level == one { 1 } else { 2 };
            let pdf = update(signed(Some(*level), ""), objects);
            let rule = ChangeRule::Certification(*level);
            check(&format!("certified-{p}-{name}"), pdf, &change, Some(rule));
        }
    }
}

#[test]
fn a_change_to_xfa_data_that_a_certification_forbids_matches_its_golden_vector() {
    let xfa = |value: &str| format!("/XFA (<xdp:xdp xmlns:xdp=\"http://ns.adobe.com/xdp/\">{value}</xdp:xdp>)");
    let level = CertificationLevel::FormFilling;
    let changed = form("4 0 R 8 0 R", &format!("/SigFlags 3 {}", xfa("Two")));
    let pdf = update(signed(Some(level), &xfa("One")), &[(6, &changed)]);
    let rule = ChangeRule::Certification(level);
    check("certified-2-xfa", pdf, &unrecognized("AcroForm/XFA"), Some(rule));
}
