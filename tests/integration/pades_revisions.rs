//! What `Document::revisions_after_signing` says that each revision changed.

use crate::common;

use std::collections::BTreeMap;

use common::SeededRng;
use common::encrypted::{CIPHERS, Encrypted};
use common::pades::{RSA_SHA256, SIGNING_TIME, complete, sign};
use common::pdf::streams::Coding;
use common::pdf::{PdfBuilder, one_page};
use rades::pades::{Change, Document, Options, PdfError, Revision, Routine};
use rades::SigningTime;

pub const ROOT: &str = "/Root 1 0 R";
pub const CATALOG: &str = "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R >>";
pub const PAGE: &str = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>";
pub const TALLER: &str = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 300] /Resources << >> >>";
pub const SIGNED: &str = "<< /FT /Sig /T (Approval) /V 5 0 R >>";
pub const FORM: &str = "<< /Fields [4 0 R] >>";
pub const SIGNATURE: &str = "<< /SubFilter /ETSI.CAdES.detached /Contents <3000> >>";

/// A PDF whose only revision has a signature in the field `Approval`, and these objects.
pub fn signed_with(objects: &[(u32, &str)]) -> PdfBuilder {
    let form = [(4, SIGNED), (5, SIGNATURE), (6, FORM)];
    one_page("/AcroForm 6 0 R", &[&form, objects].concat())
}

pub fn update(pdf: PdfBuilder, objects: &[(u32, &str)]) -> PdfBuilder {
    let put = |pdf: PdfBuilder, (number, body): &(u32, &str)| pdf.object(*number, body);
    objects.iter().fold(pdf, put).table(ROOT)
}

pub fn paths(revision: &Revision) -> Vec<String> {
    let path = |change: &Change| match change {
        Change::Unrecognized { path } => path.join("/"),
        change => panic!("unexpected {change:?}"),
    };
    revision.changes().unwrap().iter().map(path).collect()
}

/// The field and the paths of each revision after the first signature.
pub fn listed(pdf: &[u8]) -> Vec<(Option<String>, Vec<String>)> {
    let revisions = Document::open(pdf).unwrap().revisions_after_signing();
    let one = |revision: &Revision| {
        let field = revision.signature_field().map(str::to_owned);
        (field, paths(revision))
    };
    revisions.iter().map(one).collect()
}

/// The changes of the last revision.
pub fn last(pdf: PdfBuilder) -> Vec<Change> {
    let bytes = pdf.build();
    let revisions = Document::open(&bytes).unwrap().revisions_after_signing();
    revisions.last().unwrap().changes().unwrap().to_vec()
}

/// The paths of the only revision after the first signature, which has no signature.
pub fn changed(pdf: PdfBuilder) -> Vec<String> {
    let revisions = listed(&pdf.build());
    let [(None, paths)] = &revisions[..] else {
        panic!("one unsigned revision expected, not {revisions:?}")
    };
    paths.clone()
}

#[test]
fn a_pdf_with_nothing_after_its_signature_has_no_later_revisions() {
    let unsigned = one_page("", &[]);
    let edited = update(unsigned.clone(), &[(3, "<< /Type /Page /Rotate 90 >>")]);
    for pdf in [unsigned, edited, signed_with(&[])] {
        assert_eq!(listed(&pdf.build()), []);
    }
}

#[test]
fn what_came_before_the_first_signature_is_not_listed() {
    let empty = "<< /FT /Sig /T (Approval) >>";
    let form = [(4, empty), (6, FORM)];
    let pdf = one_page("/AcroForm 6 0 R", &form);
    let pdf = update(pdf, &[(3, TALLER)]);
    let pdf = update(pdf, &[(4, SIGNED), (5, SIGNATURE)]);
    assert_eq!(listed(&pdf.clone().build()), []);
    let pdf = update(pdf, &[(3, PAGE)]);
    assert_eq!(changed(pdf), ["Pages/Kids/0/MediaBox/3"]);
}

#[test]
fn each_change_is_given_by_its_path_from_the_catalog() {
    let pdf = signed_with(&[(7, "[1 2 3]")]);
    let page = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 300] /Rotate 90 >>";
    let catalog = "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R /Extra 7 0 R >>";
    let pdf = update(pdf, &[(1, catalog), (3, page)]);
    assert_eq!(
        changed(pdf),
        [
            "Extra",
            "Pages/Kids/0/MediaBox/3",
            "Pages/Kids/0/Resources",
            "Pages/Kids/0/Rotate",
        ]
    );
}

#[test]
fn an_array_that_grows_or_shrinks_gives_what_it_gained_or_lost() {
    for (before, after, expected) in [
        ("[1 2 3]", "[1 2 3 4]", vec!["Extra/3"]),
        ("[1 2 3]", "[2 3]", vec!["Extra/0"]),
        ("[1 2 3]", "[1 9 8 3]", vec!["Extra/1", "Extra/2"]),
        ("[1 1]", "[1]", vec!["Extra/1"]),
        ("[1 2 3]", "[]", vec!["Extra/0", "Extra/1", "Extra/2"]),
        ("[1 2 3]", "[3 2 1]", vec!["Extra/0", "Extra/2"]),
    ] {
        assert_eq!(extra(before, after), expected, "{before} to {after}");
    }
}

#[test]
fn a_signature_that_only_a_skipped_revision_names_starts_the_list() {
    let once = sign(&one_page("", &[]).build(), &Options::default());
    let twice = sign(&once, &Options::default());
    let only_second = ("/Fields [5 0 R 7 0 R]", "/Fields [7 0 R]");
    let whole = replaced_without_prev(&twice, only_second);
    let revisions = Document::open(&whole).unwrap().revisions_after_signing();
    assert_eq!(revisions.len(), 2);
    assert_eq!(revisions[0].signature_field(), Some("Signature2"));
    assert_eq!(revisions[1].signature_field(), None);
    let field = "Signature1".to_owned();
    let removed = Change::SignatureRemoved { field };
    assert_eq!(revisions[1].changes(), Ok(&[removed][..]));
}

/// `pdf` with a revision that lists all its objects and no earlier section, and the catalog
/// edited.
fn replaced_without_prev(pdf: &[u8], (from, to): (&str, &str)) -> Vec<u8> {
    let ascii = |b: &u8| if b.is_ascii() { char::from(*b) } else { '?' };
    let text: String = pdf.iter().map(ascii).collect();
    let mut offsets = BTreeMap::new();
    for (at, _) in text.match_indices(" 0 obj\n") {
        let start = text[..at].rfind('\n').unwrap() + 1;
        offsets.insert(text[start..at].parse::<u32>().unwrap(), start);
    }
    let catalog = text[offsets[&1]..].split_once("endobj").unwrap().0;
    let catalog = catalog.replacen(from, to, 1) + "endobj\n";
    offsets.insert(1, pdf.len());
    let rows = offsets.iter().map(|(n, at)| format!("{n} 1\n{at:010} 00000 n \n"));
    let rows: String = rows.collect();
    let at = pdf.len() + catalog.len();
    let end = format!("xref\n{rows}trailer\n<< /Size 99 {ROOT} >>\nstartxref\n{at}\n%%EOF\n");
    [pdf, catalog.as_bytes(), end.as_bytes()].concat()
}

/// The paths changed when the `/Extra` of the catalog, object 7, goes from one body to another.
pub fn extra(before: &str, after: &str) -> Vec<String> {
    changed(update(with_extra(&[(7, before)]), &[(7, after)]))
}

pub fn with_extra(objects: &[(u32, &str)]) -> PdfBuilder {
    let form = [(4, SIGNED), (5, SIGNATURE), (6, FORM)];
    one_page("/AcroForm 6 0 R /Extra 7 0 R", &[&form, objects].concat())
}

#[test]
fn the_other_kinds_of_value_are_compared_by_what_they_stand_for() {
    for (before, after) in [
        ("612", "612.0"),
        ("612", "+0612."),
        ("-.5", "-0.50"),
        ("0", "-0.0"),
        ("99999999999999999999", "99999999999999999999.0"),
        ("(AB)", "<4142>"),
        ("/AB", "/#41B"),
        ("<< /A 1 /B [2] >>", "<< /B [2.0] /A 1.0 /C null /D 99 0 R >>"),
        ("[null 1]", "[99 0 R 1]"),
    ] {
        assert_eq!(extra(before, after), [""; 0], "{before} to {after}");
        assert_eq!(extra(after, before), [""; 0], "{after} to {before}");
    }
    for (before, after) in [
        ("612", "612.0001"),
        ("5", "-5"),
        ("50", "5"),
        ("99999999999999999999", "99999999999999999998"),
        ("(AB)", "/AB"),
        ("true", "false"),
        ("[]", "<< >>"),
    ] {
        assert_eq!(extra(before, after), ["Extra"], "{before} to {after}");
    }
}

#[test]
fn a_key_given_twice_is_compared_value_by_value() {
    let twice = "<< /A 1 /A 2 >>";
    assert_eq!(extra(twice, twice), [""; 0]);
    assert_eq!(extra(twice, "<< /A 2 /A 1 >>"), ["Extra/A", "Extra/A"]);
    assert_eq!(extra("<< /A 1 >>", twice), ["Extra/A"]);
}

#[test]
fn a_change_undone_by_a_later_revision_is_in_both() {
    let pdf = update(signed_with(&[]), &[(3, TALLER)]);
    let pdf = update(pdf, &[(3, PAGE)]);
    let size = || (None, vec!["Pages/Kids/0/MediaBox/3".to_owned()]);
    assert_eq!(listed(&pdf.build()), [size(), size()]);
}

#[test]
fn a_signature_that_a_later_revision_removed_starts_the_list() {
    let pdf = update(signed_with(&[]), &[(6, "<< /Fields [] >>")]);
    assert_eq!(Document::open(&pdf.clone().build()).unwrap().signature_fields(), []);
    let field = "Approval".to_owned();
    assert_eq!(last(pdf), [Change::SignatureRemoved { field }]);
}

#[test]
fn each_revision_says_the_field_of_its_signature() {
    let pdf = common::read("pades/bt-doc-between.pdf");
    let revisions = Document::open(&pdf).unwrap().revisions_after_signing();
    let fields: Vec<_> = revisions.iter().map(Revision::signature_field).collect();
    assert_eq!(fields, [Some("Signature2"), Some("Signature3")]);

    // An earlier signature that gets another reason, or another field, was not made there.
    let reason = SIGNATURE.replacen("<<", "<< /Reason (Other)", 1);
    let pdf = update(signed_with(&[]), &[(5, &reason)]);
    let revisions = Document::open(&pdf.build()).unwrap().revisions_after_signing();
    assert_eq!(revisions[0].signature_field(), None);
    let other = "<< /FT /Sig /T (Other) /V 5 0 R >>";
    let pdf = update(
        signed_with(&[]),
        &[(6, "<< /Fields [4 0 R 7 0 R] >>"), (7, other)],
    );
    assert_eq!(changed(pdf), ["AcroForm/Fields/1"]);

    // One whose space is still empty is none.
    let unfilled = "<< /FT /Sig /T (Other) /V << /Contents <0000> >> >>";
    let pdf = update(
        signed_with(&[]),
        &[(6, "<< /Fields [4 0 R 7 0 R] >>"), (7, unfilled)],
    );
    assert_eq!(changed(pdf), ["AcroForm/Fields/1"]);
}

#[test]
fn an_end_of_file_inside_a_stream_ends_no_revision() {
    let pdf = signed_with(&[]);
    let data = format!("startxref\n{}\n%%EOF\n", pdf.section());
    let pdf = pdf.stream(7, "", data.as_bytes());
    let catalog = CATALOG.replace(">>", "/Extra 7 0 R >>");
    assert_eq!(changed(update(pdf, &[(1, &catalog)])), ["Extra"]);
}

#[test]
fn a_linearized_pdf_is_one_revision() {
    let objects = [
        (1, "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>"),
        (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        (3, PAGE),
        (4, SIGNED),
        (5, SIGNATURE),
    ];
    let pdf = common::pdf::linearized(&objects);
    assert_eq!(listed(&pdf.clone().build()), []);
    let pdf = pdf.object(3, TALLER);
    assert_eq!(changed(pdf.table(ROOT)), ["Pages/Kids/0/MediaBox/3"]);
    let pdf = common::pdf::streams::linearized_streams(Coding::Flate, &objects);
    assert_eq!(listed(&pdf), []);
}

#[test]
fn a_new_revision_that_does_not_name_the_signed_one_is_still_compared_with_it() {
    let signed = sign(&one_page("", &[]).build(), &Options::default());
    let whole = replaced_without_prev(&signed, ("<<", "<< /Extra 1"));
    let [revision] = &Document::open(&whole).unwrap().revisions_after_signing()[..] else {
        panic!("one revision expected")
    };
    assert_eq!(paths(revision), ["Extra"]);
}

/// The objects of [`with_extra`] under other numbers and in another order of keys.
const RENUMBERED: [(u32, &str); 9] = [
    (1, "<< /Extra 17 0 R /AcroForm 16 0 R /Pages 12 0 R /Type /Catalog >>"),
    (12, "<< /Count 1.0 /Kids 18 0 R /Type /Pages >>"),
    (13, "<< /Resources 19 0 R /MediaBox [0.0 0 200.00 +200] /Type /Page /Parent 12 0 R >>"),
    (14, "<< /V 15 0 R /T <417070726F76616C> /FT /Sig >>"),
    (15, "<< /Contents <3000> /SubFilter /ETSI.CAdES.detached >>"),
    (16, "<< /Fields [14 0 R] >>"),
    (17, "[13 0 R]"),
    (18, "[13 0 R]"),
    (19, "<< >>"),
];

#[test]
fn the_same_objects_written_in_another_way_are_no_change() {
    let signed = with_extra(&[(7, "[3 0 R]")]);
    assert_eq!(changed(update(signed.clone(), &RENUMBERED)), [""; 0]);
    for coding in Coding::ALL {
        let pdf = signed.clone().pack(30, coding, &RENUMBERED);
        assert_eq!(changed(pdf.clone().xref_stream(coding, ROOT)), [""; 0]);
        assert_eq!(changed(pdf.hybrid(coding, ROOT)), [""; 0]);
    }
    let mut tampered = RENUMBERED;
    tampered[4].1 = "<< /Contents <3001> /SubFilter /ETSI.CAdES.detached >>";
    let pdf = signed.pack(30, Coding::Flate, &tampered);
    let field = "Approval".to_owned();
    let altered = Change::SignatureAltered { field };
    assert_eq!(last(pdf.xref_stream(Coding::Flate, ROOT)), [altered]);
}

#[test]
fn the_information_dictionary_is_compared_too() {
    let info = |pdf: PdfBuilder, title: &str| {
        let pdf = pdf.object(8, &format!("<< /Title ({title}) >>"));
        pdf.table(&format!("{ROOT} /Info 8 0 R"))
    };
    let pdf = info(signed_with(&[]), "Contract");
    let same = info(pdf.clone(), "Contract");
    let other = info(pdf, "Invoice");
    let routine = [Change::Routine(Routine::Information)];
    assert_eq!(last(same.clone()), []);
    assert_eq!(last(other), routine);
    assert_eq!(last(update(same, &[])), routine);
}

#[test]
fn an_object_shared_with_the_information_dictionary_is_given_in_both() {
    let info = |pdf: PdfBuilder| pdf.table(&format!("{ROOT} /Info 3 0 R"));
    let pdf = info(signed_with(&[]).object(3, PAGE));
    let pdf = info(pdf.object(3, TALLER));
    let path = ["Pages", "Kids", "0", "MediaBox", "3"].map(str::to_owned);
    let page = Change::Unrecognized { path: path.to_vec() };
    assert_eq!(last(pdf), [Change::Routine(Routine::Information), page]);
}

#[test]
fn an_encrypted_pdf_is_analysed_with_its_password() {
    let mut files = CIPHERS.map(String::from).to_vec();
    files.push("aes-128-clear-metadata".into());
    files.push("aes-256-clear-metadata".into());
    for name in files {
        let name = format!("pades/bb-encrypted-{name}.pdf");
        let signed = common::read(&name);
        let read = |pdf: &[u8]| {
            let document = Document::open_with_password(pdf, "owner").unwrap();
            document.revisions_after_signing()
        };
        let before = read(&signed).len();
        let document = Document::open_with_password(&signed, "owner").unwrap();
        let options = Options::default();
        let certificate = common::certificate("signer-rsa");
        let time = SigningTime::from_unix_seconds(SIGNING_TIME).unwrap();
        let pending = document.sign(&certificate, RSA_SHA256, time, &options, &mut SeededRng::new(1));
        let revisions = read(&complete(pending.unwrap(), "signer-rsa", RSA_SHA256));
        assert_eq!(revisions.len(), before + 1, "{name}");
        let last = revisions.last().unwrap();
        let field = last.signature_field().unwrap().to_owned();
        let added = Change::SignatureAdded { field, new_field: true };
        assert_eq!(last.changes(), Ok(&[added][..]), "{name}");
    }
}

#[test]
fn what_an_encrypted_pdf_leaves_in_clear_is_compared_as_it_is() {
    let file = Encrypted::new("v4-rc4-128-clear-metadata");
    let text: String = file.bytes.iter().map(|b| char::from(*b)).collect();
    let root = text.rsplit_once("/Root ").unwrap().1;
    let root = root.split_once(' ').unwrap().0;
    let catalog = text.split_once(&format!("\n{root} 0 obj")).unwrap().1;
    let catalog = catalog.split_once("endobj").unwrap().0;
    let root = root.parse().unwrap();
    let with = |entries: &str| catalog.replacen("/Metadata 1 0 R", entries, 1);
    let clear = "<< /Filter [/Crypt] /Length 5 >>\nstream\nclear\nendstream";
    let metadata = "<< /Type /Metadata /Length 5 >>\nstream\n<xmp>\nendstream";
    let before = with("/Metadata 79 0 R /Extra 90 0 R");
    let after = with("/Metadata 80 0 R /Extra 91 0 R");
    let file = file.updated(&[(root, &before), (79, metadata), (90, clear)]);
    let other = metadata.replace("<xmp>", "<xml>");
    for (metadata, extra, expected) in [
        (metadata, clear, vec![]),
        (
            &other,
            "1",
            vec![
                Change::Routine(Routine::Metadata),
                Change::Unrecognized { path: vec!["Extra".into()] },
            ],
        ),
    ] {
        let pdf = file.updated(&[(root, &after), (80, metadata), (91, extra)]);
        let document = Document::open_with_password(&pdf.bytes, "user").unwrap();
        let revisions = document.revisions_after_signing();
        assert_eq!(revisions.last().unwrap().changes(), Ok(&expected[..]));
    }
}

#[test]
fn a_revision_that_cannot_be_read_says_why_and_the_next_one_skips_it() {
    let damaged = "<< /Type /Page /Broken";
    let pdf = update(signed_with(&[]), &[(3, damaged)]);
    let pdf = update(pdf, &[(3, TALLER)]).build();
    let [broken, last] = &Document::open(&pdf).unwrap().revisions_after_signing()[..] else {
        panic!("two revisions expected")
    };
    assert!(matches!(broken.changes(), Err(PdfError::Syntax { .. })));
    assert_eq!(paths(last), ["Pages/Kids/0/MediaBox/3"]);
}
