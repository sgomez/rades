//! PDFs made so that analysing their revisions exhausts the process.

use crate::common;
use crate::pades_revisions::{CATALOG, FORM, ROOT, SIGNATURE, SIGNED, signed_with, update, with_extra};
use crate::pades_validate_unread::about_revisions;

use common::deflate::zlib;
use common::pdf::streams::Coding;
use common::pdf::{PdfBuilder, one_page};
use rades::pades::{Change, Document, Edit, PdfError, Revision};
use rades::validation::FindingKind;

const MIB: usize = 1 << 20;
const READ: PdfError = PdfError::Limit("the bytes read from objects");

fn revisions(pdf: &[u8]) -> Vec<Revision> {
    Document::open(pdf).unwrap().revisions_after_signing()
}

/// The indices of the revisions that could not be analysed, each for this reason.
fn unread(revisions: &[Revision], reason: &PdfError) -> Vec<usize> {
    let errors = revisions.iter().enumerate();
    let errors = errors.filter_map(|(at, revision)| Some((at, revision.changes().err()?)));
    let unread = errors.map(|(at, error)| {
        assert_eq!(error, reason);
        at
    });
    unread.collect()
}

/// The revisions that the findings of a signature say were not analysed.
fn told(kinds: &[FindingKind]) -> Vec<usize> {
    let told = kinds.iter().filter_map(|kind| match kind {
        FindingKind::RevisionNotAnalysed { revision } => Some(*revision),
        _ => None,
    });
    told.collect()
}

/// `count` revisions of no object after `pdf`, each with this many blanks.
fn empty_revisions(pdf: PdfBuilder, count: usize, blanks: usize) -> Vec<u8> {
    let mut section = pdf.section();
    let mut bytes = pdf.build();
    for _ in 0..count {
        let at = bytes.len();
        let trailer = format!("<</Size 9{ROOT}/Prev {section}{:blanks$}>>", "");
        let revision = format!("xref\ntrailer{trailer}startxref {at}\n%%EOF\n");
        bytes.extend(revision.bytes());
        section = at;
    }
    bytes
}

#[test]
fn many_revisions_end_and_those_left_are_told() {
    let count = 20_000;
    let pdf = empty_revisions(crate::pades_validate_changes::signed(""), count, 0);
    let revisions = revisions(&pdf);
    assert_eq!(revisions.len(), count);
    let unread = unread(&revisions, &READ);
    assert!(unread.len() > count / 2);
    assert_eq!(told(&about_revisions(&pdf)[0].1), unread);
}

#[test]
fn a_signature_that_covers_no_revision_is_before_those_that_were_not_read() {
    let count = 2_000;
    let pdf = empty_revisions(many_fields(1, &signature("", &cms())), count, 5_000);
    let told = told(&about_revisions(&pdf)[0].1);
    assert_eq!(told[0], 0);
    assert!(told.len() > count / 2);
}

fn cms() -> String {
    common::hex(&common::read("cades/bb-detached-rsa-sha256.p7m"))
}

fn signature(entries: &str, contents: &str) -> String {
    format!("<< /SubFilter /ETSI.CAdES.detached {entries} /Contents <{contents}> >>")
}

/// A PDF with this many signature fields, all with this signature dictionary, and entries for more.
fn many_fields(count: usize, signature: &str) -> PdfBuilder {
    let fields: Vec<_> = (100..100 + count).map(|n| format!("{n} 0 R")).collect();
    let mut pdf = one_page("/AcroForm 6 0 R", &[]);
    pdf = pdf.object(5, signature);
    for field in 100..100 + u32::try_from(count).unwrap() {
        pdf = pdf.object(field, "<</FT/Sig/T(A)/V 5 0 R>>");
    }
    pdf.object(6, &format!("<< /Fields [{}] >>", fields.join(" "))).table(ROOT)
}

#[test]
fn many_signatures_before_many_revisions_have_a_finding_each() {
    let pdf = empty_revisions(many_fields(2_000, &signature("", &cms())), 20_000, 200);
    let found = about_revisions(&pdf);
    assert_eq!(found.len(), 2_000);
    assert!(found[0].1.len() > 10_000);
    assert_eq!(told(&found[1_999].1), told(&found[0].1)[..1]);
    let total: usize = found.iter().map(|(_, kinds)| kinds.len()).sum();
    assert!(total < 2_000_000, "{total}");
}

#[test]
fn many_locks_before_many_changes_are_not_checked_without_limit() {
    // None of the names is that of a field that changes.
    let names: Vec<_> = (0..1_000).map(|n| format!("(Locked{n})")).collect();
    let lock = format!("<< /Action /Include /Fields [{}] >>", names.concat());
    let signed: Vec<_> = (100..200).map(|n| format!("{n} 0 R")).collect();
    let added: Vec<_> = (1_000..3_000).map(|n| format!("{n} 0 R")).collect();
    let mut pdf = one_page("/AcroForm 6 0 R", &[(7, &lock)]);
    for field in 100..200 {
        pdf = pdf.object(field, "<</FT/Sig/T(A)/V 5 0 R/Lock 7 0 R>>");
    }
    let form = format!("<< /Fields [{}] >>", signed.join(" "));
    pdf = pdf.object(5, &signature("", &cms())).object(6, &form).table(ROOT);
    for field in 1_000..3_000 {
        pdf = pdf.object(field, &format!("<</FT/Tx/T(B{field})>>"));
    }
    let form = format!("<< /Fields [{} {}] >>", signed.join(" "), added.join(" "));
    let pdf = pdf.object(6, &form).table(ROOT).build();
    let revisions = revisions(&pdf);
    assert_eq!(revisions[0].changes().map(<[_]>::len), Ok(2_000));
    // Those that could not be checked say so.
    for (_, kinds) in &about_revisions(&pdf)[10..] {
        assert_eq!(told(kinds), [0]);
    }
}

#[test]
fn long_paths_in_the_findings_of_many_signatures_are_not_copied_without_limit() {
    let entry = |letter: &str| format!("/{} 1", letter.repeat(100_000));
    let catalog = CATALOG.replace(">>", &format!("{} {} >>", entry("A"), entry("B")));
    let pdf = update(many_fields(500, &signature("", &cms())), &[(1, &catalog)]);
    let found = about_revisions(&pdf.build());
    assert_eq!((found[0].1.len(), found[499].1.len()), (2, 1));
}

#[test]
fn many_fields_of_a_signature_with_a_lock_that_go_at_once_have_a_finding_each() {
    let count = 1_500;
    let kids = |last: usize| {
        let kids: Vec<_> = (100..last).map(|n| format!("{n} 0 R")).collect();
        format!("<< /Fields [4 0 R {}] >>", kids.join(" "))
    };
    let field = format!("<< /FT /Sig /T (Approval) /V 5 0 R {} >>", "/Lock << /Action /Include /Fields [(No)] >>");
    let signature = signature("", &cms());
    let mut pdf = one_page("/AcroForm 6 0 R", &[(4, &field), (5, &signature)]);
    for number in 100..100 + count {
        pdf = pdf.object(u32::try_from(number).unwrap(), &format!("<</FT/Tx/T(B{number})>>"));
    }
    let pdf = pdf.object(6, &kids(100 + count)).table(ROOT);
    let found = about_revisions(&update(pdf, &[(6, &kids(100))]).build());
    assert_eq!(found[0].1.len(), count);
    assert_eq!(told(&found[0].1), [0; 0]);
}

#[test]
fn a_byte_range_that_many_signatures_share_is_not_read_without_limit() {
    // Each one leaves out the same blanks, or covers blanks after it.
    let blanks = " ".repeat(4 * MIB);
    let cms = cms();
    for (inside, after) in [(&blanks[..], ""), ("", &blanks)] {
        let make = |range: [usize; 4]| {
            let range = range.map(|n| format!("{n:010}")).join(" ");
            let entries = format!("/ByteRange [{range}]");
            let pdf = many_fields(20, &signature(&entries, &cms));
            pdf.object(7, &format!("<{inside}{cms}>")).table(ROOT).raw(after)
        };
        let bytes = make([0; 4]).build();
        let start = common::pades::last(&bytes, b"7 0 obj\n") + 8;
        let end = start + inside.len() + cms.len() + 2;
        let pdf = make([0, start, end, bytes.len() - end]);
        assert_eq!(pdf.len(), bytes.len());
        let pdf = pdf.table(ROOT).build();
        assert_eq!(unread(&revisions(&pdf), &READ), [0]);
        assert_eq!(told(&about_revisions(&pdf)[0].1), [0]);
    }
}

#[test]
fn each_revision_with_objects_too_deep_is_told() {
    // Each is within the limit on its own; the loops of two never meet as a pair.
    let direct = vec![(7, "<< /K <</K 7 0 R >> >>")];
    let apart = vec![(7, "<< /K 8 0 R >>"), (8, "<< /K << /K 8 0 R >> >>")];
    let pdf = (0..6).fold(with_extra(&direct), |pdf, at| {
        update(pdf, if at % 2 == 0 { &apart } else { &direct })
    });
    let pdf = pdf.build();
    let deep = PdfError::Limit("the nesting of objects");
    assert_eq!(unread(&revisions(&pdf), &deep), [0, 2, 4]);
}

#[test]
fn objects_that_multiply_in_each_revision_end() {
    // Each level of a revision doubles, with the older and the newer loop out of step.
    let level = |first: u32, levels: u32, n: u32| {
        let next = first + (n - first + 1) % levels;
        (n, format!("<< /A {next} 0 R /B [{next} 0 R {first} 0 R] >>"))
    };
    let mut pdf = signed_with(&[]);
    for (at, levels) in [211, 223, 227, 229].into_iter().enumerate() {
        let first = 1_000 * (u32::try_from(at).unwrap() + 1);
        for (number, body) in (first..first + levels).map(|n| level(first, levels, n)) {
            pdf = pdf.object(number, &body);
        }
        let catalog = CATALOG.replace(">>", &format!("/Extra {first} 0 R >>"));
        pdf = update(pdf, &[(1, &catalog)]);
    }
    let revisions = revisions(&pdf.build());
    assert_eq!(revisions.len(), 4);
    assert!(revisions[0].changes().is_ok());
}

#[test]
fn streams_that_grow_in_each_revision_share_one_limit() {
    let total = PdfError::Limit("the decompressed size of all streams");
    let form = [(4, SIGNED), (5, SIGNATURE), (6, FORM)];
    let mut pdf = one_page("/AcroForm 6 0 R", &form);
    let mut content = b"7 0 [] ".to_vec();
    content.resize(15 * MIB, b' ');
    let content = zlib(&content);
    let catalog = CATALOG.replace(">>", "/Extra 7 0 R >>");
    for at in 0..8 {
        let dict = "/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode";
        pdf = pdf.stream(20 + at, dict, &content).packed(20 + at, &[7]);
        pdf = pdf.object(1, &catalog).xref_stream(Coding::Flate, ROOT);
    }
    let pdf = pdf.build();
    let revisions = revisions(&pdf);
    assert_eq!(revisions.len(), 8);
    assert!(revisions[1].changes().is_ok());
    assert_eq!(unread(&revisions, &total).last(), Some(&7));
}

#[test]
fn many_signatures_without_locks_before_many_changes_are_all_judged() {
    let signatures = 1_500;
    let mut pdf = many_fields(signatures, &signature("", &cms()));
    let mut fields: Vec<_> = (100..100 + signatures).map(|n| format!("{n} 0 R")).collect();
    for field in 2_000..3_500 {
        pdf = pdf.object(field, &format!("<</FT/Tx/T(B{field})>>"));
        fields.push(format!("{field} 0 R"));
    }
    let form = format!("<< /Fields [{}] >>", fields.join(" "));
    let pdf = pdf.object(6, &form).table(ROOT).build();
    let found = about_revisions(&pdf);
    assert_eq!(found.len(), signatures);
    assert!(found.iter().all(|(_, kinds)| kinds.is_empty()));
}

/// The only revision after a signature, which gives the field `name` and `widgets` more these entries.
fn with_actions(name: &str, widgets: u32, entries: &str) -> Revision {
    let field = |more: &str| {
        let kids: Vec<_> = (10..10 + widgets).map(|n| format!("{n} 0 R")).collect();
        let pdf = one_page("/AcroForm 6 0 R", &[(4, SIGNED), (5, SIGNATURE)]);
        let kids = kids.join(" ");
        let field = format!("<< /FT /Tx /T ({name}) /Kids [{kids}] {more} >>");
        let pdf = pdf.object(6, "<< /Fields [4 0 R 7 0 R] >>").object(7, &field);
        (10..10 + widgets).fold(pdf, |pdf, n| pdf.object(n, "<< /Subtype /Widget >>"))
    };
    let widget = format!("<< /Subtype /Widget {entries} >>");
    let pdf = (10..10 + widgets).fold(field("").table(ROOT), |pdf, n| pdf.object(n, &widget));
    revisions(&pdf.table(ROOT).build()).remove(0)
}

#[test]
fn an_action_of_a_field_with_a_long_name_is_told() {
    let uri = "a".repeat(1_000);
    let action = format!("/AA << /K << /S /URI /URI ({uri}) >> >>");
    let revision = with_actions(&"N".repeat(200_000), 1, &action);
    let added = Change::AutomaticAction(Edit::Added);
    assert_eq!(revision.changes(), Ok(&[added][..]));
}

#[test]
fn many_actions_do_not_copy_the_long_name_of_their_field_without_limit() {
    let entries = "/AA << /K 1 >> /AF [1] /A << /S /JavaScript >>";
    let revision = with_actions(&"N".repeat(1 << 20), 8, entries);
    assert_eq!(revision.changes(), Err(&READ));
}
