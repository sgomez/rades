//! Augmentation to PAdES B-T: a signature time stamp in the space the signature reserved.

use crate::common;

use std::fmt::Write as _;
use std::ops::Range;

use common::foreign::{Contents, foreign};
use common::pades::{RSA_SHA256, SIGNING_TIME, sign, sign_with};
use common::pdf::{one_page, replace};
use common::tsa::stamp_pdf;
use common::{FixedRng, assert_golden};
use rades::DigestAlgorithm::{self, Sha256, Sha512};
use rades::cades::{self, SignerPath};
use rades::pades::{
    CertificationLevel, Document, FieldSignature, Options, PdfError, SignatureContent,
};
use rades::time_stamp::{TimeStampError, TimeStampRequest, TimeStampToken};
use rades::{
    CommitmentType, CommitmentTypeIndication, Error, ExplicitPolicy, ObjectIdentifier,
    SignatureAlgorithm, SigningTime,
};

const ECDSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(Sha256);
/// Enough for two tokens of the test TSA.
const ALLOWANCE: usize = 4096;
const FIELD: &str = "Signature1";

fn blank() -> Vec<u8> {
    one_page("", &[]).build()
}

fn roomy() -> Options {
    Options::default().time_stamp_allowance(ALLOWANCE)
}

fn signed() -> Vec<u8> {
    sign(&blank(), &roomy())
}

/// The answer of the test TSA to the request for [`signed`].
fn token() -> TimeStampToken {
    let request = request(&signed(), FIELD).unwrap();
    common::tsa::token("bt-pades-rsa", &request)
}

fn request(pdf: &[u8], field: &str) -> Result<TimeStampRequest, Error> {
    Document::open(pdf).unwrap().signature_time_stamp_request(
        field,
        Sha256,
        None,
        &mut FixedRng(0x91),
    )
}

fn add(pdf: &[u8], field: &str, token: &TimeStampToken) -> Result<Vec<u8>, Error> {
    Document::open(pdf)
        .unwrap()
        .add_signature_time_stamp(field, token)
}

fn signature(pdf: &[u8], field: &str) -> FieldSignature {
    let document = Document::open(pdf).unwrap();
    let mut fields = document.signature_fields().iter();
    let field = fields.find(|f| f.name() == field).unwrap();
    field.signature().unwrap().clone()
}

fn signer(pdf: &[u8], field: &str) -> cades::Signer {
    match signature(pdf, field).content() {
        SignatureContent::Cms(cms) => cms.signers()[0].clone(),
        other => panic!("{other:?}"),
    }
}

/// The bytes the signature leaves out.
fn space(pdf: &[u8], field: &str) -> Range<usize> {
    match signature(pdf, field).byte_range() {
        Ok([before, after]) => before.end..after.start,
        other => panic!("{other:?}"),
    }
}

/// The CMS without its padding.
fn cms(pdf: &[u8], field: &str) -> Vec<u8> {
    let contents = signature(pdf, field).contents().to_vec();
    let (header, value, _) = common::split(&contents);
    contents[..header.len() + value.len()].to_vec()
}

#[test]
fn the_allowance_adds_to_the_space_of_a_b_b() {
    let reserved = |options| signature(&sign(&blank(), &options), FIELD).contents().len();
    assert_eq!(reserved(roomy()), reserved(Options::default()) + ALLOWANCE);
}

#[test]
fn an_allowance_no_file_can_hold_is_refused_before_any_data_to_sign() {
    let least = signature(&sign(&blank(), &Options::default()), FIELD);
    let widest = usize::MAX / 2 - least.contents().len();
    for allowance in [usize::MAX, widest + 1, widest] {
        let options = Options::default().time_stamp_allowance(allowance);
        let refused = common::pades::pending(&blank(), "signer-rsa", RSA_SHA256, &options);
        let limit = Error::Pdf(PdfError::Limit("the size of the file"));
        assert_eq!(refused.err(), Some(limit));
    }
}

/// An `ECDSA-Sig-Value` as long as the curve allows: `r` and `s` with the top bit set.
fn longest_value(order_len: usize) -> Vec<u8> {
    let integer = [vec![0], vec![0xff; order_len]].concat();
    common::der_tlv(0x30, &common::der_tlv(0x02, &integer).repeat(2))
}

#[test]
fn a_b_b_fits_without_allowance_whatever_its_signature_value() {
    for (signer, digest, order_len) in [
        ("signer-ecdsa", Sha256, 32),
        ("signer-ecdsa-p384", DigestAlgorithm::Sha384, 48),
        ("signer-ecdsa-p521", Sha512, 66),
    ] {
        let algorithm = SignatureAlgorithm::Ecdsa(digest);
        let options = Options::default();
        let pending = common::pades::pending(&blank(), signer, algorithm, &options).unwrap();
        let pdf = pending
            .complete(&[longest_value(order_len).into()])
            .unwrap();
        assert_eq!(signature(&pdf, FIELD).contents(), cms(&pdf, FIELD));
    }
}

#[test]
fn the_request_covers_the_signature_value_of_the_field() {
    let first = signed();
    let pdf = sign_with(&first, "signer-ecdsa", ECDSA_SHA256, &roomy());
    let document = Document::open(&pdf).unwrap();
    let policy = Some(ObjectIdentifier::new_unwrap("1.2.3.4.2"));
    let request =
        document.signature_time_stamp_request("Signature2", Sha512, policy, &mut FixedRng(7));
    let value = signer(&pdf, "Signature2").signature_value().to_vec();
    let digest = <sha2::Sha512 as sha2::Digest>::digest(value);
    let expected = TimeStampRequest::new(Sha512, &digest, policy, &mut FixedRng(7));
    assert_eq!(request, expected);
}

#[test]
fn a_time_stamp_goes_in_the_reserved_space_and_changes_nothing_else() {
    let before = signed();
    let after = add(&before, FIELD, &token()).unwrap();
    let Range { start, end } = space(&before, FIELD);
    assert_eq!(after.len(), before.len());
    assert_eq!(after[..start], before[..start]);
    assert_eq!(after[end..], before[end..]);
    assert_eq!((after[start], after[end - 1]), (b'<', b'>'));

    let expected =
        cades::add_signature_time_stamp(&cms(&before, FIELD), &SignerPath::signer(0), &token());
    assert_eq!(cms(&after, FIELD), expected.unwrap());
    assert_eq!(signer(&after, FIELD).signature_time_stamps(), [token()]);
    let contents = signature(&after, FIELD).contents().to_vec();
    assert!(contents[cms(&after, FIELD).len()..].iter().all(|b| *b == 0));
}

/// What `with` signs and stamps, under its golden name and the response of the test TSA.
fn stamped(signer: &str, algorithm: SignatureAlgorithm, options: &Options, tsr: &str) -> Vec<u8> {
    let pdf = sign_with(&blank(), signer, algorithm, options);
    stamp_pdf(&pdf, FIELD, Sha256, tsr)
}

fn commitment() -> CommitmentTypeIndication {
    CommitmentTypeIndication::new(CommitmentType::ProofOfApproval)
}

#[test]
fn every_signature_time_stamp_matches_its_golden_vector() {
    let roles = roomy().claimed_roles(["supplier"]);
    let policy = roomy()
        .signature_policy(ExplicitPolicy::age_v1_9())
        .commitment_type(commitment());
    let certified = roomy().certify(CertificationLevel::NoChanges);
    for (name, signer, algorithm, options) in [
        ("rsa", "signer-rsa", RSA_SHA256, roomy()),
        ("ecdsa", "signer-ecdsa", ECDSA_SHA256, roomy()),
        ("roles", "signer-rsa", RSA_SHA256, roles),
        ("policy", "signer-rsa", RSA_SHA256, policy),
        // A time stamp in the reserved space is no change, so the certification does not stop it.
        ("certified", "signer-rsa", RSA_SHA256, certified),
    ] {
        let pdf = stamped(signer, algorithm, &options, &format!("bt-pades-{name}"));
        assert_golden(&format!("pades/bt-{name}.pdf"), &pdf);
    }
}

#[test]
fn a_signature_takes_a_second_time_stamp() {
    for (name, signer_name, algorithm) in [
        ("rsa", "signer-rsa", RSA_SHA256),
        ("ecdsa", "signer-ecdsa", ECDSA_SHA256),
    ] {
        let once = stamped(
            signer_name,
            algorithm,
            &roomy(),
            &format!("bt-pades-{name}"),
        );
        let twice = stamp_pdf(&once, FIELD, Sha512, &format!("bt-pades-{name}-second"));
        assert_eq!(twice.len(), once.len());
        let stamps = signer(&twice, FIELD).signature_time_stamps().to_vec();
        assert_eq!(stamps.len(), 2);
        assert!(stamps.contains(&signer(&once, FIELD).signature_time_stamps()[0]));
        assert_golden(&format!("pades/bt-{name}-twice.pdf"), &twice);
    }
}

#[test]
fn tampered_copies_match_their_golden_vectors() {
    let pdf = add(&signed(), FIELD, &token()).unwrap();
    let at = pdf.windows(13).position(|w| w == b"[0 0 200 200]");
    let mut content = pdf.clone();
    content[at.unwrap() + 5] = b'3';
    assert_golden("pades/bt-rsa-tampered-content.pdf", &content);

    // The token ends in the signature value of the TSA.
    let hex = common::hex(token().as_bytes());
    let (rest, last) = hex.split_at(hex.len() - 1);
    let other = if last == "0" { "1" } else { "0" };
    let tampered = replace(&pdf, &hex, &format!("{rest}{other}"));
    assert_golden("pades/bt-rsa-tampered-token.pdf", &tampered);
}

#[test]
fn a_time_stamp_that_does_not_fit_gives_both_sizes() {
    let pdf = sign(&blank(), &Options::default());
    let token = common::tsa::token("bt-pades-no-space", &request(&pdf, FIELD).unwrap());
    let reserved = signature(&pdf, FIELD).contents().len();
    let needed = cades::add_signature_time_stamp(&cms(&pdf, FIELD), &SignerPath::signer(0), &token);
    let needed = needed.unwrap().len();
    assert!(needed > reserved);
    let error = Error::Pdf(PdfError::NotEnoughSpace { needed, reserved });
    assert_eq!(add(&pdf, FIELD, &token), Err(error));
}

fn refused(pdf: &[u8], field: &str, token: &TimeStampToken, error: &Error) {
    assert_eq!(request(pdf, field).as_ref(), Err(error));
    assert_eq!(add(pdf, field, token).as_ref(), Err(error));
}

fn covered_by(field: &str, by: &str) -> Error {
    let (field, by) = (field.to_owned(), by.to_owned());
    PdfError::SignatureCovered { field, by }.into()
}

#[test]
fn a_signature_that_a_later_one_covers_is_refused() {
    let token = token();
    let two = sign(&signed(), &roomy());
    refused(&two, FIELD, &token, &covered_by(FIELD, "Signature2"));
    // A document time stamp differs in what its dictionary says it is.
    let at = common::pades::last(&two, b"/ETSI.CAdES.detached");
    let mut stamped = two.clone();
    stamped[at..at + 20].copy_from_slice(b"/ETSI.RFC3161       ");
    let kind = signature(&stamped, "Signature2").kind();
    assert_eq!(kind, rades::pades::SignatureKind::DocumentTimeStamp);
    refused(&stamped, FIELD, &token, &covered_by(FIELD, "Signature2"));
    // One whose `/ByteRange` cannot be read might cover it.
    let at = common::pades::last(&two, b"/ByteRange [0 ");
    let mut broken = two.clone();
    broken[at + 12..at + 14].copy_from_slice(b".5");
    refused(&broken, FIELD, &token, &covered_by(FIELD, "Signature2"));
}

#[test]
fn the_last_signature_is_stamped_and_the_ones_it_covers_stay_as_they_were() {
    let earlier = sign(&blank(), &Options::default());
    let two = sign_with(&earlier, "signer-ecdsa", ECDSA_SHA256, &roomy());
    let stamped = stamp_pdf(&two, "Signature2", Sha256, "bt-pades-multi");
    assert!(stamped.starts_with(&earlier));
    assert_eq!(
        signature(&stamped, FIELD).contents(),
        signature(&two, FIELD).contents()
    );
    assert_eq!(
        signer(&stamped, "Signature2").signature_time_stamps().len(),
        1
    );
    assert_golden("pades/bt-multi.pdf", &stamped);
}

/// `pdf` with the object of its only signature dictionary written again in a later revision that
/// nothing signs, or with another object there.
fn later_revision(pdf: &[u8], object: Option<&str>) -> Vec<u8> {
    let text: String = pdf.iter().map(|b| char::from(*b)).collect();
    let start = text[..text.find("/ByteRange").unwrap()]
        .rfind(" 0 obj")
        .unwrap();
    let number: String = text[..start].lines().last().unwrap().to_owned();
    let body = &text[start..start + text[start..].find("endobj").unwrap()];
    let (number, body) = match object {
        Some(object) => ("90".to_owned(), format!(" 0 obj\n{object}\n")),
        None => (number, body.to_owned()),
    };
    append(pdf, &[format!("{number}{body}endobj\n")])
}

/// `pdf` with these whole objects in a revision of their own, with numbers up to 99.
fn append(pdf: &[u8], objects: &[String]) -> Vec<u8> {
    let at = common::pades::last(pdf, b"startxref\n") + 10;
    let previous = String::from_utf8_lossy(&pdf[at..]);
    let previous = previous.lines().next().unwrap();
    let (mut pdf, mut entries) = (pdf.to_vec(), String::new());
    for object in objects {
        let (number, _) = object.split_once(' ').unwrap();
        writeln!(entries, "{number} 1\n{:010} 00000 n ", pdf.len()).unwrap();
        pdf.extend(object.bytes());
    }
    let section = pdf.len();
    let end = format!(
        "xref\n{entries}trailer\n<< /Size 100 /Root 1 0 R /Prev {previous} >>\n\
         startxref\n{section}\n%%EOF\n"
    );
    pdf.extend(end.bytes());
    pdf
}

/// [`signed`] with another signature, of that `/ByteRange`, in the field `Other` of a later revision.
fn with_other(byte_range: &str) -> Vec<u8> {
    append(
        &signed(),
        &[
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R \
             /AcroForm << /Fields [90 0 R 5 0 R] /SigFlags 3 >> >>\nendobj\n"
                .to_owned(),
            "90 0 obj\n<< /FT /Sig /T (Other) /V 91 0 R >>\nendobj\n".to_owned(),
            format!(
                "91 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached \
                 /ByteRange {byte_range} /Contents <deadbeef> >>\nendobj\n"
            ),
        ],
    )
}

#[test]
fn another_signature_that_covers_no_byte_of_the_reserved_space_does_not_matter() {
    let pdf = signed();
    let Range { start, end } = space(&pdf, FIELD);
    for byte_range in [
        format!("[0 {start} {end} {}]", pdf.len() - end),
        format!("[{} 10 {} 10]", end + 1, end + 20),
    ] {
        let pdf = with_other(&byte_range);
        assert!(signature(&pdf, "Other").byte_range().is_ok());
        let stamped = add(&pdf, FIELD, &token()).unwrap();
        assert_eq!(signer(&stamped, FIELD).signature_time_stamps(), [token()]);
    }
}

#[test]
fn a_later_revision_that_is_not_signed_does_not_matter() {
    let pdf = later_revision(&signed(), Some("<< >>"));
    let stamped = add(&pdf, FIELD, &token()).unwrap();
    assert_eq!(signer(&stamped, FIELD).signature_time_stamps(), [token()]);
}

#[test]
fn a_signature_written_again_outside_its_space_is_refused() {
    let pdf = later_revision(&signed(), None);
    let invalid = Error::Pdf(PdfError::InvalidEntry("/Contents"));
    assert_eq!(add(&pdf, FIELD, &token()), Err(invalid));
}

#[test]
fn a_token_for_another_signature_value_is_refused() {
    let other = sign(&blank(), &roomy().location("Sevilla"));
    let mismatch = Error::from(TimeStampError::ImprintMismatch);
    assert_eq!(add(&other, FIELD, &token()), Err(mismatch));
}

#[test]
fn a_signature_of_another_program_is_stamped_if_it_has_space_left() {
    let autofirma = common::read("autofirma/pdf-rsa.pdf");
    let name = Document::open(&autofirma).unwrap().signature_fields()[0]
        .name()
        .to_owned();
    let adbe = foreign("adbe.pkcs7.detached", &Contents::Cms);
    for (case, field, pdf) in [("autofirma", &*name, autofirma), ("adbe", "Foreign", adbe)] {
        let stamped = stamp_pdf(&pdf, field, Sha256, &format!("bt-pades-{case}"));
        assert_eq!(stamped.len(), pdf.len());
        assert_eq!(signer(&stamped, field).signature_time_stamps().len(), 1);
        assert_golden(&format!("pades/bt-{case}.pdf"), &stamped);
    }
}

#[test]
fn a_field_with_no_signature_to_stamp_is_refused() {
    let named = |error: fn(String) -> PdfError, name: &str| Error::Pdf(error(name.to_owned()));
    let token = token();
    let refused = |pdf: &[u8], field, error| refused(pdf, field, &token, &error);
    refused(&signed(), "Other", named(PdfError::FieldNotFound, "Other"));
    let fields = [
        (4, "<< /FT /Sig /T (Empty) >>"),
        (5, "<< /FT /Tx /T (Notes) >>"),
    ];
    let form = one_page("/AcroForm << /Fields [4 0 R 5 0 R] >>", &fields).build();
    refused(&form, "Empty", named(PdfError::FieldNotSigned, "Empty"));
    refused(&form, "Notes", named(PdfError::NotASignatureField, "Notes"));

    let unfilled = foreign("ETSI.CAdES.detached", &Contents::Zeros);
    refused(
        &unfilled,
        "Foreign",
        named(PdfError::FieldNotSigned, "Foreign"),
    );
    for (sub_filter, contents) in [
        ("Vendor.Custom", Contents::Cms),
        ("ETSI.RFC3161", Contents::Garbage),
    ] {
        let pdf = foreign(sub_filter, &contents);
        refused(&pdf, "Foreign", named(PdfError::NotCmsSignature, "Foreign"));
    }
}

#[test]
fn an_unreadable_signature_is_malformed_whatever_its_byte_range() {
    let garbage = foreign("ETSI.CAdES.detached", &Contents::Garbage);
    let unusable = replace(&garbage, "/ByteRange [0 ", "/ByteRange [.5");
    assert!(signature(&unusable, "Foreign").byte_range().is_err());
    for pdf in [garbage, unusable] {
        for result in [
            request(&pdf, "Foreign").err(),
            add(&pdf, "Foreign", &token()).err(),
        ] {
            assert!(
                matches!(result, Some(Error::MalformedSignature(_))),
                "{result:?}"
            );
        }
    }
}

#[test]
fn a_byte_range_that_does_not_leave_out_just_the_contents_is_refused() {
    let pdf = signed();
    let space = space(&pdf, FIELD);
    let after = pdf.len() - space.end;
    let written = format!("[0 {} {} {after}", space.start, space.end);
    let invalid = Error::Pdf(PdfError::InvalidEntry("/ByteRange"));
    for (first, second) in [
        (space.start + 1, space.end),
        (space.start - 1, space.end),
        (space.start, space.end - 1),
        (space.start, space.end + 1),
        (space.end, space.start),
    ] {
        let other = format!("[0 {first} {second} {}", after - 1);
        let other = format!("{other:<width$}", width = written.len());
        refused(&replace(&pdf, &written, &other), FIELD, &token(), &invalid);
    }
}

#[test]
fn a_signature_with_two_signers_is_refused() {
    let pdf = foreign("adbe.pkcs7.detached", &Contents::Cms);
    let space = space(&pdf, "Foreign");
    let covered = [&pdf[..space.start], &pdf[space.end..]].concat();
    let pending = cades::co_sign(
        &cms(&pdf, "Foreign"),
        Some(cades::Content::Detached(&covered)),
        &common::certificate("signer-ecdsa"),
        ECDSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &cades::Options::default(),
    )
    .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    let hex = common::hex(&pending.complete(&[value]).unwrap());
    let mut two = pdf.clone();
    two[space.start + 1..][..hex.len()].copy_from_slice(hex.as_bytes());
    let invalid = Error::Pdf(PdfError::InvalidEntry("/Contents"));
    refused(&two, "Foreign", &token(), &invalid);
}
