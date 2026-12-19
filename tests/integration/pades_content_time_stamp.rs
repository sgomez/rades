//! The `content-time-stamp` of a PAdES signature: a token over the bytes of its `/ByteRange`.

use crate::common;

use std::ops::Range;

use common::pdf::{one_page, replace};
use common::tsa::{stamp_pdf, token};
use common::{FixedRng, assert_golden};
use rades::DigestAlgorithm::{self, Sha256, Sha512};
use rades::pades::{
    CertificationLevel, Document, Options, PdfError, PendingSignature, SignatureContent,
};
use rades::time_stamp::TimeStampToken;
use rades::{CommitmentType, CommitmentTypeIndication, Error, ExplicitPolicy, ObjectIdentifier};
use sha2::Digest;

const FIELD: &str = "Signature1";
/// Enough for the tokens of the test TSA.
const ALLOWANCE: usize = 4096;

fn blank() -> Vec<u8> {
    one_page("", &[]).build()
}

fn roomy() -> Options {
    Options::default().time_stamp_allowance(ALLOWANCE)
}

fn pending(options: &Options) -> PendingSignature {
    common::pades::pending(&blank(), "signer-rsa", common::pades::RSA_SHA256, options).unwrap()
}

/// The request of `pending` for `algorithm`, answered by the test TSA under `name`.
fn answer(pending: &PendingSignature, algorithm: DigestAlgorithm, name: &str) -> TimeStampToken {
    let request = pending
        .content_time_stamp_request(algorithm, None, &mut FixedRng(0x91))
        .unwrap();
    token(name, &request)
}

fn complete(pending: &PendingSignature) -> Vec<u8> {
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.clone().complete(&[value]).unwrap()
}

/// Signs with a content time stamp of `algorithm`, answered under `name`.
fn signed(options: &Options, algorithm: DigestAlgorithm, name: &str) -> Vec<u8> {
    let pending = pending(options);
    let token = answer(&pending, algorithm, name);
    complete(&pending.content_time_stamp(&token).unwrap())
}

fn signer(pdf: &[u8]) -> rades::cades::Signer {
    let document = Document::open(pdf).unwrap();
    let field = document.signature_fields().first().unwrap();
    match field.signature().unwrap().content() {
        SignatureContent::Cms(cms) => cms.signers()[0].clone(),
        other => panic!("{other:?}"),
    }
}

/// The bytes the first signature covers, and the space it leaves out.
fn covered(pdf: &[u8]) -> (Vec<u8>, Range<usize>) {
    let document = Document::open(pdf).unwrap();
    let signature = document.signature_fields()[0].signature().unwrap();
    let [before, after] = signature.byte_range().unwrap() else {
        panic!("{:?}", signature.byte_range());
    };
    (
        [&pdf[before.clone()], &pdf[after.clone()]].concat(),
        before.end..after.start,
    )
}

#[test]
fn the_token_covers_the_bytes_of_the_byte_range_and_the_attribute_is_signed() {
    let pdf = signed(&roomy(), Sha256, "bt-pades-ct-content");
    let signer = signer(&pdf);
    let [stamp] = signer.content_time_stamps() else {
        panic!("{:?}", signer.content_time_stamps());
    };
    let (bytes, _) = covered(&pdf);
    assert_eq!(
        stamp.imprint().digest(),
        sha2::Sha256::digest(bytes).as_slice()
    );
    let oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.20");
    assert!(signer.signed_attribute(oid).is_some());
}

#[test]
fn the_data_to_sign_changes_and_the_pdf_is_the_same_but_for_the_reserved_space() {
    let bare = pending(&roomy());
    let token = answer(&bare, Sha256, "bt-pades-ct-content");
    let stamped = bare.clone().content_time_stamp(&token).unwrap();
    assert_ne!(bare.data_to_sign(), stamped.data_to_sign());

    let (before, after) = (complete(&bare), complete(&stamped));
    let (_, Range { start, end }) = covered(&before);
    assert_eq!(after.len(), before.len());
    assert_eq!(after[..start], before[..start]);
    assert_eq!(after[end..], before[end..]);
    assert_ne!(after[start..end], before[start..end]);
}

#[test]
fn a_token_for_other_content_is_refused() {
    let first = pending(&roomy());
    let other = pending(&roomy().location("Sevilla"));
    let token = answer(&other, Sha256, "bt-pades-ct-other");
    assert_eq!(
        first.content_time_stamp(&token).err(),
        Some(Error::ContentTimeStampMismatch)
    );
    // The token of the CAdES tests stamps other bytes in another algorithm.
    let cades = common::time_stamp_request("content")
        .check(&common::read("tsa/content.tsr"))
        .unwrap();
    assert_eq!(
        pending(&roomy()).content_time_stamp(&cades).err(),
        Some(Error::ContentTimeStampMismatch)
    );
}

#[test]
fn a_token_that_does_not_fit_the_allowance_gives_both_sizes() {
    let roomy_pending = pending(&roomy());
    let token = answer(&roomy_pending, Sha256, "bt-pades-ct-content");
    let needed = signer_cms_len(&complete(
        &roomy_pending.content_time_stamp(&token).unwrap(),
    ));

    let tight = pending(&Options::default());
    let reserved = {
        let pdf = complete(&tight);
        let document = Document::open(&pdf).unwrap();
        let contents = document.signature_fields()[0]
            .signature()
            .unwrap()
            .contents();
        contents.len()
    };
    let token = answer(&tight, Sha256, "bt-pades-ct-tight");
    let error = PdfError::NotEnoughSpace { needed, reserved };
    assert!(needed > reserved);
    assert_eq!(tight.content_time_stamp(&token).err(), Some(error.into()));
}

#[test]
fn a_token_that_fills_the_reserved_space_exactly_is_accepted() {
    let reserved = |pdf: &[u8]| (covered(pdf).1.len() - 2) / 2;
    let wide = signed(&roomy(), Sha256, "bt-pades-ct-content");
    let spare = reserved(&wide) - signer_cms_len(&wide);
    let options = Options::default().time_stamp_allowance(ALLOWANCE - spare);
    let exact = signed(&options, Sha256, "bt-pades-ct-exact");
    assert_eq!(signer_cms_len(&exact), reserved(&exact));
    assert_eq!(signer(&exact).content_time_stamps().len(), 1);
}

/// The length of the CMS of the first signature, without its padding.
fn signer_cms_len(pdf: &[u8]) -> usize {
    let document = Document::open(pdf).unwrap();
    let contents = document.signature_fields()[0]
        .signature()
        .unwrap()
        .contents();
    let (header, value, _) = common::split(contents);
    header.len() + value.len()
}

#[test]
fn another_digest_than_the_signatures_is_accepted() {
    let pdf = signed(&roomy(), Sha512, "bt-pades-ct-content-sha512");
    let signer = signer(&pdf);
    let imprint = signer.content_time_stamps()[0].imprint();
    let (bytes, _) = covered(&pdf);
    assert_eq!(imprint.digest(), sha2::Sha512::digest(bytes).as_slice());
}

fn commitment() -> CommitmentTypeIndication {
    CommitmentTypeIndication::new(CommitmentType::ProofOfApproval)
}

fn all() -> Options {
    roomy()
        .claimed_roles(["supplier"])
        .signature_policy(ExplicitPolicy::age_v1_9())
        .commitment_type(commitment())
}

#[test]
fn it_goes_with_a_signature_time_stamp_a_policy_a_commitment_type_and_roles() {
    let pdf = signed(&all(), Sha256, "bt-pades-ct-content-all");
    let stamped = stamp_pdf(&pdf, FIELD, Sha256, "bt-pades-content-all");
    let signer = signer(&stamped);
    assert_eq!(signer.content_time_stamps().len(), 1);
    assert_eq!(signer.signature_time_stamps().len(), 1);
    assert_golden("pades/bt-content-all.pdf", &stamped);
}

#[test]
fn it_goes_with_a_certification() {
    let options = roomy().certify(CertificationLevel::NoChanges);
    let pdf = signed(&options, Sha256, "bt-pades-ct-content-certified");
    assert_eq!(signer(&pdf).content_time_stamps().len(), 1);
    assert_eq!(
        Document::open(&pdf).unwrap().certification(),
        Some(CertificationLevel::NoChanges)
    );
}

#[test]
fn every_content_time_stamp_matches_its_golden_vector() {
    let pdf = signed(&roomy(), Sha256, "bt-pades-ct-content");
    assert_golden("pades/bb-content.pdf", &pdf);
    let other = signed(&roomy(), Sha512, "bt-pades-ct-content-sha512");
    assert_golden("pades/bb-content-sha512.pdf", &other);
    let both = stamp_pdf(&pdf, FIELD, Sha256, "bt-pades-content");
    assert_golden("pades/bt-content.pdf", &both);
}

#[test]
fn tampered_copies_match_their_golden_vectors() {
    let pdf = signed(&roomy(), Sha256, "bt-pades-ct-content");
    let at = pdf.windows(13).position(|w| w == b"[0 0 200 200]");
    let mut content = pdf.clone();
    content[at.unwrap() + 5] = b'3';
    assert_golden("pades/bb-content-tampered-content.pdf", &content);

    // The token ends in the signature value of the TSA.
    let token = signer(&pdf).content_time_stamps()[0].clone();
    let hex = common::hex(token.as_bytes());
    let (rest, last) = hex.split_at(hex.len() - 1);
    let other = if last == "0" { "1" } else { "0" };
    let tampered = replace(&pdf, &hex, &format!("{rest}{other}"));
    assert_golden("pades/bb-content-tampered-token.pdf", &tampered);
}
