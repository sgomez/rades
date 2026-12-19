//! The `AllDataObjectsTimeStamp` of a XAdES signature: a token over what its references yield.

use crate::common;

use common::FixedRng;
use common::tsa::token;
use rades::DigestAlgorithm::{self, Sha256, Sha512};
use rades::xades::{self, Detached, Object, Options, PendingSignature};
use rades::{Error, SignatureAlgorithm, SigningTime};
use sha2::Digest as _;

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

fn sign(objects: &[Object], options: &Options) -> PendingSignature {
    xades::sign_enveloping_all(
        objects,
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        options,
    )
    .unwrap()
}

fn hello() -> Vec<u8> {
    common::read("xades/hello.txt")
}

fn pending() -> PendingSignature {
    sign(&[Object::new("text/plain", &hello())], &Options::default())
}

fn answer(
    pending: &PendingSignature,
    algorithm: DigestAlgorithm,
    name: &str,
) -> rades::time_stamp::TimeStampToken {
    let request = pending
        .content_time_stamp_request(algorithm, None, &mut FixedRng(0x91))
        .unwrap();
    token(name, &request)
}

fn complete(pending: &PendingSignature) -> String {
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    String::from_utf8(pending.clone().complete(&[value]).unwrap()).unwrap()
}

fn stamped(name: &str) -> PendingSignature {
    let pending = pending();
    let token = answer(&pending, Sha256, name);
    pending.content_time_stamp(&token).unwrap()
}

#[test]
fn the_pending_signature_exposes_the_output_of_each_reference_concatenated() {
    let (text, binary) = (hello(), common::read("xades/data.bin"));
    let pending = sign(
        &[
            Object::new("text/plain", &text),
            Object::new("application/octet-stream", &binary),
        ],
        &Options::default(),
    );
    assert_eq!(
        pending.content_time_stamp_data().unwrap(),
        [text, binary].concat()
    );
}

#[test]
fn an_enveloped_signature_exposes_the_canonical_document_without_it() {
    let canonical = "<doc xmlns=\"urn:example\"><line>Hello, world</line></doc>";
    let pending = xades::Document::open(canonical.as_bytes())
        .unwrap()
        .sign_enveloped(
            xades::EnvelopedForm::Alone,
            "text/xml",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            &Options::default(),
        )
        .unwrap();
    assert_eq!(
        pending.content_time_stamp_data().as_deref(),
        Some(canonical.as_bytes())
    );
}

#[test]
fn a_detached_digest_alone_has_nothing_to_stamp() {
    let digest = sha2::Sha256::digest(hello());
    let pending = xades::sign_detached(
        &[Detached::from_digest("hello.txt", "text/plain", &digest)],
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &Options::default(),
    )
    .unwrap();
    assert_eq!(pending.content_time_stamp_data(), None);
    let request = pending.content_time_stamp_request(Sha256, None, &mut FixedRng(0x91));
    assert_eq!(request.unwrap_err(), Error::NoContentToTimeStamp);
}

#[test]
fn the_token_is_written_with_its_canonicalization_after_the_data_object_formats() {
    let xml = complete(&stamped("bt-xades-ct-content"));
    let start = xml.find("<xades:AllDataObjectsTimeStamp ").unwrap();
    let stamp = &xml[start
        ..xml[start..]
            .find("</xades:AllDataObjectsTimeStamp>")
            .unwrap()
            + start];
    assert!(
        stamp.starts_with("<xades:AllDataObjectsTimeStamp Id=\"time-stamp-id-"),
        "{stamp}"
    );
    assert!(stamp.contains(
        "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\">\
         </ds:CanonicalizationMethod><xades:EncapsulatedTimeStamp Id=\"time-stamp-token-id-"
    ));
    assert!(xml.find("</xades:DataObjectFormat>").unwrap() < start);
    assert!(xml.find("</xades:SignedDataObjectProperties>").unwrap() > start);
}

#[test]
fn the_stamp_names_the_canonicalization_the_options_chose() {
    let options =
        Options::default().signature_canonicalization(xades::Canonicalization::Inclusive11);
    let pending = sign(&[Object::new("text/plain", &hello())], &options);
    let token = answer(&pending, Sha256, "bt-xades-ct-c14n11");
    let xml = complete(&pending.content_time_stamp(&token).unwrap());
    assert!(xml.contains(
        "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2006/12/xml-c14n11\">\
         </ds:CanonicalizationMethod><xades:EncapsulatedTimeStamp"
    ));
}

#[test]
fn the_data_to_sign_changes_once_the_time_stamp_is_added() {
    let before = pending();
    let after = stamped("bt-xades-ct-content");
    assert_ne!(before.data_to_sign()[0], after.data_to_sign()[0]);
    assert_eq!(
        before.content_time_stamp_data(),
        after.content_time_stamp_data()
    );
}

#[test]
fn the_token_may_use_another_digest_than_the_signatures() {
    let pending = pending();
    let token = answer(&pending, Sha512, "bt-xades-ct-sha512");
    assert!(pending.content_time_stamp(&token).is_ok());
}

#[test]
fn a_token_over_other_data_is_refused() {
    let other = sign(&[Object::new("text/plain", b"other")], &Options::default());
    let token = answer(&other, Sha256, "bt-xades-ct-other");
    assert_eq!(
        pending().content_time_stamp(&token).unwrap_err(),
        Error::ContentTimeStampMismatch
    );
}

#[test]
fn a_second_token_replaces_the_first() {
    let first = stamped("bt-xades-ct-content");
    let token = answer(&first, Sha512, "bt-xades-ct-sha512");
    let xml = complete(&first.content_time_stamp(&token).unwrap());
    assert_eq!(xml.matches("<xades:AllDataObjectsTimeStamp ").count(), 1);
}

#[test]
fn a_signed_key_info_is_stamped_after_the_content() {
    let pending = sign(
        &[Object::new("text/plain", &hello())],
        &Options::default().sign_key_info(true),
    );
    let data = pending.content_time_stamp_data().unwrap();
    let key_info = String::from_utf8(data[hello().len()..].to_vec()).unwrap();
    assert!(data.starts_with(&hello()));
    assert!(key_info.starts_with("<ds:KeyInfo "), "{key_info}");
    assert!(key_info.ends_with("</ds:KeyInfo>"), "{key_info}");
}
