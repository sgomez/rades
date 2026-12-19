//! The `IndividualDataObjectsTimeStamp`s of a XAdES signature: tokens over the objects named.

use crate::common;

use common::FixedRng;
use common::tsa::token;
use rades::DigestAlgorithm::{self, Sha256, Sha512};
use rades::time_stamp::TimeStampToken;
use rades::xades::{
    self, AgeOptions, AgePackaging, Detached, Document, EnvelopedForm, Object, Options,
    PendingSignature,
};
use rades::{Error, SignatureAlgorithm, SigningTime};
use sha2::Digest as _;

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(SIGNING_TIME).unwrap()
}

fn text() -> Vec<u8> {
    common::read("xades/hello.txt")
}

fn binary() -> Vec<u8> {
    common::read("xades/data.bin")
}

fn sign(options: &Options) -> PendingSignature {
    let (text, binary) = (text(), binary());
    xades::sign_enveloping_all(
        &[
            Object::new("text/plain", &text),
            Object::new("application/octet-stream", &binary),
        ],
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        options,
    )
    .unwrap()
}

fn answer(
    pending: &PendingSignature,
    positions: &[usize],
    algorithm: DigestAlgorithm,
    name: &str,
) -> TimeStampToken {
    let request = pending
        .individual_time_stamp_request(positions, algorithm, None, &mut FixedRng(0x91))
        .unwrap();
    token(name, &request)
}

fn stamp(pending: PendingSignature, positions: &[usize], name: &str) -> PendingSignature {
    let token = answer(&pending, positions, Sha256, name);
    pending.individual_time_stamp(positions, &token).unwrap()
}

fn content_stamp(pending: PendingSignature, name: &str) -> PendingSignature {
    let request = pending
        .content_time_stamp_request(Sha256, None, &mut FixedRng(0x91))
        .unwrap();
    pending.content_time_stamp(&token(name, &request)).unwrap()
}

fn complete(pending: PendingSignature) -> String {
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    String::from_utf8(pending.complete(&[value]).unwrap()).unwrap()
}

/// The two time stamps of `tests/tsa` over the second object, then over both in reverse order.
fn twice() -> PendingSignature {
    let once = stamp(sign(&Options::default()), &[1], "bt-xades-it-second");
    stamp(once, &[1, 0], "bt-xades-it-both")
}

fn between<'a>(xml: &'a str, start: &str, end: &str) -> Vec<&'a str> {
    xml.match_indices(start)
        .map(|(at, _)| &xml[at..at + xml[at..].find(end).unwrap() + end.len()])
        .collect()
}

fn reference_ids(xml: &str) -> Vec<String> {
    let document = Document::open(xml.as_bytes()).unwrap();
    document.signatures()[0]
        .references()
        .iter()
        .filter_map(|r| r.id().map(str::to_owned))
        .collect()
}

#[test]
fn the_data_is_the_output_of_the_objects_named_in_the_order_given() {
    let pending = sign(&Options::default());
    assert_eq!(
        pending.individual_time_stamp_data(&[1, 0]).unwrap(),
        [binary(), text()].concat()
    );
    assert_eq!(pending.individual_time_stamp_data(&[0]).unwrap(), text());
}

#[test]
fn each_call_adds_a_time_stamp_and_changes_the_data_to_sign() {
    let before = sign(&Options::default());
    let once = stamp(before.clone(), &[1], "bt-xades-it-second");
    let twice = twice();
    assert_ne!(before.data_to_sign()[0], once.data_to_sign()[0]);
    assert_ne!(once.data_to_sign()[0], twice.data_to_sign()[0]);
    let xml = complete(twice);
    assert_eq!(
        xml.matches("<xades:IndividualDataObjectsTimeStamp ")
            .count(),
        2
    );
}

#[test]
fn each_time_stamp_includes_the_references_of_its_objects_in_order() {
    let xml = complete(twice());
    let ids = reference_ids(&xml);
    let stamps = between(
        &xml,
        "<xades:IndividualDataObjectsTimeStamp ",
        "</xades:IndividualDataObjectsTimeStamp>",
    );
    let include =
        |id: &str| format!("<xades:Include URI=\"#{id}\" referencedData=\"true\"></xades:Include>");
    assert!(
        stamps[0].contains(&format!(
            "\">{}<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\">\
             </ds:CanonicalizationMethod><xades:EncapsulatedTimeStamp Id=\"",
            include(&ids[1])
        )),
        "{}",
        stamps[0]
    );
    assert!(
        stamps[1].contains(&format!("{}{}<ds:", include(&ids[1]), include(&ids[0]))),
        "{}",
        stamps[1]
    );
}

#[test]
fn the_token_may_use_another_digest_than_the_signatures() {
    let pending = sign(&Options::default());
    let token = answer(&pending, &[0], Sha512, "bt-xades-it-sha512");
    assert!(pending.individual_time_stamp(&[0], &token).is_ok());
}

#[test]
fn a_token_over_other_objects_is_refused() {
    let pending = sign(&Options::default());
    let token = answer(&pending, &[1], Sha256, "bt-xades-it-second");
    assert_eq!(
        pending
            .clone()
            .individual_time_stamp(&[0], &token)
            .unwrap_err(),
        Error::ContentTimeStampMismatch
    );
    assert_eq!(
        pending.individual_time_stamp(&[1, 0], &token).unwrap_err(),
        Error::ContentTimeStampMismatch
    );
}

#[test]
fn individual_and_all_data_objects_time_stamps_go_together_in_any_order() {
    let individual_first = content_stamp(
        stamp(sign(&Options::default()), &[1], "bt-xades-it-second"),
        "bt-xades-ct-two",
    );
    let all_first = stamp(
        content_stamp(sign(&Options::default()), "bt-xades-ct-two"),
        &[1],
        "bt-xades-it-second",
    );
    assert_eq!(individual_first.data_to_sign(), all_first.data_to_sign());
    let xml = complete(all_first);
    let all = xml.find("</xades:AllDataObjectsTimeStamp>").unwrap();
    let individual = xml.find("<xades:IndividualDataObjectsTimeStamp ").unwrap();
    assert!(all < individual);
    assert!(xml.find("</xades:SignedDataObjectProperties>").unwrap() > individual);
}

#[test]
fn the_signed_key_info_is_never_an_object() {
    let pending = sign(&Options::default().sign_key_info(true));
    assert_eq!(
        pending.individual_time_stamp_data(&[2]).unwrap_err(),
        Error::TimeStampObjectOutOfRange {
            position: 2,
            objects: 2
        }
    );
    assert_eq!(
        pending.individual_time_stamp_data(&[0, 1]).unwrap(),
        [text(), binary()].concat()
    );
}

#[test]
fn positions_that_name_no_object_once_are_refused() {
    let pending = sign(&Options::default());
    assert_eq!(
        pending.individual_time_stamp_data(&[0, 2]).unwrap_err(),
        Error::TimeStampObjectOutOfRange {
            position: 2,
            objects: 2
        }
    );
    assert_eq!(
        pending.individual_time_stamp_data(&[1, 0, 1]).unwrap_err(),
        Error::TimeStampObjectRepeated { position: 1 }
    );
    assert_eq!(
        pending.individual_time_stamp_data(&[]).unwrap_err(),
        Error::NoObjectsToTimeStamp
    );
    let request = pending.individual_time_stamp_request(&[3], Sha256, None, &mut FixedRng(0x91));
    assert!(matches!(
        request.unwrap_err(),
        Error::TimeStampObjectOutOfRange { position: 3, .. }
    ));
}

#[test]
fn an_object_known_by_its_digest_alone_is_refused_and_the_others_are_stamped() {
    let digest = sha2::Sha256::digest(text());
    let bytes = binary();
    let pending = xades::sign_detached(
        &[
            Detached::from_digest("hello.txt", "text/plain", &digest),
            Detached::from_bytes("data.bin", "application/octet-stream", &bytes),
        ],
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        &Options::default(),
    )
    .unwrap();
    assert_eq!(
        pending.individual_time_stamp_data(&[0]).unwrap_err(),
        Error::NoContentToTimeStamp
    );
    assert_eq!(
        pending.individual_time_stamp_data(&[1, 0]).unwrap_err(),
        Error::NoContentToTimeStamp
    );
    assert_eq!(pending.individual_time_stamp_data(&[1]).unwrap(), bytes);
}

#[test]
fn an_enveloped_signature_has_one_object_the_canonical_document_without_it() {
    let canonical = "<doc xmlns=\"urn:example\"><line>Hello, world</line></doc>";
    let pending = Document::open(canonical.as_bytes())
        .unwrap()
        .sign_enveloped(
            EnvelopedForm::Alone,
            "text/xml",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            &Options::default(),
        )
        .unwrap();
    assert_eq!(
        pending.individual_time_stamp_data(&[0]).unwrap(),
        canonical.as_bytes()
    );
    assert!(matches!(
        pending.individual_time_stamp_data(&[1]).unwrap_err(),
        Error::TimeStampObjectOutOfRange { objects: 1, .. }
    ));
}

#[test]
fn the_age_recipe_takes_it() {
    let pending = Document::open(&common::read("xades/document.xml"))
        .unwrap()
        .sign_age(
            AgePackaging::Enveloped(EnvelopedForm::Alone),
            "text/xml",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            &AgeOptions::default(),
        )
        .unwrap();
    let xml = complete(stamp(pending, &[0], "bt-xades-it-age"));
    assert!(xml.contains("<xades:IndividualDataObjectsTimeStamp "));
    assert!(xml.contains("<xades:SigningCertificate>"));
}

#[test]
fn the_reader_returns_each_individual_time_stamp_as_written() {
    let xml = complete(twice());
    let document = Document::open(xml.as_bytes()).unwrap();
    let stamps: Vec<&str> = document.signatures()[0]
        .properties()
        .iter()
        .filter(|p| p.name() == "IndividualDataObjectsTimeStamp")
        .inspect(|p| assert!(p.is_signed()))
        .map(rades::xades::Property::xml)
        .collect();
    let written = between(
        &xml,
        "<xades:IndividualDataObjectsTimeStamp ",
        "</xades:IndividualDataObjectsTimeStamp>",
    );
    assert_eq!(stamps, written);
}
