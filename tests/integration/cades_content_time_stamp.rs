//! The `content-time-stamp` attribute (EN 319 122-1, section 5.2.8).

use crate::common;

use common::cms::{children, resigned};
use der::Encode;
use der::asn1::ObjectIdentifier;
use rades::cades::{self, Content, Options};
use rades::time_stamp::TimeStampToken;
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};
use sha2::Digest;

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const SIGNING_TIME: u64 = 1_792_584_000;
const ID_CONTENT_TIME_STAMP: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.20");

fn token(name: &str) -> TimeStampToken {
    common::time_stamp_request(name)
        .check(&common::read(&format!("tsa/{name}.tsr")))
        .unwrap()
}

fn with(token: TimeStampToken) -> Options {
    Options::default().content_time_stamp(token)
}

fn pending(content: Content<'_>, options: &Options) -> Result<cades::PendingSignature, Error> {
    cades::sign(
        content,
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        options,
    )
}

fn signature(content: Content<'_>, options: &Options) -> Vec<u8> {
    let pending = pending(content, options).unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn content() -> Vec<u8> {
    common::read("cades/content.txt")
}

#[test]
fn the_token_is_a_signed_attribute_and_decoding_returns_it() {
    let content = content();
    let token = token("content");
    let decoded = cades::decode(&signature(
        Content::Detached(&content),
        &with(token.clone()),
    ))
    .unwrap();
    let signer = &decoded.signers()[0];
    assert_eq!(signer.content_time_stamps(), std::slice::from_ref(&token));
    let attribute = signer.signed_attribute(ID_CONTENT_TIME_STAMP).unwrap();
    assert_eq!(attribute.values(), [token.as_bytes().to_vec()]);
}

#[test]
fn without_the_option_there_is_no_content_time_stamp() {
    let content = content();
    let decoded =
        cades::decode(&signature(Content::Detached(&content), &Options::default())).unwrap();
    assert_eq!(decoded.signers()[0].content_time_stamps(), []);
    assert!(
        decoded.signers()[0]
            .signed_attribute(ID_CONTENT_TIME_STAMP)
            .is_none()
    );
}

#[test]
fn a_token_for_other_content_is_rejected_in_every_content_mode() {
    let other = b"other content".to_vec();
    let digest = sha2::Sha256::digest(&other);
    for content in [
        Content::Detached(&other),
        Content::Attached(&other),
        Content::Digest {
            algorithm: DigestAlgorithm::Sha256,
            digest: &digest,
        },
    ] {
        assert!(
            matches!(
                pending(content, &with(token("content"))),
                Err(Error::ContentTimeStampMismatch)
            ),
            "{content:?}"
        );
    }
}

#[test]
fn a_token_for_the_content_is_accepted_in_every_content_mode() {
    let content = content();
    let digest = sha2::Sha256::digest(&content);
    for content in [
        Content::Detached(&content),
        Content::Attached(&content),
        Content::Digest {
            algorithm: DigestAlgorithm::Sha256,
            digest: &digest,
        },
    ] {
        assert!(
            pending(content, &with(token("content"))).is_ok(),
            "{content:?}"
        );
    }
}

#[test]
fn the_token_may_use_another_algorithm_than_the_signature() {
    let content = content();
    let decoded = cades::decode(&signature(
        Content::Detached(&content),
        &with(token("policy")),
    ))
    .unwrap();
    assert_eq!(
        decoded.signers()[0].content_time_stamps()[0]
            .imprint()
            .algorithm(),
        ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3")
    );
}

#[test]
fn another_algorithm_than_the_given_digest_needs_the_content() {
    let content = content();
    let digest = sha2::Sha256::digest(&content);
    let error = pending(
        Content::Digest {
            algorithm: DigestAlgorithm::Sha256,
            digest: &digest,
        },
        &with(token("policy")),
    )
    .unwrap_err();
    assert!(
        matches!(error, Error::ContentTimeStampNeedsContent { .. }),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "the content time stamp is over SHA-512, so the content is needed: a digest of it was given with SHA-256"
    );
}

#[test]
fn it_matches_the_golden_vectors() {
    let content = content();
    let digest = sha2::Sha256::digest(&content);
    let options = with(token("content"));
    let detached = signature(Content::Detached(&content), &options);
    common::assert_golden(
        "cades/bb-detached-rsa-sha256-content-time-stamp.p7m",
        &detached,
    );
    common::assert_golden(
        "cades/bb-attached-rsa-sha256-content-time-stamp.p7m",
        &signature(Content::Attached(&content), &options),
    );
    common::assert_golden(
        "cades/bb-digest-rsa-sha256-content-time-stamp.p7m",
        &signature(
            Content::Digest {
                algorithm: DigestAlgorithm::Sha256,
                digest: &digest,
            },
            &options,
        ),
    );
    let mut tampered = detached;
    let at = tampered
        .windows(10)
        .position(|w| w == b"2610211200")
        .unwrap()
        + 3;
    tampered[at] = b'1';
    common::assert_golden(
        "cades/bb-detached-rsa-sha256-content-time-stamp-tampered.p7m",
        &tampered,
    );
    common::assert_golden(
        "cades/bb-detached-rsa-sha256-content-time-stamp-other.p7m",
        &signed_with_a_token_for_other_content(&content),
    );
}

/// A well-signed signature whose content time stamp is of other content, which rades refuses to
/// make.
fn signed_with_a_token_for_other_content(content: &[u8]) -> Vec<u8> {
    let right = token("content");
    let signature = signature(Content::Detached(content), &with(right.clone()));
    resigned(&signature, |attributes| {
        let at = position(attributes);
        attributes[at] =
            common::substitute(&attributes[at], right.as_bytes(), token("other").as_bytes());
    })
}

/// Where the `content-time-stamp` is among the signed attributes.
fn position(attributes: &[Vec<u8>]) -> usize {
    let oid = ID_CONTENT_TIME_STAMP.to_der().unwrap();
    let is_it = |attribute: &Vec<u8>| children(attribute)[0] == oid;
    attributes.iter().position(is_it).unwrap()
}

#[test]
fn every_content_time_stamp_is_returned() {
    let (first, second) = (token("content"), token("policy"));
    let signature = signature(Content::Detached(&content()), &with(first.clone()));
    let twice = resigned(&signature, |attributes| {
        let another = &attributes[position(attributes)];
        attributes.push(common::substitute(
            another,
            first.as_bytes(),
            second.as_bytes(),
        ));
    });
    let decoded = cades::decode(&twice).unwrap();
    let found = decoded.signers()[0].content_time_stamps();
    assert_eq!(found.len(), 2);
    assert!(found.contains(&first) && found.contains(&second));
}

#[test]
fn a_co_signer_may_add_one_and_the_same_check_applies() {
    let content = content();
    let first = common::read("cades/bb-detached-rsa-sha256.p7m");
    let co_sign = |name: &str| {
        cades::co_sign(
            &first,
            Some(Content::Detached(&content)),
            &common::certificate("signer-ecdsa"),
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            &with(token(name)),
        )
    };
    let pending = co_sign("content").unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    let decoded = cades::decode(&pending.complete(&[value]).unwrap()).unwrap();
    assert!(
        decoded
            .signers()
            .iter()
            .any(|signer| !signer.content_time_stamps().is_empty())
    );
    assert!(matches!(
        co_sign("other"),
        Err(Error::ContentTimeStampMismatch)
    ));
}
