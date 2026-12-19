//! The CAdES B-B cases DSS tests itself with, signed by rades; `oracles/dss` validates and compares them.

use crate::common;

use der::asn1::ObjectIdentifier;
use rades::cades::{self, Certificates, Content, ContentHints, Options, SignerPath};
use rades::{
    CommitmentType, CommitmentTypeIndication, DataToSign, DigestAlgorithm, DisplayText,
    DocSpecification, ExplicitPolicy, NoticeReference, PolicyDocument, PolicyHashAlgorithm,
    PolicyQualifier, SignatureAlgorithm, SignaturePolicyStore, SignatureValue, SignerAttributesV2,
    SignerLocation, SigningTime, UserNotice,
};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
/// 2050-01-01T00:00:00Z, the first `GeneralizedTime`.
const YEAR_2050: u64 = 2_524_608_000;
const RSA_SHA512: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha512);
const ECDSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
const POLICY_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.4.5.6");
const POLICY_URL: &str = "http://example.org/policy";
const DIGESTS: [(DigestAlgorithm, &str); 6] = [
    (DigestAlgorithm::Sha256, "sha256"),
    (DigestAlgorithm::Sha384, "sha384"),
    (DigestAlgorithm::Sha512, "sha512"),
    (DigestAlgorithm::Sha3_256, "sha3-256"),
    (DigestAlgorithm::Sha3_384, "sha3-384"),
    (DigestAlgorithm::Sha3_512, "sha3-512"),
];

fn value(algorithm: SignatureAlgorithm, data: &DataToSign) -> SignatureValue {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1("signer-rsa", data),
        SignatureAlgorithm::RsaPss(_) => common::sign_rsa_pss("signer-rsa", data),
        _ => common::sign_ecdsa("signer-ecdsa", data),
    }
}

/// `mime-type` is the one DSS always signs unless there are content hints.
fn options() -> Options {
    Options::default()
        .mime_type("application/octet-stream")
        .certificates(Certificates::Chain(vec![common::certificate(
            "intermediate",
        )]))
}

fn check_at(
    name: &str,
    content: Content<'_>,
    algorithm: SignatureAlgorithm,
    seconds: u64,
    options: &Options,
) -> Vec<u8> {
    let signer = match algorithm {
        SignatureAlgorithm::Ecdsa(_) => "signer-ecdsa",
        _ => "signer-rsa",
    };
    let pending = cades::sign(
        content,
        &common::certificate(signer),
        algorithm,
        SigningTime::from_unix_seconds(seconds).unwrap(),
        options,
    )
    .unwrap();
    let value = value(algorithm, &pending.data_to_sign()[0]);
    let signature = pending.complete(&[value]).unwrap();
    common::assert_golden(&format!("dss/{name}.p7m"), &signature);
    signature
}

fn check(name: &str, content: Content<'_>, algorithm: SignatureAlgorithm, options: &Options) {
    check_at(name, content, algorithm, SIGNING_TIME, options);
}

fn hello() -> Vec<u8> {
    common::read("dss/hello.txt")
}

fn check_policy(name: &str, policy: ExplicitPolicy) {
    check(
        name,
        Content::Attached(&hello()),
        RSA_SHA512,
        &options().signature_policy(policy),
    );
}

/// `CAdESLevelBTest`, without the other attributes of M2.
#[test]
fn content_hints_and_identifier() {
    let options = Options::default()
        .certificates(Certificates::Chain(vec![common::certificate(
            "intermediate",
        )]))
        .content_hints(ContentHints::new(
            Some("text/plain".to_owned()),
            ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1"),
        ))
        .content_identifier(b"TEST-PREFIX-TEST-SUFFIX".to_vec());
    check("hints", Content::Attached(&hello()), RSA_SHA512, &options);
}

/// `CAdESLevelBDetachedTest`, `CAdESLevelBWrongDetachedContextTest`.
#[test]
fn detached() {
    check(
        "detached",
        Content::Detached(&hello()),
        RSA_SHA512,
        &options(),
    );
}

/// `CAdESLevelBDetachedDigestDocumentTest`.
#[test]
fn detached_digest_is_the_detached_signature() {
    use sha2::Digest;
    let digest = sha2::Sha512::digest(hello());
    let content = Content::Digest {
        algorithm: DigestAlgorithm::Sha512,
        digest: &digest,
    };
    check("detached", content, RSA_SHA512, &options());
}

/// `CAdESLevelBDetachedEmptyDocTest`.
#[test]
fn detached_empty_document() {
    check(
        "detached-empty",
        Content::Detached(b""),
        RSA_SHA512,
        &options(),
    );
}

/// `CAdESLevelBOnlySigningCertTest`.
#[test]
fn only_the_signing_certificate() {
    check(
        "only-signer",
        Content::Attached(&hello()),
        RSA_SHA512,
        &options().certificates(Certificates::Signer),
    );
}

/// `CAdESLevelBNONEWithRSATest`, `CAdESLevelBEnvelopedRSASSAPSSTest` and `CAdESLevelBWithECDSATest`.
#[test]
fn every_scheme_with_every_digest() {
    for (digest, name) in DIGESTS {
        for (scheme, algorithm) in [
            ("rsa", SignatureAlgorithm::RsaPkcs1v15(digest)),
            ("pss", SignatureAlgorithm::RsaPss(digest)),
            ("ecdsa", SignatureAlgorithm::Ecdsa(digest)),
        ] {
            check(
                &format!("{scheme}-{name}"),
                Content::Attached(&hello()),
                algorithm,
                &options(),
            );
        }
    }
}

/// `CAdESLevelBAfter2049Test`.
#[test]
fn signing_time_after_2049() {
    check_at(
        "after-2049",
        Content::Attached(&hello()),
        RSA_SHA512,
        YEAR_2050,
        &options(),
    );
}

/// `CAdESLevelBEnvelopingEmbeddedSigTest`.
#[test]
fn a_signature_signs_another_signature() {
    let inner = check_at(
        "rsa-sha512",
        Content::Attached(&hello()),
        RSA_SHA512,
        SIGNING_TIME,
        &options(),
    );
    check(
        "nested-attached",
        Content::Attached(&inner),
        RSA_SHA512,
        &options(),
    );
    check(
        "nested-detached",
        Content::Detached(&inner),
        RSA_SHA512,
        &options(),
    );
}

/// `CAdESLevelBWithSignaturePolicyWithUriTest`; its policy store is in [`policy_stores`].
#[test]
fn policy_with_uri() {
    let policy = ExplicitPolicy::new(
        POLICY_OID,
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        vec![0x5a; 32],
    )
    .qualifier(PolicyQualifier::Spuri(POLICY_URL.to_owned()));
    check_policy("policy-uri", policy);
}

/// The policy document, which is `hello.txt`, and a local URI to it, added to a signature.
#[test]
fn policy_stores() {
    use sha2::Digest;
    let policy = ExplicitPolicy::new(
        POLICY_OID,
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        sha2::Sha256::digest(hello()).to_vec(),
    )
    .qualifier(PolicyQualifier::Spuri(POLICY_URL.to_owned()));
    let pending = cades::sign(
        Content::Attached(&hello()),
        &common::certificate("signer-rsa"),
        RSA_SHA512,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &options().signature_policy(policy),
    )
    .unwrap();
    let value = value(RSA_SHA512, &pending.data_to_sign()[0]);
    let signature = pending.complete(&[value]).unwrap();
    for (name, document) in [
        ("policy-store", PolicyDocument::Encoded(hello())),
        (
            "policy-store-uri",
            PolicyDocument::LocalUri("file:///policy.txt".to_owned()),
        ),
    ] {
        let store = SignaturePolicyStore::new(DocSpecification::Oid(POLICY_OID), document);
        let signature =
            cades::add_signature_policy_store(&signature, &SignerPath::signer(0), &store).unwrap();
        common::assert_golden(&format!("dss/{name}.p7m"), &signature);
    }
}

/// `CAdESLevelBWithSPQualifiersTest`.
#[test]
fn policy_with_every_qualifier() {
    let policy = ExplicitPolicy::new(POLICY_OID, PolicyHashAlgorithm::Sha1, vec![0x5a; 20])
        .qualifier(PolicyQualifier::Spuri(POLICY_URL.to_owned()))
        .qualifier(PolicyQualifier::UserNotice(UserNotice {
            notice_ref: Some(NoticeReference {
                organization: DisplayText::Utf8("rades test".to_owned()),
                notice_numbers: vec![1, 2, 3, 4],
            }),
            explicit_text: Some(DisplayText::Utf8("test notice".to_owned())),
        }))
        .qualifier(PolicyQualifier::DocSpecification(DocSpecification::Oid(
            POLICY_OID,
        )));
    check_policy("policy-qualifiers", policy);
}

/// `CAdESLevelBTest`: the signer location and the claimed role it signs.
#[test]
fn signer_location_and_claimed_role() {
    let options = options()
        .signer_location(
            SignerLocation::new()
                .country("LU")
                .locality("Kehlen")
                .postal_address(["Line1", "Line2"]),
        )
        .signer_attributes(SignerAttributesV2::claimed_roles(["supplier"]));
    check(
        "signer-attributes",
        Content::Attached(&hello()),
        RSA_SHA512,
        &options,
    );
}

/// `CAdESLevelBWithCommitmentTypeIndicationTest`.
#[test]
fn commitment_types() {
    for (name, commitment) in [
        ("origin", CommitmentType::ProofOfOrigin),
        ("receipt", CommitmentType::ProofOfReceipt),
        ("delivery", CommitmentType::ProofOfDelivery),
        ("sender", CommitmentType::ProofOfSender),
        ("approval", CommitmentType::ProofOfApproval),
        ("creation", CommitmentType::ProofOfCreation),
    ] {
        check(
            &format!("commitment-{name}"),
            Content::Attached(&hello()),
            RSA_SHA512,
            &options().commitment_type(CommitmentTypeIndication::new(commitment)),
        );
    }
}

/// `CAdESDoubleSignatureTest`, `CAdESDoubleSignatureDetachedTest`, with another signer.
#[test]
fn co_signatures() {
    let hello = hello();
    for (name, first, content) in [
        ("co-signed-attached", "rsa-sha512", None),
        (
            "co-signed-detached",
            "detached",
            Some(Content::Detached(&hello)),
        ),
    ] {
        let pending = cades::co_sign(
            &common::read(&format!("dss/{first}.p7m")),
            content,
            &common::certificate("signer-ecdsa"),
            ECDSA_SHA256,
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            &options(),
        )
        .unwrap();
        let value = value(ECDSA_SHA256, &pending.data_to_sign()[0]);
        let signature = pending.complete(&[value]).unwrap();
        common::assert_golden(&format!("dss/{name}.p7m"), &signature);
    }
}

/// `CAdESLevelBWithContentTimestampTest`: the token is given to both signers.
#[test]
fn content_time_stamp() {
    let token = common::time_stamp_request("other")
        .check(&common::read("tsa/other.tsr"))
        .unwrap();
    check(
        "content-time-stamp",
        Content::Attached(&hello()),
        RSA_SHA512,
        &options().content_time_stamp(token),
    );
}

/// `CAdESLevelBCounterSignatureTest`, with another signer.
#[test]
fn countersignature() {
    let options = Options::default().certificates(Certificates::Chain(vec![common::certificate(
        "intermediate",
    )]));
    let pending = cades::countersign(
        &common::read("dss/rsa-sha512.p7m"),
        &[SignerPath::signer(0)],
        &common::certificate("signer-ecdsa"),
        ECDSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &options,
    )
    .unwrap();
    let value = value(ECDSA_SHA256, &pending.data_to_sign()[0]);
    let signature = pending.complete(&[value]).unwrap();
    common::assert_golden("dss/counter-signed.p7m", &signature);
}
