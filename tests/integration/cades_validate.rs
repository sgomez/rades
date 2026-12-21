//! What `DecodedSignature::validate` finds of each signer.

use crate::common;

use std::time::Duration;

use common::cms::{children, content_info, signed_data, signer_infos, tlv, with_signer_infos};
use der::Encode;
use rades::cades::{self, Certificates, Content, DecodedSignature, Options};
use rades::validation::{
    Context, FindingKind, JudgedAt, Material, SignatureReport, SignedObject, SubIndication,
};
use rades::{DigestAlgorithm, ObjectIdentifier, SignatureAlgorithm, SigningTime};
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Pkcs1v15Sign, PrivateKey, Pss};
use sha2::Digest;

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
pub(crate) const NOW: Duration = Duration::from_secs(SIGNING_TIME);
const DIGESTS: [DigestAlgorithm; 6] = [
    DigestAlgorithm::Sha256,
    DigestAlgorithm::Sha384,
    DigestAlgorithm::Sha512,
    DigestAlgorithm::Sha3_256,
    DigestAlgorithm::Sha3_384,
    DigestAlgorithm::Sha3_512,
];

/// Positions of the fields of a `SignerInfo` with signed attributes.
const SIGNED_ATTRIBUTES: usize = 3;
const SIGNATURE_ALGORITHM: usize = 4;
pub(crate) const SIGNATURE_VALUE: usize = 5;

fn sign_with(
    signer: &str,
    algorithm: SignatureAlgorithm,
    content: Content<'_>,
    options: &Options,
) -> Vec<u8> {
    let pending = cades::sign(
        content,
        &common::certificate(signer),
        algorithm,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        options,
    )
    .unwrap();
    let data = &pending.data_to_sign()[0];
    let value = match algorithm {
        SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1(signer, data),
        SignatureAlgorithm::RsaPss(_) => common::sign_rsa_pss(signer, data),
        _ => common::sign_ecdsa(signer, data),
    };
    pending.complete(&[value]).unwrap()
}

pub(crate) fn sign(content: Content<'_>) -> Vec<u8> {
    sign_with("signer-rsa", RSA_SHA256, content, &Options::default())
}

pub(crate) fn validate(signature: &[u8], context: &Context<'_>) -> SignatureReport {
    let report = cades::decode(signature).unwrap().validate(context);
    let [signature] = report.signatures() else {
        panic!("one signer expected")
    };
    signature.clone()
}

/// The findings of an attached signature, but the chain that is never found.
pub(crate) fn findings(signature: &[u8]) -> Vec<FindingKind> {
    kinds(&validate(signature, &Context::new(NOW)))
}

pub(crate) fn kinds(report: &SignatureReport) -> Vec<FindingKind> {
    let (chain, others): (Vec<_>, Vec<_>) = report
        .findings()
        .iter()
        .map(|finding| finding.kind().clone())
        .partition(|kind| *kind == FindingKind::NoCertificateChainFound);
    assert_eq!(chain.len(), 1, "one missing chain expected");
    others
}

/// The only signer with one field of its `SignerInfo` replaced.
pub(crate) fn with_field(signature: &[u8], field: usize, value: Vec<u8>) -> Vec<u8> {
    let mut fields = children(&signer_infos(signature)[0]);
    fields[field] = value;
    with_signer_infos(signature, &[tlv(0x30, &fields.concat())])
}

/// The bytes the only signer signs: its attributes as a `SET OF`.
pub(crate) fn signed_bytes(signature: &[u8]) -> Vec<u8> {
    let attributes = &children(&signer_infos(signature)[0])[SIGNED_ATTRIBUTES];
    tlv(0x31, common::split(attributes).1)
}

fn rsa_key() -> PrivateKey {
    let pem = std::fs::read_to_string(common::path("pki/signer-rsa.key")).unwrap();
    PrivateKey::from_pkcs8_pem(&pem).unwrap()
}

pub(crate) fn oid(text: &str) -> Vec<u8> {
    ObjectIdentifier::new_unwrap(text).to_der().unwrap()
}

fn content_hash_failure() -> FindingKind {
    FindingKind::HashFailure {
        object: SignedObject::Content,
    }
}

pub(crate) fn unsupported(material: Material, algorithm: &str) -> FindingKind {
    FindingKind::UnsupportedAlgorithm {
        material,
        algorithm: algorithm.to_owned(),
    }
}

#[test]
fn a_correct_signature_of_every_algorithm_only_lacks_its_chain() {
    let ecdsa = ["signer-ecdsa", "signer-ecdsa-p384", "signer-ecdsa-p521"];
    let mut cases = Vec::new();
    for digest in DIGESTS {
        cases.push(("signer-rsa", SignatureAlgorithm::RsaPkcs1v15(digest)));
        cases.push(("signer-rsa", SignatureAlgorithm::RsaPss(digest)));
        cases.extend(ecdsa.map(|signer| (signer, SignatureAlgorithm::Ecdsa(digest))));
    }
    for (signer, algorithm) in cases {
        let content = Content::Attached(b"hello");
        let signature = sign_with(signer, algorithm, content, &Options::default());
        let intact = validate(&signature, &Context::new(NOW));
        let [finding] = intact.findings() else {
            panic!("{signer}, {algorithm}: {:?}", intact.findings())
        };
        assert_eq!(finding.kind(), &FindingKind::NoCertificateChainFound);
        assert_eq!(finding.judged_at(), JudgedAt::Now(NOW));
        assert_eq!(
            finding.kind().sub_indication(),
            Some(SubIndication::NoCertificateChainFound)
        );

        // Another signing time, so the content still matches and only the value can tell.
        let mut attributes = signed_bytes(&signature);
        let at = attributes.windows(4).position(|w| w == b"2610").unwrap();
        attributes[at + 3] = b'1';
        let attributes = tlv(0xa0, common::split(&attributes).1);
        let changed = with_field(&signature, SIGNED_ATTRIBUTES, attributes);
        assert_eq!(
            findings(&changed),
            [FindingKind::SigCryptoFailure],
            "{signer}, {algorithm}"
        );
    }
}

#[test]
fn a_summary_gives_the_signing_certificate_without_validating() {
    let signature = sign(Content::Attached(b"hello"));
    let tampered = common::replace(&signature, b"hello", b"jello");
    let expected = common::certificate("signer-rsa");
    let decoded = cades::decode(&tampered).unwrap();
    let summary = decoded.signers()[0].summary();
    assert_eq!(summary.signing_certificate(), Some(&expected));
    assert_eq!(
        validate(&tampered, &Context::new(NOW)).summary(),
        &summary,
        "the report has the same summary"
    );
}

#[test]
fn tampered_content_is_a_hash_failure_and_nothing_else() {
    let attached = sign(Content::Attached(b"hello"));
    let tampered = common::replace(&attached, b"hello", b"jello");
    assert_eq!(findings(&tampered), [content_hash_failure()]);

    let detached = sign(Content::Detached(b"hello"));
    let report = validate(&detached, &Context::new(NOW).detached_content(b"jello"));
    assert_eq!(kinds(&report), [content_hash_failure()]);
}

#[test]
fn a_wrong_signature_value_is_a_crypto_failure() {
    let signature = sign(Content::Attached(b"hello"));
    let value = sign_with(
        "signer-rsa",
        RSA_SHA256,
        Content::Attached(b"other"),
        &Options::default(),
    );
    let value = children(&signer_infos(&value)[0])[SIGNATURE_VALUE].clone();
    let forged = with_field(&signature, SIGNATURE_VALUE, value);
    assert_eq!(findings(&forged), [FindingKind::SigCryptoFailure]);
}

#[test]
fn a_signature_value_of_the_wrong_shape_is_a_crypto_failure() {
    let rsa = sign(Content::Attached(b"hello"));
    let p256 = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
    let content = Content::Attached(b"hello");
    let ecdsa = sign_with("signer-ecdsa", p256, content, &Options::default());
    for signature in [rsa, ecdsa] {
        for value in [vec![], vec![0; 256], vec![0xff; 256], vec![1; 3]] {
            let forged = with_field(&signature, SIGNATURE_VALUE, tlv(0x04, &value));
            assert_eq!(findings(&forged), [FindingKind::SigCryptoFailure]);
        }
    }
}

#[test]
fn an_algorithm_for_another_type_of_key_is_a_crypto_failure() {
    let signature = sign(Content::Attached(b"hello"));
    let ecdsa_with_sha256 = tlv(0x30, &oid("1.2.840.10045.4.3.2"));
    let forged = with_field(&signature, SIGNATURE_ALGORITHM, ecdsa_with_sha256);
    assert_eq!(findings(&forged), [FindingKind::SigCryptoFailure]);
}

#[test]
fn a_detached_signature_needs_its_content_to_check_the_digest() {
    let signature = sign(Content::Detached(b"hello"));
    let missing = FindingKind::SignedDataNotFound {
        object: SignedObject::Content,
    };
    assert_eq!(findings(&signature), std::slice::from_ref(&missing));
    assert_eq!(
        validate(&signature, &Context::new(NOW))
            .summary()
            .signing_certificate(),
        Some(&common::certificate("signer-rsa"))
    );

    let wrong_value = with_field(&signature, SIGNATURE_VALUE, tlv(0x04, &[1; 256]));
    assert_eq!(
        findings(&wrong_value),
        [missing, FindingKind::SigCryptoFailure],
        "the signature value is checked all the same"
    );

    let context = Context::new(NOW).detached_content(b"hello");
    assert_eq!(kinds(&validate(&signature, &context)), []);
    let empty = sign(Content::Detached(b""));
    let context = Context::new(NOW).detached_content(b"");
    assert_eq!(kinds(&validate(&empty, &context)), []);
}

#[test]
fn an_attached_content_is_judged_instead_of_a_detached_one() {
    let signature = sign(Content::Attached(b"hello"));
    let context = Context::new(NOW).detached_content(b"other");
    assert_eq!(kinds(&validate(&signature, &context)), []);
}

#[test]
fn a_digest_info_without_null_verifies() {
    let signature = sign(Content::Attached(&common::read("cades/content.txt")));
    let digest = sha2::Sha256::digest(signed_bytes(&signature));
    let sha256 = tlv(0x30, &oid("2.16.840.1.101.3.4.2.1"));
    let digest_info = tlv(0x30, &[sha256, tlv(0x04, &digest)].concat());
    let value = rsa_key()
        .sign(Pkcs1v15Sign::new_unprefixed(), &digest_info)
        .unwrap();
    let signature = with_field(&signature, SIGNATURE_VALUE, tlv(0x04, &value));
    assert_eq!(findings(&signature), []);
    common::assert_golden("cades/bb-attached-rsa-sha256-no-null.p7m", &signature);
}

#[test]
fn a_bare_rsa_encryption_hashes_with_the_signers_digest_algorithm() {
    let signature = sign(Content::Attached(b"hello"));
    let rsa_encryption = tlv(0x30, &[oid("1.2.840.113549.1.1.1"), tlv(0x05, b"")].concat());
    let signature = with_field(&signature, SIGNATURE_ALGORITHM, rsa_encryption);
    assert_eq!(findings(&signature), []);
}

/// `RSASSA-PSS` with these DER parameters.
fn pss_identifier(parameters: &[Vec<u8>]) -> Vec<u8> {
    let parameters = tlv(0x30, &parameters.concat());
    tlv(0x30, &[oid("1.2.840.113549.1.1.10"), parameters].concat())
}

fn pss_hash(tag: u8, hash: &str) -> Vec<u8> {
    tlv(tag, &tlv(0x30, &oid(hash)))
}

fn pss_mask(hash: &str) -> Vec<u8> {
    let mgf1 = [oid("1.2.840.113549.1.1.8"), tlv(0x30, &oid(hash))].concat();
    tlv(0xa1, &tlv(0x30, &mgf1))
}

const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const SHA384: &str = "2.16.840.1.101.3.4.2.2";
const SHA1: &str = "1.3.14.3.2.26";
const RSASSA_PSS: &str = "1.2.840.113549.1.1.10";

fn pss_signature(parameters: &[Vec<u8>], salt_len: usize) -> Vec<u8> {
    use rand_chacha::rand_core::SeedableRng;
    let signature = sign(Content::Attached(b"hello"));
    let digest = sha2::Sha256::digest(signed_bytes(&signature));
    let value = rsa_key()
        .sign_with_rng(
            &mut rand_chacha::ChaCha20Rng::seed_from_u64(0),
            Pss::<sha2::Sha256>::new_with_salt(salt_len),
            &digest,
        )
        .unwrap();
    let signature = with_field(&signature, SIGNATURE_VALUE, tlv(0x04, &value));
    with_field(&signature, SIGNATURE_ALGORITHM, pss_identifier(parameters))
}

#[test]
fn a_pss_salt_has_the_length_its_parameters_say_or_twenty() {
    let salt = |len| tlv(0xa2, &tlv(0x02, &[len]));
    let hashes = [pss_hash(0xa0, SHA256), pss_mask(SHA256)].concat();
    for (parameters, len, expected) in [
        (vec![hashes.clone(), salt(11)], 11, vec![]),
        (vec![hashes.clone()], 20, vec![]),
        (
            vec![hashes.clone(), salt(32)],
            20,
            vec![FindingKind::SigCryptoFailure],
        ),
        (
            vec![hashes, tlv(0xa2, &tlv(0x02, &[0x7f, 0xff, 0xff, 0xff]))],
            20,
            vec![FindingKind::SigCryptoFailure],
        ),
    ] {
        assert_eq!(findings(&pss_signature(&parameters, len)), expected);
    }
}

#[test]
fn pss_parameters_rades_does_not_compute_are_unsupported() {
    let trailer = |field| tlv(0xa3, &tlv(0x02, &[field]));
    let hash = || pss_hash(0xa0, SHA256);
    let mask = || pss_mask(SHA256);
    let other_mask = tlv(0xa1, &tlv(0x30, &oid("1.2.3.4")));
    let mask_without_hash = tlv(0xa1, &tlv(0x30, &oid("1.2.840.113549.1.1.8")));
    for (parameters, algorithm) in [
        (vec![], SHA1),
        (vec![hash()], SHA1),
        (vec![hash(), pss_mask(SHA384)], SHA384),
        (vec![hash(), other_mask], "1.2.3.4"),
        (vec![hash(), mask_without_hash], "1.2.840.113549.1.1.8"),
        (vec![hash(), mask(), trailer(2)], RSASSA_PSS),
        (vec![tlv(0x05, b"")], RSASSA_PSS),
    ] {
        let expected = unsupported(Material::SignatureValue, algorithm);
        assert_eq!(findings(&pss_signature(&parameters, 20)), [expected]);
    }
    let parameters = [hash(), mask(), trailer(1)];
    assert_eq!(findings(&pss_signature(&parameters, 20)), []);
}

#[test]
fn an_algorithm_rades_does_not_compute_is_unsupported_and_has_no_sub_indication() {
    let signature = sign(Content::Attached(b"hello"));
    let unknown = tlv(0x30, &oid("1.2.3.4"));
    let value = with_field(&signature, SIGNATURE_ALGORITHM, unknown.clone());
    let expected = unsupported(Material::SignatureValue, "1.2.3.4");
    assert_eq!(findings(&value), std::slice::from_ref(&expected));
    assert_eq!(expected.sub_indication(), None);

    let digest = with_field(&signature, 2, unknown);
    assert_eq!(
        findings(&digest),
        [unsupported(Material::MessageDigest, "1.2.3.4")]
    );
}

/// The signature of `signer-rsa` with the signer's certificate changed for another one.
fn on_the_key_of(signature: &[u8], signer: &str) -> Vec<u8> {
    let mut fields = signed_data(signature);
    let certificates = fields.len() - 2;
    fields[certificates] = tlv(0xa0, &common::certificate_der(signer));
    let info = signer_infos(signature).remove(0);
    let mut info = children(&info);
    let tbs = children(&children(&common::certificate_der(signer))[0]);
    info[1] = tlv(0x30, &[tbs[3].clone(), tbs[1].clone()].concat());
    *fields.last_mut().unwrap() = tlv(0x31, &tlv(0x30, &info.concat()));
    content_info(&fields)
}

#[test]
fn a_key_rades_does_not_compute_is_unsupported() {
    let ecdsa = sign_with(
        "signer-ecdsa",
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        Content::Attached(b"hello"),
        &Options::default(),
    );
    // Its curve is brainpoolP256r1.
    let brainpool = on_the_key_of(&ecdsa, "signer-ecdsa-brainpool");
    assert_eq!(
        findings(&brainpool),
        [
            // The signature still references the certificate of `signer-ecdsa`.
            FindingKind::NoSigningCertificateFound,
            unsupported(Material::SignatureValue, "1.3.36.3.3.2.8.1.1.7")
        ]
    );
}

#[test]
fn a_signature_without_its_certificate_is_not_verified_but_its_content_is() {
    let options = Options::default().certificates(Certificates::None);
    let signature = sign_with("signer-rsa", RSA_SHA256, Content::Attached(b"hello"), &options);
    let unidentified = FindingKind::NoSigningCertificateFound;
    assert_eq!(findings(&signature), std::slice::from_ref(&unidentified));
    assert_eq!(
        validate(&signature, &Context::new(NOW))
            .summary()
            .signing_certificate(),
        None
    );
    let tampered = common::replace(&signature, b"hello", b"jello");
    assert_eq!(findings(&tampered), [content_hash_failure(), unidentified]);
}

#[test]
fn a_signature_without_signed_attributes_covers_the_content_itself() {
    let signature = sign(Content::Detached(b"hello"));
    let mut fields = children(&signer_infos(&signature)[0]);
    fields[SIGNATURE_VALUE] = tlv(0x04, &common::sign_rsa_sha256(b"hello"));
    fields.remove(SIGNED_ATTRIBUTES);
    let signature = with_signer_infos(&signature, &[tlv(0x30, &fields.concat())]);

    // Without signed attributes nothing references the certificate.
    let unbound = FindingKind::NoSigningCertificateReference;
    let context = Context::new(NOW).detached_content(b"hello");
    // The signing time went with the attributes.
    let untimed = FindingKind::NoClaimedSigningTime;
    assert_eq!(
        kinds(&validate(&signature, &context)),
        [unbound.clone(), untimed.clone()]
    );
    let context = Context::new(NOW).detached_content(b"jello");
    assert_eq!(
        kinds(&validate(&signature, &context)),
        [unbound.clone(), FindingKind::SigCryptoFailure, untimed.clone()]
    );
    assert_eq!(
        findings(&signature),
        [
            FindingKind::SignedDataNotFound {
                object: SignedObject::Content
            },
            unbound,
            untimed
        ]
    );
}

fn decode(file: &str) -> DecodedSignature {
    cades::decode(&common::read(&format!("cades/{file}"))).unwrap()
}

#[test]
fn each_signer_has_a_node_with_its_own_findings() {
    let decoded = decode("bb-attached-rsa-cosign-ecdsa-tampered.p7m");
    let report = decoded.validate(&Context::new(NOW));
    let certificates: Vec<_> = report
        .signatures()
        .iter()
        .map(|s| s.summary().signing_certificate())
        .collect();
    let expected: Vec<_> = decoded.signers().iter().map(cades::Signer::certificate).collect();
    assert_eq!(certificates, expected);
    let mut failures: Vec<_> = report.signatures().iter().map(kinds).collect();
    failures.sort_by_key(Vec::len);
    assert_eq!(failures, [vec![], vec![FindingKind::SigCryptoFailure]]);
}

#[test]
fn a_countersignature_is_judged_over_the_signature_value_it_covers() {
    let content = Content::Attached(b"hello");
    let signature = sign_with("signer-rsa", RSA_SHA256, content, &Options::default());
    let pending = cades::countersign(
        &signature,
        &[cades::SignerPath::signer(0)],
        &common::certificate("signer-ecdsa"),
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &Options::default(),
    )
    .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    let countersigned = pending.complete(&[value]).unwrap();
    let report = validate(&countersigned, &Context::new(NOW));
    assert_eq!(kinds(&report), []);
    let [countersignature] = report.countersignatures() else {
        panic!("one countersignature expected")
    };
    assert_eq!(kinds(countersignature), []);

    let other = with_field(&countersigned, SIGNATURE_VALUE, tlv(0x04, &[1; 256]));
    let report = validate(&other, &Context::new(NOW));
    assert_eq!(kinds(&report), [FindingKind::SigCryptoFailure]);
    assert_eq!(
        kinds(&report.countersignatures()[0]),
        [FindingKind::HashFailure {
            object: SignedObject::CountersignedValue
        }]
    );
}
