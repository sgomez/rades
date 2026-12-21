//! The algorithms `validate` judges against TS 119 312, and those it cannot verify.

use crate::common;

use std::time::Duration;

use common::cms::{attribute, children, content_info, signed_data, signer_infos, tlv};
use common::legacy::{Hash, Scheme, identifier, oid, resign, sign};
use rades::cades::{self, Options, SignerPath};
use rades::validation::{
    Context, EllipticCurve, FindingKind, HashFunction, JudgedAt, Material, ReadAlgorithm,
    SignatureReport, SubIndication,
};
use rades::{
    DigestAlgorithm, DocSpecification, Error, PolicyDocument, SignatureAlgorithm,
    SignaturePolicyStore, SigningTime,
};

const MD5: &str = "1.2.840.113549.2.5";
const MD5_WITH_RSA: &str = "1.2.840.113549.1.1.4";
const MD2: &str = "1.2.840.113549.2.2";
const MD2_WITH_RSA: &str = "1.2.840.113549.1.1.2";
const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const SIGNING_CERTIFICATE: &str = "1.2.840.113549.1.9.16.2.12";
const SIGNING_CERTIFICATE_V2: &str = "1.2.840.113549.1.9.16.2.47";

const DAY: Duration = Duration::from_secs(86_400);
const LAST_SECOND: Duration = Duration::from_secs(86_399);
/// 2026-10-21T12:00:00Z.
const NOW: Duration = Duration::from_secs(1_792_584_000);
/// 2012-07-31T00:00:00Z.
const SHA1_END: Duration = Duration::from_secs(1_343_692_800);
/// 2028-12-31T00:00:00Z.
const SHA224_END: Duration = Duration::from_secs(1_861_833_600);
/// 2026-12-31T00:00:00Z.
const RSA_1900_END: Duration = Duration::from_secs(1_798_675_200);
/// 2019-09-30T00:00:00Z.
const RSA_1024_END: Duration = Duration::from_secs(1_569_801_600);

fn validate(signature: &[u8], now: Duration) -> SignatureReport {
    let report = cades::decode(signature).unwrap().validate(&Context::new(now));
    let [signature] = report.signatures() else {
        panic!("one signer expected")
    };
    signature.clone()
}

/// The findings about the signature and its algorithms: without the chain that is never found, nor
/// the certificate's validity, which some of the dates judged here precede.
fn findings(signature: &[u8], now: Duration) -> Vec<FindingKind> {
    let report = validate(signature, now);
    let kinds = report.findings().iter().map(|finding| {
        assert_eq!(finding.judged_at(), JudgedAt::Now(now));
        finding.kind().clone()
    });
    let (validity, others): (Vec<_>, Vec<_>) = kinds
        .filter(|kind| *kind != FindingKind::NoCertificateChainFound)
        .partition(|kind| *kind == FindingKind::OutOfBoundsNoPoe);
    let outside = report
        .summary()
        .signing_certificate()
        .is_some_and(|c| now < c.not_before() || now > c.not_after());
    assert_eq!(validity.len(), usize::from(outside));
    others
}

fn algorithm(signature: &[u8]) -> ReadAlgorithm {
    let decoded = cades::decode(signature).unwrap();
    decoded.signers()[0].summary().algorithm().clone()
}

fn weak_hash(material: Material, name: &str, end_date: Duration) -> FindingKind {
    FindingKind::WeakAlgorithm {
        material,
        algorithm: name.to_owned(),
        key_size: None,
        end_date: Some(end_date),
    }
}

fn weak_rsa(material: Material, key_size: usize, end_date: Option<Duration>) -> FindingKind {
    FindingKind::WeakAlgorithm {
        material,
        algorithm: "RSA".to_owned(),
        key_size: Some(key_size),
        end_date,
    }
}

fn unsupported(material: Material, algorithm: &str) -> FindingKind {
    FindingKind::UnsupportedAlgorithm {
        material,
        algorithm: algorithm.to_owned(),
    }
}

fn weak_value_and_digest(name: &str, end_date: Duration) -> [FindingKind; 2] {
    [Material::SignatureValue, Material::MessageDigest].map(|m| weak_hash(m, name, end_date))
}

#[test]
fn sha1_and_sha224_verify_with_every_scheme_and_curve() {
    for (hash, name, end) in [
        (Hash::Sha1, "SHA-1", SHA1_END),
        (Hash::Sha224, "SHA-224", SHA224_END),
    ] {
        for (signer, scheme) in [
            ("signer-rsa", Scheme::Pkcs1),
            ("signer-rsa", Scheme::Pss),
            ("signer-ecdsa", Scheme::Ecdsa),
            ("signer-ecdsa-p384", Scheme::Ecdsa),
            ("signer-ecdsa-p521", Scheme::Ecdsa),
        ] {
            let signature = sign(signer, scheme, hash, b"hello");
            assert_eq!(findings(&signature, end), [], "{signer} {scheme:?} {name}");
            assert_eq!(
                findings(&signature, end + DAY),
                weak_value_and_digest(name, end),
                "{signer} {scheme:?} {name}"
            );

            let other = sign(signer, scheme, hash, b"other");
            let mut info = children(&signer_infos(&signature)[0]);
            info[5] = children(&signer_infos(&other)[0])[5].clone();
            let forged =
                common::cms::with_signer_infos(&signature, &[tlv(0x30, &info.concat())]);
            assert_eq!(findings(&forged, end), [FindingKind::SigCryptoFailure]);
            let tampered = common::replace(&signature, b"hello", b"jello");
            assert!(matches!(
                findings(&tampered, end)[..],
                [FindingKind::HashFailure { .. }]
            ));
        }
    }
}

#[test]
fn a_hash_is_weak_from_the_day_after_its_end_date() {
    for (hash, name, end) in [
        (Hash::Sha1, "SHA-1", SHA1_END),
        (Hash::Sha224, "SHA-224", SHA224_END),
    ] {
        let signature = sign("signer-ecdsa", Scheme::Ecdsa, hash, b"hello");
        let next_day = end + DAY;
        assert_eq!(findings(&signature, end + LAST_SECOND), []);
        let weak = findings(&signature, next_day);
        assert_eq!(weak, weak_value_and_digest(name, end));
        for kind in weak {
            assert_eq!(
                kind.sub_indication(),
                Some(SubIndication::CryptoConstraintsFailureNoPoe)
            );
        }
    }
    assert_eq!(
        SubIndication::CryptoConstraintsFailureNoPoe.to_string(),
        "CRYPTO_CONSTRAINTS_FAILURE_NO_POE"
    );
}

/// `signature` with the modulus of its signer's certificate changed for one of `bits` bits.
fn with_modulus(signature: &[u8], bits: usize) -> Vec<u8> {
    let certificate = common::certificate_der("signer-rsa");
    let spki = common::certificate_spki("signer-rsa");
    let mut modulus = vec![0xff; bits.div_ceil(8)];
    modulus[0] = 0xff >> (modulus.len() * 8 - bits);
    if modulus[0] & 0x80 != 0 {
        modulus.insert(0, 0);
    }
    let key = tlv(
        0x30,
        &[tlv(0x02, &modulus), tlv(0x02, &[1, 0, 1])].concat(),
    );
    let key = tlv(0x03, &[&[0], &key[..]].concat());
    let resized = tlv(0x30, &[identifier(RSA_ENCRYPTION), key].concat());
    let resized = common::substitute(&certificate, &spki, &resized);
    common::substitute(signature, &certificate, &resized)
}

/// The findings but that the signature references the certificate as it was.
fn of_changed_certificate(signature: &[u8], now: Duration) -> Vec<FindingKind> {
    let mut kinds = findings(signature, now);
    let changed = kinds.remove(0);
    assert_eq!(changed, FindingKind::NoSigningCertificateFound);
    kinds
}

/// The findings about the key alone of a modulus that did not make the signature value.
fn of_modulus(bits: usize, now: Duration) -> Vec<FindingKind> {
    let signature = sign("signer-rsa", Scheme::Pkcs1, Hash::Sha256, b"hello");
    let mut kinds = of_changed_certificate(&with_modulus(&signature, bits), now);
    let computed = kinds.len();
    kinds.retain(|kind| *kind != FindingKind::SigCryptoFailure);
    let unsupported = kinds
        .iter()
        .any(|kind| matches!(kind, FindingKind::UnsupportedAlgorithm { .. }));
    assert_eq!(kinds.len() == computed, unsupported, "{bits} bits");
    kinds
}

#[test]
fn an_rsa_key_of_1900_to_2999_bits_is_weak_from_2027() {
    let signature = sign("signer-rsa-2048", Scheme::Pkcs1, Hash::Sha256, b"hello");
    let last = RSA_1900_END + LAST_SECOND;
    assert_eq!(findings(&signature, last), []);
    let weak = |bits| [weak_rsa(Material::SignatureValue, bits, Some(RSA_1900_END))];
    assert_eq!(findings(&signature, RSA_1900_END + DAY), weak(2048));
    for bits in [1900, 2999] {
        assert_eq!(of_modulus(bits, last), []);
        assert_eq!(of_modulus(bits, RSA_1900_END + DAY), weak(bits));
    }
    assert_eq!(of_modulus(3000, RSA_1900_END + DAY), []);
}

#[test]
fn an_rsa_key_of_1024_to_1899_bits_is_weak_from_october_2019() {
    let weak = |bits| [weak_rsa(Material::SignatureValue, bits, Some(RSA_1024_END))];
    let signature = sign("signer-rsa-1024", Scheme::Pkcs1, Hash::Sha256, b"hello");
    assert_eq!(findings(&signature, RSA_1024_END), []);
    assert_eq!(findings(&signature, RSA_1024_END + DAY), weak(1024));
    assert_eq!(of_modulus(1899, RSA_1024_END), []);
    assert_eq!(of_modulus(1899, RSA_1024_END + DAY), weak(1899));
}

#[test]
fn an_rsa_key_of_512_to_1023_bits_verifies_and_is_always_weak() {
    let signature = sign("signer-rsa-512", Scheme::Pkcs1, Hash::Sha1, b"hello");
    let weak = |bits| weak_rsa(Material::SignatureValue, bits, None);
    assert_eq!(findings(&signature, Duration::ZERO), [weak(512)]);
    assert_eq!(of_modulus(512, Duration::ZERO), [weak(512)]);
    assert_eq!(of_modulus(1023, Duration::ZERO), [weak(1023)]);
}

#[test]
fn an_rsa_key_under_512_or_over_8192_bits_is_unsupported() {
    let expected = [unsupported(Material::SignatureValue, RSA_ENCRYPTION)];
    for bits in [511, 8193] {
        assert_eq!(of_modulus(bits, RSA_1900_END + DAY), expected, "{bits}");
    }
    assert_eq!(of_modulus(8192, RSA_1900_END + DAY), []);
}

/// The signature with the digest algorithm and the signature algorithm of its signer replaced.
fn renamed(signature: &[u8], digest: &str, value: &str) -> Vec<u8> {
    let mut info = children(&signer_infos(signature)[0]);
    info[2] = identifier(digest);
    info[4] = identifier(value);
    let mut fields = signed_data(signature);
    fields[1] = tlv(0x31, &identifier(digest));
    *fields.last_mut().unwrap() = tlv(0x31, &tlv(0x30, &info.concat()));
    content_info(&fields)
}

#[test]
fn md5_and_md2_are_read_and_unsupported() {
    let md5 = sign("signer-rsa", Scheme::Pkcs1, Hash::Md5, b"hello");
    let md2 = renamed(&md5, MD2, MD2_WITH_RSA);
    for (signature, digest, value) in [(&md5, MD5, MD5_WITH_RSA), (&md2, MD2, MD2_WITH_RSA)] {
        assert_eq!(
            findings(signature, NOW),
            [
                unsupported(Material::SignatureValue, value),
                unsupported(Material::MessageDigest, digest),
            ]
        );
        assert_eq!(
            algorithm(signature),
            ReadAlgorithm::Unsupported(value.to_owned())
        );
    }
    let bare = renamed(&md5, MD5, RSA_ENCRYPTION);
    assert_eq!(algorithm(&bare), ReadAlgorithm::Unsupported(MD5.to_owned()));
}

#[test]
fn a_signature_with_md5_is_not_extended() {
    let rejected = Error::RejectedDigestAlgorithm("MD5".to_owned());
    let signature = sign("signer-rsa", Scheme::Pkcs1, Hash::Md5, b"hello");
    let certificate = common::certificate("signer-ecdsa");
    let algorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
    let time = SigningTime::from_unix_seconds(NOW.as_secs()).unwrap();
    let options = Options::default();
    let path = SignerPath::signer(0);
    let co_signed = cades::co_sign(&signature, None, &certificate, algorithm, time, &options);
    assert_eq!(co_signed.unwrap_err(), rejected);
    let targets = [path.clone()];
    let countersigned =
        cades::countersign(&signature, &targets, &certificate, algorithm, time, &options);
    assert_eq!(countersigned.unwrap_err(), rejected);
    let mut rng = common::FixedRng(1);
    let digest = DigestAlgorithm::Sha256;
    let request = cades::signature_time_stamp_request(&signature, &path, digest, None, &mut rng);
    assert_eq!(request.unwrap_err(), rejected);
    let token = common::tsa::token("content", &common::time_stamp_request("content"));
    let stamped = cades::add_signature_time_stamp(&signature, &path, &token);
    assert_eq!(stamped.unwrap_err(), rejected);
    let document = PolicyDocument::Encoded(b"policy".to_vec());
    let store = SignaturePolicyStore::new(DocSpecification::Uri("urn:x".to_owned()), document);
    let stored = cades::add_signature_policy_store(&signature, &path, &store);
    assert_eq!(stored.unwrap_err(), rejected);
}

/// The signature with its signing-certificate reference replaced by one in `hash`.
fn referenced(signature: &[u8], hash: Hash) -> Vec<u8> {
    let certificate = common::certificate_der("signer-rsa");
    let digest = tlv(0x04, &hash.digest(&certificate));
    let (attribute_type, cert_id) = match hash {
        Hash::Sha1 => (SIGNING_CERTIFICATE, digest),
        _ => (
            SIGNING_CERTIFICATE_V2,
            [identifier(hash.oid()), digest].concat(),
        ),
    };
    let value = tlv(0x30, &tlv(0x30, &tlv(0x30, &cert_id)));
    resign(
        signature,
        "signer-rsa",
        Scheme::Pkcs1,
        Hash::Sha256,
        |attributes| {
            attributes.retain(|a| children(a)[0] != oid(SIGNING_CERTIFICATE_V2));
            attributes.push(attribute(&oid(attribute_type), &value));
        },
    )
}

#[test]
fn the_digest_of_the_signing_certificate_reference_is_judged() {
    let material = Material::SigningCertificateReference;
    let signature = sign("signer-rsa", Scheme::Pkcs1, Hash::Sha256, b"hello");
    for (hash, name, end) in [
        (Hash::Sha1, "SHA-1", SHA1_END),
        (Hash::Sha224, "SHA-224", SHA224_END),
    ] {
        let signature = referenced(&signature, hash);
        assert_eq!(findings(&signature, end), []);
        assert_eq!(
            findings(&signature, end + DAY),
            [weak_hash(material, name, end)]
        );
    }
    assert_eq!(
        findings(&referenced(&signature, Hash::Md5), NOW),
        [unsupported(material, MD5)]
    );
}

/// The signature with its signer's certificate signed by another algorithm, its value not real.
fn issued_with(signature: &[u8], algorithm: &[u8], value_len: usize) -> Vec<u8> {
    let certificate = common::certificate_der("signer-rsa");
    let tbs = children(&certificate)[0].clone();
    let value = tlv(0x03, &vec![0; value_len + 1]);
    let issued = tlv(0x30, &[&tbs[..], algorithm, &value].concat());
    common::substitute(signature, &certificate, &issued)
}

#[test]
fn the_signature_on_the_signing_certificate_is_judged() {
    let material = Material::SigningCertificateSignature;
    let sha1 = sign("signer-sha1-issued", Scheme::Ecdsa, Hash::Sha256, b"hello");
    assert_eq!(findings(&sha1, SHA1_END), []);
    assert_eq!(
        findings(&sha1, NOW),
        [weak_hash(material, "SHA-1", SHA1_END)]
    );

    let signature = sign("signer-rsa", Scheme::Pkcs1, Hash::Sha256, b"hello");
    let sha256_with_rsa = identifier("1.2.840.113549.1.1.11");
    let next_day = RSA_1900_END + DAY;
    let issued = |algorithm: &[u8], value_len| {
        of_changed_certificate(&issued_with(&signature, algorithm, value_len), next_day)
    };
    assert_eq!(issued(&sha256_with_rsa, 384), []);
    assert_eq!(
        issued(&sha256_with_rsa, 256),
        [weak_rsa(material, 2048, Some(RSA_1900_END))]
    );
    for value_len in [63, 1025] {
        assert_eq!(
            issued(&sha256_with_rsa, value_len),
            [unsupported(material, RSA_ENCRYPTION)]
        );
    }
    assert_eq!(
        issued(&identifier(MD5_WITH_RSA), 384),
        [unsupported(material, MD5_WITH_RSA)]
    );
    assert_eq!(
        issued(&identifier(RSA_ENCRYPTION), 384),
        [unsupported(material, RSA_ENCRYPTION)]
    );
}

#[test]
fn a_summary_gives_the_algorithm_as_read() {
    let read = |signer, scheme, hash| algorithm(&sign(signer, scheme, hash, b"hello"));
    assert_eq!(
        read("signer-rsa-1024", Scheme::Pkcs1, Hash::Sha1),
        ReadAlgorithm::RsaPkcs1v15 {
            digest: HashFunction::Sha1,
            key_size: Some(1024),
        }
    );
    assert_eq!(
        read("signer-rsa", Scheme::Pss, Hash::Sha224),
        ReadAlgorithm::RsaPss {
            digest: HashFunction::Sha224,
            key_size: Some(3072),
        }
    );
    for (signer, curve) in [
        ("signer-ecdsa", EllipticCurve::P256),
        ("signer-ecdsa-p384", EllipticCurve::P384),
        ("signer-ecdsa-p521", EllipticCurve::P521),
    ] {
        assert_eq!(
            read(signer, Scheme::Ecdsa, Hash::Sha256),
            ReadAlgorithm::Ecdsa {
                digest: HashFunction::Sha256,
                curve: Some(curve),
            }
        );
    }
    let without_certificate = common::read("cades/bb-detached-rsa-sha256-nocert.p7m");
    assert_eq!(
        algorithm(&without_certificate),
        ReadAlgorithm::RsaPkcs1v15 {
            digest: HashFunction::Sha256,
            key_size: None,
        }
    );
}

/// The algorithms are known even when nothing can be verified with them.
#[test]
fn the_algorithms_are_judged_without_a_certificate_or_content() {
    let signature = sign("signer-rsa", Scheme::Pkcs1, Hash::Sha1, b"hello");
    let mut fields = signed_data(&signature);
    fields.remove(3);
    assert_eq!(
        findings(&content_info(&fields), NOW),
        [
            &[FindingKind::NoSigningCertificateFound][..],
            &weak_value_and_digest("SHA-1", SHA1_END)
        ]
        .concat()
    );
    let mut fields = signed_data(&signature);
    let content_type = children(&fields[2])[0].clone();
    fields[2] = tlv(0x30, &content_type);
    let detached = findings(&content_info(&fields), NOW);
    assert!(matches!(detached[0], FindingKind::SignedDataNotFound { .. }));
    assert_eq!(detached[1..], weak_value_and_digest("SHA-1", SHA1_END));
}

/// The golden vectors the oracles judge; the manifest gives their verdicts.
#[test]
fn the_weak_signatures_match_their_golden_vectors() {
    let content = common::read("cades/content.txt");
    let made = |signer, scheme, hash| sign(signer, scheme, hash, &content);
    let rsa = made("signer-rsa", Scheme::Pkcs1, Hash::Sha256);
    for (name, signature) in [
        ("rsa-sha1", made("signer-rsa", Scheme::Pkcs1, Hash::Sha1)),
        ("rsapss-sha1", made("signer-rsa", Scheme::Pss, Hash::Sha1)),
        (
            "ecdsa-sha1",
            made("signer-ecdsa", Scheme::Ecdsa, Hash::Sha1),
        ),
        (
            "rsa-sha224",
            made("signer-rsa", Scheme::Pkcs1, Hash::Sha224),
        ),
        (
            "rsapss-sha224",
            made("signer-rsa", Scheme::Pss, Hash::Sha224),
        ),
        (
            "ecdsa-sha224",
            made("signer-ecdsa", Scheme::Ecdsa, Hash::Sha224),
        ),
        ("rsa-md5", made("signer-rsa", Scheme::Pkcs1, Hash::Md5)),
        (
            "rsa-512-sha256",
            made("signer-rsa-512", Scheme::Pkcs1, Hash::Sha256),
        ),
        (
            "rsa-1024-sha256",
            made("signer-rsa-1024", Scheme::Pkcs1, Hash::Sha256),
        ),
        (
            "rsa-2048-sha256",
            made("signer-rsa-2048", Scheme::Pkcs1, Hash::Sha256),
        ),
        (
            "ecdsa-sha256-issued-sha1",
            made("signer-sha1-issued", Scheme::Ecdsa, Hash::Sha256),
        ),
        ("rsa-sha256-reference-sha1", referenced(&rsa, Hash::Sha1)),
    ] {
        common::assert_golden(&format!("cades/bb-attached-{name}.p7m"), &signature);
    }
}
