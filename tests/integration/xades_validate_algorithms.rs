//! The algorithms of a `XAdES` signature: verified, weak or named as unsupported.

use crate::common;

use std::time::Duration;

use common::legacy::{Hash, Scheme};
use common::xmldsig::{Signed, digest_uri, signature_uri};
use rades::validation::{
    Context, EllipticCurve, FindingKind, HashFunction, Material, ReadAlgorithm, SignatureReport,
    SignedObject,
};
use rades::xades::Document;

/// 2026-10-21T12:00:00Z, the signing time of every signature.
const NOW: Duration = Duration::from_secs(1_792_584_000);
const DAY: Duration = Duration::from_secs(86_400);
const SECOND: Duration = Duration::from_secs(1);
/// 00:00 of the last day each is reliable: 2012-07-31, 2028-12-31, 2019-09-30 and 2026-12-31.
const SHA1_END: Duration = Duration::from_secs(1_343_692_800);
const SHA224_END: Duration = Duration::from_secs(1_861_833_600);
const RSA_1024_END: Duration = Duration::from_secs(1_569_801_600);
const RSA_2048_END: Duration = Duration::from_secs(1_798_675_200);
const UNKNOWN: &str = "urn:example:unknown";
const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

const HASHES: [(Hash, HashFunction); 8] = [
    (Hash::Sha1, HashFunction::Sha1),
    (Hash::Sha224, HashFunction::Sha224),
    (Hash::Sha256, HashFunction::Sha256),
    (Hash::Sha384, HashFunction::Sha384),
    (Hash::Sha512, HashFunction::Sha512),
    (Hash::Sha3_256, HashFunction::Sha3_256),
    (Hash::Sha3_384, HashFunction::Sha3_384),
    (Hash::Sha3_512, HashFunction::Sha3_512),
];

const CURVES: [(&str, EllipticCurve); 5] = [
    ("signer-ecdsa", EllipticCurve::P256),
    ("signer-ecdsa-p384", EllipticCurve::P384),
    ("signer-ecdsa-p521", EllipticCurve::P521),
    ("signer-ecdsa-brainpool", EllipticCurve::BrainpoolP256r1),
    ("signer-ecdsa-brainpool384", EllipticCurve::BrainpoolP384r1),
];

fn validate(xml: &str, at: Duration) -> SignatureReport {
    let document = Document::open(xml.as_bytes()).unwrap();
    document.validate(&Context::new(at)).signatures()[0].clone()
}

/// The findings but the chain that is never found.
fn findings(xml: &str) -> Vec<FindingKind> {
    let report = validate(xml, NOW);
    let kinds = report.findings().iter().map(|finding| finding.kind().clone());
    kinds
        .filter(|kind| *kind != FindingKind::NoCertificateChainFound)
        .collect()
}

/// Where each weak algorithm is at `at`.
fn weak(xml: &str, at: Duration) -> Vec<Material> {
    let report = validate(xml, at);
    let kinds = report.findings().iter().map(rades::validation::Finding::kind);
    kinds
        .filter_map(|kind| match kind {
            FindingKind::WeakAlgorithm { material, .. } => Some(*material),
            _ => None,
        })
        .collect()
}

/// Verified, weak only if SHA-1, and a failure of the value once it is another.
fn assert_verified(signed: Signed, expected: &ReadAlgorithm) {
    let xml = signed.build();
    let found = findings(&xml);
    let is_weak = |kind: &FindingKind| matches!(kind, FindingKind::WeakAlgorithm { .. });
    let weak = if signed.value == Hash::Sha1 { 4 } else { 0 };
    let case = signature_uri(signed.scheme, signed.value);
    assert_eq!(found.len(), weak, "{} {case}: {found:?}", signed.signer);
    assert!(found.iter().all(is_weak), "{case}: {found:?}");
    assert_eq!(validate(&xml, NOW).summary().algorithm(), expected);

    let (start, rest) = xml.split_once("<ds:SignatureValue>").unwrap();
    let (value, end) = rest.split_once("</ds:SignatureValue>").unwrap();
    let other = if value.starts_with('A') { "B" } else { "A" };
    let other = format!(
        "{start}<ds:SignatureValue>{other}{}</ds:SignatureValue>{end}",
        &value[1..]
    );
    assert!(
        findings(&other).contains(&FindingKind::SigCryptoFailure),
        "{case}"
    );
}

#[test]
fn rsa_verifies_with_every_hash_xmldsig_names() {
    // RSA PKCS#1 v1.5 with SHA-3 has no URI.
    for (hash, digest) in &HASHES[..5] {
        let algorithm = ReadAlgorithm::RsaPkcs1v15 {
            digest: *digest,
            key_size: Some(3072),
        };
        assert_verified(Signed::new("signer-rsa", Scheme::Pkcs1, *hash), &algorithm);
    }
    for (hash, digest) in HASHES {
        let algorithm = ReadAlgorithm::RsaPss {
            digest,
            key_size: Some(3072),
        };
        assert_verified(Signed::new("signer-rsa", Scheme::Pss, hash), &algorithm);
    }
}

#[test]
fn ecdsa_verifies_with_every_hash_on_every_curve() {
    for (signer, curve) in CURVES {
        for (hash, digest) in HASHES {
            let algorithm = ReadAlgorithm::Ecdsa {
                digest,
                curve: Some(curve),
            };
            assert_verified(Signed::new(signer, Scheme::Ecdsa, hash), &algorithm);
        }
    }
}

#[test]
fn a_weak_hash_is_reported_wherever_it_is_from_the_day_after_its_end_date() {
    let all = vec![
        Material::SignatureValue,
        Material::MessageDigest,
        Material::MessageDigest,
        Material::SigningCertificateReference,
    ];
    for (hash, end) in [(Hash::Sha1, SHA1_END), (Hash::Sha224, SHA224_END)] {
        let xml = Signed::new("signer-ecdsa", Scheme::Ecdsa, hash).build();
        assert_eq!(weak(&xml, (end + DAY).checked_sub(SECOND).unwrap()), [], "{hash:?}");
        assert_eq!(weak(&xml, end + DAY), all, "{hash:?}");
    }
}

#[test]
fn a_weak_key_is_reported_from_the_day_after_its_end_date() {
    for (signer, end) in [
        ("signer-rsa-1024", RSA_1024_END),
        ("signer-rsa-2048", RSA_2048_END),
    ] {
        let xml = Signed::new(signer, Scheme::Pkcs1, Hash::Sha256).build();
        assert_eq!(weak(&xml, (end + DAY).checked_sub(SECOND).unwrap()), [], "{signer}");
        assert_eq!(weak(&xml, end + DAY), [Material::SignatureValue], "{signer}");
    }
}

#[test]
fn a_certificate_signed_with_a_weak_hash_is_reported_from_the_day_after_its_end_date() {
    let xml = Signed::new("signer-sha1-issued", Scheme::Ecdsa, Hash::Sha256).build();
    assert_eq!(weak(&xml, (SHA1_END + DAY).checked_sub(SECOND).unwrap()), []);
    assert_eq!(
        weak(&xml, SHA1_END + DAY),
        [Material::SigningCertificateSignature]
    );
}

fn unsupported(material: Material, algorithm: &str) -> FindingKind {
    FindingKind::UnsupportedAlgorithm {
        material,
        algorithm: algorithm.to_owned(),
    }
}

fn altered(uri: &str) -> FindingKind {
    let object = SignedObject::Reference {
        uri: uri.to_owned(),
    };
    FindingKind::HashFailure { object }
}

fn signed() -> String {
    Signed::new("signer-rsa", Scheme::Pkcs1, Hash::Sha256).build()
}

/// `xml` with the first `from` changed to `to`.
fn change(xml: &str, from: &str, to: &str) -> String {
    assert!(xml.contains(from), "{from}");
    xml.replacen(from, to, 1)
}

fn without_certificate(xml: &str) -> String {
    let (start, rest) = xml.split_once("<ds:KeyInfo>").unwrap();
    let (_, end) = rest.split_once("</ds:KeyInfo>").unwrap();
    format!("{start}{end}")
}

#[test]
fn what_does_not_depend_on_an_unknown_method_of_signed_info_is_still_checked() {
    let rsa = signature_uri(Scheme::Pkcs1, Hash::Sha256);
    for method in [&rsa[..], EXCLUSIVE] {
        let xml = change(&signed(), method, UNKNOWN);
        let unknown = unsupported(Material::SignatureValue, UNKNOWN);
        assert_eq!(findings(&xml), std::slice::from_ref(&unknown));
        let altered_content = change(&xml, ">Hello<", ">Jello<");
        assert_eq!(findings(&altered_content), [altered("#content"), unknown.clone()]);
        // Named even with no key to verify with.
        assert_eq!(
            findings(&without_certificate(&xml)),
            [FindingKind::NoSigningCertificateFound, unknown]
        );
    }
}

#[test]
fn both_unknown_methods_of_signed_info_are_named() {
    let rsa = signature_uri(Scheme::Pkcs1, Hash::Sha256);
    let xml = change(&signed(), &rsa, "urn:example:signature");
    let xml = change(&xml, EXCLUSIVE, "urn:example:c14n");
    let named = |uri| unsupported(Material::SignatureValue, uri);
    assert_eq!(
        findings(&xml),
        [named("urn:example:signature"), named("urn:example:c14n")]
    );
}

#[test]
fn an_unknown_digest_method_leaves_the_other_reference_and_the_value_checked() {
    let sha256 = digest_uri(Hash::Sha256);
    let xml = change(&signed(), &sha256, UNKNOWN);
    let unknown = unsupported(Material::MessageDigest, UNKNOWN);
    // `ds:SignedInfo` changed with its method, so its value no longer verifies.
    let value = FindingKind::SigCryptoFailure;
    assert_eq!(findings(&xml), [value.clone(), unknown.clone()]);
    let other = change(&xml, "T12:00:00Z", "T12:00:01Z");
    assert_eq!(
        findings(&other),
        [altered("#properties"), value, unknown]
    );
}

/// The golden vectors the oracles judge; `manifest-algorithms.tsv` gives their verdicts.
#[test]
fn the_algorithms_rades_does_not_create_with_match_their_golden_vectors() {
    let golden = |name: String, signed: Signed| {
        common::assert_golden(&format!("xades/algorithms-{name}.xml"), signed.build().as_bytes());
    };
    for (hash, name) in [(Hash::Sha1, "sha1"), (Hash::Sha224, "sha224")] {
        for (signer, scheme, label) in [
            ("signer-rsa", Scheme::Pkcs1, "rsa"),
            ("signer-rsa", Scheme::Pss, "pss"),
            ("signer-ecdsa", Scheme::Ecdsa, "ecdsa"),
        ] {
            golden(format!("{label}-{name}"), Signed::new(signer, scheme, hash));
        }
    }
    for (signer, curve, own) in [
        ("signer-ecdsa-brainpool", "brainpoolp256r1", (Hash::Sha256, "sha256")),
        ("signer-ecdsa-brainpool384", "brainpoolp384r1", (Hash::Sha384, "sha384")),
    ] {
        for (hash, name) in [(Hash::Sha1, "sha1"), (Hash::Sha224, "sha224"), own] {
            let signed = Signed::new(signer, Scheme::Ecdsa, hash);
            golden(format!("ecdsa-{curve}-{name}"), signed);
        }
    }
}
