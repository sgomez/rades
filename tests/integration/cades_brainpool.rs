//! ECDSA on the brainpool curves and `FRP256v1`, verified or named as unsupported.

use crate::common;

use std::time::Duration;

use common::cms::{attribute, children, content_info, signed_data, signer_infos, tlv};
use common::legacy::{Hash, Scheme, oid, resign, sign};
use rades::cades;
use rades::validation::{
    Context, EllipticCurve, FindingKind, HashFunction, Material, ReadAlgorithm, SignatureReport,
};

/// 2026-10-21T12:00:00Z.
const NOW: Duration = Duration::from_secs(1_792_584_000);
const SIGNING_CERTIFICATE_V2: &str = "1.2.840.113549.1.9.16.2.47";
const P256_OID: &str = "1.2.840.10045.3.1.7";
const BRAINPOOL_P512: &str = "1.3.36.3.3.2.8.1.1.13";
const FRP256V1: &str = "1.2.250.1.223.101.256.1";

const CURVES: [(&str, &str, EllipticCurve); 2] = [
    (
        "signer-ecdsa-brainpool",
        "brainpoolp256r1",
        EllipticCurve::BrainpoolP256r1,
    ),
    (
        "signer-ecdsa-brainpool384",
        "brainpoolp384r1",
        EllipticCurve::BrainpoolP384r1,
    ),
];

const DIGESTS: [(Hash, &str, HashFunction); 8] = [
    (Hash::Sha1, "sha1", HashFunction::Sha1),
    (Hash::Sha224, "sha224", HashFunction::Sha224),
    (Hash::Sha256, "sha256", HashFunction::Sha256),
    (Hash::Sha384, "sha384", HashFunction::Sha384),
    (Hash::Sha512, "sha512", HashFunction::Sha512),
    (Hash::Sha3_256, "sha3-256", HashFunction::Sha3_256),
    (Hash::Sha3_384, "sha3-384", HashFunction::Sha3_384),
    (Hash::Sha3_512, "sha3-512", HashFunction::Sha3_512),
];

/// A signature by a key rades does not create with: one of `signer-ecdsa` moved to `signer`.
fn sign_as(signer: &str, hash: Hash, content: &[u8]) -> Vec<u8> {
    let placeholder = sign("signer-ecdsa", Scheme::Ecdsa, hash, content);
    let certificate = common::certificate_der(signer);
    let digest = tlv(0x04, &Hash::Sha256.digest(&certificate));
    let reference = tlv(0x30, &tlv(0x30, &tlv(0x30, &digest)));
    let signature = resign(&placeholder, signer, Scheme::Ecdsa, hash, |attributes| {
        attributes.retain(|a| children(a)[0] != oid(SIGNING_CERTIFICATE_V2));
        attributes.push(attribute(&oid(SIGNING_CERTIFICATE_V2), &reference));
    });
    let mut fields = signed_data(&signature);
    let certificates = fields.len() - 2;
    fields[certificates] = tlv(0xa0, &certificate);
    let mut info = children(&signer_infos(&signature)[0]);
    let tbs = children(&children(&certificate)[0]);
    info[1] = tlv(0x30, &[tbs[3].clone(), tbs[1].clone()].concat());
    *fields.last_mut().unwrap() = tlv(0x31, &tlv(0x30, &info.concat()));
    content_info(&fields)
}

fn validate(signature: &[u8]) -> SignatureReport {
    let report = cades::decode(signature).unwrap().validate(&Context::new(NOW));
    report.signatures()[0].clone()
}

fn findings(signature: &[u8]) -> Vec<FindingKind> {
    let report = validate(signature);
    let kinds = report.findings().iter().map(|finding| finding.kind().clone());
    kinds
        .filter(|kind| *kind != FindingKind::NoCertificateChainFound)
        .collect()
}

#[test]
fn a_signature_on_a_brainpool_curve_verifies_with_every_digest() {
    for (signer, _, curve) in CURVES {
        for (hash, name, function) in DIGESTS {
            let signature = sign_as(signer, hash, b"hello");
            let weak = |kind: &FindingKind| matches!(kind, FindingKind::WeakAlgorithm { .. });
            let found = findings(&signature);
            // SHA-1 alone is past its end date, on the value and on the content digest.
            let weak_ones = if hash == Hash::Sha1 { 2 } else { 0 };
            assert_eq!(found.len(), weak_ones, "{signer} {name}: {found:?}");
            assert!(found.iter().all(weak), "{signer} {name}: {found:?}");
            assert_eq!(
                validate(&signature).summary().algorithm(),
                &ReadAlgorithm::Ecdsa {
                    digest: function,
                    curve: Some(curve),
                }
            );

            let other = sign_as(signer, hash, b"other");
            let mut info = children(&signer_infos(&signature)[0]);
            info[5] = children(&signer_infos(&other)[0])[5].clone();
            let forged = common::cms::with_signer_infos(&signature, &[tlv(0x30, &info.concat())]);
            assert!(
                findings(&forged).contains(&FindingKind::SigCryptoFailure),
                "{signer} {name}"
            );
        }
    }
}

fn unsupported(curve: &str) -> FindingKind {
    FindingKind::UnsupportedAlgorithm {
        material: Material::SignatureValue,
        algorithm: curve.to_owned(),
    }
}

#[test]
fn brainpool_p512r1_is_read_and_unsupported_by_name() {
    let signature = common::read("pki/cades-bb-brainpool512.p7m");
    assert_eq!(findings(&signature), [unsupported(BRAINPOOL_P512)]);
    assert_eq!(
        validate(&signature).summary().algorithm(),
        &ReadAlgorithm::Unsupported(BRAINPOOL_P512.to_owned())
    );
}

/// OpenSSL has no `FRP256v1`, so a P-256 certificate is renamed to it.
#[test]
fn frp256v1_is_read_and_unsupported_by_name() {
    let signature = sign("signer-ecdsa", Scheme::Ecdsa, Hash::Sha256, b"hello");
    let certificate = common::certificate_der("signer-ecdsa");
    let spki = common::certificate_spki("signer-ecdsa");
    let renamed = common::substitute(&spki, &oid(P256_OID), &oid(FRP256V1));
    let renamed = common::substitute(&certificate, &spki, &renamed);
    let signature = common::substitute(&signature, &certificate, &renamed);
    // The signature still references the certificate as it was.
    assert_eq!(
        findings(&signature),
        [FindingKind::NoSigningCertificateFound, unsupported(FRP256V1)]
    );
    assert_eq!(
        validate(&signature).summary().algorithm(),
        &ReadAlgorithm::Unsupported(FRP256V1.to_owned())
    );
}

/// The golden vectors the oracles judge; `manifest-brainpool.tsv` gives their verdicts.
#[test]
fn the_brainpool_signatures_match_their_golden_vectors() {
    let content = common::read("cades/content.txt");
    for (signer, curve, _) in CURVES {
        for (hash, name, _) in DIGESTS {
            common::assert_golden(
                &format!("cades/bb-attached-{curve}-{name}.p7m"),
                &sign_as(signer, hash, &content),
            );
        }
    }
}
