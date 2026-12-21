//! The nodes `DecodedSignature::validate` reports for countersignatures.

use crate::common;

use std::time::Duration;

use common::cms::{children, signer_infos, tlv, with_signer_infos};
use rades::cades::{self, Content, Options, Signer, SignerPath};
use rades::validation::{Context, FindingKind, SignatureReport, SignedObject};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

const RSA: (&str, SignatureAlgorithm) = (
    "signer-rsa",
    SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
);
const P256: (&str, SignatureAlgorithm) = (
    "signer-ecdsa",
    SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
);
const P384: (&str, SignatureAlgorithm) = (
    "signer-ecdsa-p384",
    SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
);
/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const NOW: Duration = Duration::from_secs(SIGNING_TIME);

fn time(offset: u64) -> SigningTime {
    SigningTime::from_unix_seconds(SIGNING_TIME + offset).unwrap()
}

fn sign(offset: u64) -> Vec<u8> {
    let content = common::read("cades/content.txt");
    let pending = cades::sign(
        Content::Attached(&content),
        &common::certificate(RSA.0),
        RSA.1,
        time(offset),
        &Options::default(),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1(RSA.0, &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn countersign(
    signature: &[u8],
    target: SignerPath,
    (signer, algorithm): (&str, SignatureAlgorithm),
) -> Vec<u8> {
    let pending = cades::countersign(
        signature,
        &[target],
        &common::certificate(signer),
        algorithm,
        time(0),
        &Options::default(),
    )
    .unwrap();
    let data = &pending.data_to_sign()[0];
    let value = match algorithm {
        SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1(signer, data),
        _ => common::sign_ecdsa(signer, data),
    };
    pending.complete(&[value]).unwrap()
}

/// A signer with two countersignatures, one of which is countersigned.
fn tree() -> Vec<u8> {
    let root = SignerPath::signer(0);
    let signature = countersign(&sign(0), root.clone(), P256);
    let signature = countersign(&signature, root.clone(), P384);
    let signers = cades::decode(&signature).unwrap().signers().to_vec();
    let p256 = common::certificate(P256.0);
    let position = signers[0]
        .countersignatures()
        .iter()
        .position(|c| c.certificate() == Some(&p256))
        .unwrap();
    countersign(&signature, root.countersignature(position), RSA)
}

fn signers_of<'a>(signers: &'a [Signer], out: &mut Vec<&'a Signer>) {
    for signer in signers {
        out.push(signer);
        signers_of(signer.countersignatures(), out);
    }
}

/// The findings of every node but the chain that is never found, parents before their children.
fn findings(reports: &[SignatureReport]) -> Vec<Vec<FindingKind>> {
    let mut out = Vec::new();
    for report in reports {
        let (chain, others): (Vec<_>, Vec<_>) = report
            .findings()
            .iter()
            .map(|finding| finding.kind().clone())
            .partition(|kind| *kind == FindingKind::NoCertificateChainFound);
        assert_eq!(chain.len(), 1, "one missing chain expected");
        out.push(others);
        out.extend(findings(report.countersignatures()));
    }
    out
}

fn validate(signature: &[u8]) -> Vec<Vec<FindingKind>> {
    let report = cades::decode(signature)
        .unwrap()
        .validate(&Context::new(NOW));
    findings(report.signatures())
}

fn assert_mirrors(reports: &[SignatureReport], signers: &[Signer]) {
    assert_eq!(reports.len(), signers.len());
    for (report, signer) in reports.iter().zip(signers) {
        assert_eq!(report.summary(), &signer.summary());
        assert_mirrors(report.countersignatures(), signer.countersignatures());
    }
}

fn countersigned_value_hash_failure() -> FindingKind {
    FindingKind::HashFailure {
        object: SignedObject::CountersignedValue,
    }
}

#[test]
fn the_report_mirrors_the_signer_tree() {
    let decoded = cades::decode(&tree()).unwrap();
    let report = decoded.validate(&Context::new(NOW));
    assert_mirrors(report.signatures(), decoded.signers());
    assert_eq!(findings(report.signatures()), vec![vec![]; 4]);
}

#[test]
fn a_tampered_countersignature_adds_nothing_to_the_nodes_around_it() {
    let signature = tree();
    let decoded = cades::decode(&signature).unwrap();
    let mut signers = Vec::new();
    signers_of(decoded.signers(), &mut signers);
    for (at, tampered) in signers.iter().enumerate().skip(1) {
        let value = tampered.signature_value();
        let mut other = value.to_vec();
        *other.last_mut().unwrap() ^= 1;
        let signature = common::replace(&signature, value, &other);

        let mut expected = vec![vec![]; signers.len()];
        expected[at] = vec![FindingKind::SigCryptoFailure];
        // Those that cover the changed value no longer match it: a fact of their own.
        for child in tampered.countersignatures() {
            let child = signers.iter().position(|s| *s == child).unwrap();
            expected[child] = vec![countersigned_value_hash_failure()];
        }
        assert_eq!(validate(&signature), expected, "node {at}");
    }
}

#[test]
fn a_broken_signature_adds_nothing_to_its_countersignatures() {
    let content = common::read("cades/content.txt");
    let mut other = content.clone();
    other[0] ^= 1;
    let signature = common::replace(&tree(), &content, &other);
    let mut expected = vec![vec![]; 4];
    expected[0] = vec![FindingKind::HashFailure {
        object: SignedObject::Content,
    }];
    assert_eq!(validate(&signature), expected);
}

#[test]
fn a_countersignature_of_another_value_fails_on_its_node_alone() {
    let other = countersign(&sign(1), SignerPath::signer(0), P256);
    let mut fields = children(&signer_infos(&sign(0))[0]);
    fields.push(children(&signer_infos(&other)[0]).pop().unwrap());
    let moved = with_signer_infos(&other, &[tlv(0x30, &fields.concat())]);

    assert_eq!(
        validate(&moved),
        [vec![], vec![countersigned_value_hash_failure()]]
    );
    common::assert_golden(
        "cades/bb-attached-rsa-countersign-ecdsa-other-value.p7m",
        &moved,
    );
}
