//! A document co-signed, augmented and countersigned in sequence, validated after each step.

use crate::common;
use crate::xades_validate::kinds;

use std::time::Duration;

use common::countersign::countersign_with;
use common::tsa::stamp_xml;
use rades::DigestAlgorithm::Sha256;
use rades::cades::SignerPath;
use rades::jades::Reference;
use rades::validation::{Context, Finding, FindingKind, SignatureReport};
use rades::xades::Canonicalization::Exclusive;
use rades::xades::{CountersignatureForm, Document, Options};

/// 2026-12-31T00:00:00Z, after every signature and time stamp.
const NOW: Duration = Duration::from_secs(1_798_675_200);

/// The countersignatures and time stamps of a signature, once it and they are found to lack only
/// their chain.
type Signer = (usize, usize);

fn signer(report: &SignatureReport) -> Signer {
    assert_eq!(kinds(report), []);
    for countersignature in report.countersignatures() {
        assert_eq!(signer(countersignature), (0, 0));
    }
    let stamps = report.signature_time_stamps();
    for stamp in stamps {
        let found: Vec<_> = stamp.findings().iter().map(Finding::kind).collect();
        assert_eq!(found, [&FindingKind::NoCertificateChainFound]);
    }
    (report.countersignatures().len(), stamps.len())
}

fn signers(xml: &[u8]) -> Vec<Signer> {
    let hello = common::read("xades/hello.txt");
    let references = [Reference::new("hello.txt", &hello)];
    let context = Context::new(NOW).detached_references(&references);
    let report = Document::open(xml).unwrap().validate(&context);
    report.signatures().iter().map(signer).collect()
}

/// Both co-signatures of `tests/xades/<name>.xml` time-stamped one after the other, then each
/// countersigned in one of the two forms.
fn augment_and_countersign(name: &str, stamps: &[(usize, &str)]) {
    let mut xml = common::read(&format!("xades/{name}.xml"));
    let mut expected = [(0, 0); 2];
    assert_eq!(signers(&xml), expected, "{name}");
    for &(position, token) in stamps {
        let path = SignerPath::signer(position);
        xml = stamp_xml(&xml, &path, Exclusive, Sha256, &format!("bt-xades-{token}"));
        expected[position].1 += 1;
        assert_eq!(signers(&xml), expected, "{name}");
    }
    for (position, form) in [
        (0, CountersignatureForm::Enveloped),
        (1, CountersignatureForm::Detached),
    ] {
        let target = [SignerPath::signer(position)];
        xml = countersign_with(&xml, &target, form, &Options::default()).unwrap();
        expected[position].0 += 1;
        assert_eq!(signers(&xml), expected, "{name}");
    }
}

#[test]
fn an_enveloped_document_is_clean_after_each_step() {
    let first = common::read("xades/enveloped-open.xml");
    assert_eq!(signers(&first), [(0, 0)]);
    let stamps = [(0, "cosign-first"), (1, "cosign-second")];
    augment_and_countersign("enveloped-open-cosign", &stamps);
}

#[test]
fn an_enveloping_document_is_clean_after_each_step() {
    let first = common::read("xades/enveloping-rsa-sha256.xml");
    assert_eq!(signers(&first), [(0, 0)]);
    augment_and_countersign("enveloping-cosign", &[(0, "enveloping-cosign")]);
}

#[test]
fn a_detached_document_is_clean_after_each_step() {
    let first = common::read("xades/detached-bytes.xml");
    assert_eq!(signers(&first), [(0, 0)]);
    augment_and_countersign("detached-bytes-cosign", &[(1, "detached-bytes-cosign")]);
}
