//! Signatures of XAdES 1.1.1 and 1.2.2: their signing time and certificate are read.

use crate::common;

use std::time::Duration;

use common::xades::*;
use rades::validation::{Context, FindingKind};
use rades::xades::{Document, Generation, IssuerSerial, SigningCertificate};

const NOW: Duration = Duration::from_secs(SIGNING_TIME);

fn signature(namespace: &'static str) -> HandMade {
    let policy = property(
        "SignaturePolicyIdentifier",
        "<xades:SignaturePolicyImplied></xades:SignaturePolicyImplied>",
    );
    let mut signature = HandMade::new(namespace);
    signature.signed += &policy;
    signature
}

#[test]
fn the_signing_time_and_certificate_of_an_older_generation_are_decoded() {
    for (name, namespace, generation) in [
        ("v111", XADES_111, Generation::Xades111),
        ("v122", XADES_122, Generation::Xades122),
    ] {
        let xml = signature(namespace).build();
        common::assert_golden(&format!("xades/{name}.xml"), xml.as_bytes());
        let tampered = xml.replace(">Hello<", ">Jello<");
        common::assert_golden(&format!("xades/{name}-tampered.xml"), tampered.as_bytes());

        let document = Document::open(xml.as_bytes()).unwrap();
        let read = &document.signatures()[0];
        assert_eq!(read.generation(), generation);
        let time = read.signing_time().unwrap();
        assert_eq!(time, rades::SigningTime::from_unix_seconds(SIGNING_TIME).unwrap());
        let Some(SigningCertificate::V1(references)) = read.signing_certificate() else {
            panic!("{name}: {:?}", read.signing_certificate())
        };
        assert_eq!(
            references[0].issuer_serial(),
            Some(&IssuerSerial::Text {
                issuer: RSA_ISSUER.to_owned(),
                serial: RSA_SERIAL.to_owned()
            })
        );
        assert!(references[0].digest().is_some());
        assert_eq!(read.signature_policy(), None);
        assert_eq!(read.properties().len(), 3);

        let report = document.validate(&Context::new(NOW));
        let kinds: Vec<_> = report.signatures()[0]
            .findings()
            .iter()
            .map(|finding| finding.kind())
            .collect();
        assert_eq!(kinds, [&FindingKind::NoCertificateChainFound], "{name}");
    }
}
