//! Reading the signatures DSS and AutoFirma write, decoded without verifying them.

mod common;

use rades::xades::{
    Canonicalization, CommitmentScope, Document, Generation, IssuerSerial, SigningCertificate,
    Transform, XPathFilter,
};
use rades::{
    CommitmentType, CommitmentTypeIndication, DigestAlgorithm, ExplicitPolicy, ObjectIdentifier,
    OtherCommitmentType, PolicyHashAlgorithm, PolicyIdentifier, PolicyQualifier,
    SignatureAlgorithm, SignaturePolicy, SignerLocation, SigningTime,
};

const SIGNED_PROPERTIES: &str = "http://uri.etsi.org/01903#SignedProperties";
/// The `SigningTime` of every AutoFirma fixture, `2026-12-17T20:49:35+01:00`.
const AUTOFIRMA_TIME: u64 = 1_797_536_975;

fn open(relative: &str) -> Document {
    Document::open(&common::read(relative)).unwrap()
}

fn only(document: &Document) -> &rades::xades::Signature {
    let [signature] = document.signatures() else {
        panic!("one signature expected");
    };
    signature
}

#[test]
fn a_dss_enveloped_signature_reads_its_certificate_algorithm_and_canonicalization() {
    let document = open("xades-foreign/dss-enveloped-ecdsa.xml");
    let signature = only(&document);
    assert_eq!(signature.generation(), Generation::Xades132);
    assert_eq!(
        signature.certificate(),
        Some(&common::certificate("signer-ecdsa"))
    );
    assert_eq!(signature.certificates().len(), 2);
    assert_eq!(
        signature.signature_algorithm(),
        Some(SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256))
    );
    assert_eq!(
        signature.canonicalization(),
        Some(Canonicalization::Exclusive)
    );
    assert_eq!(
        signature.signing_time(),
        Some(SigningTime::from_unix_seconds(1_793_588_645).unwrap())
    );
    assert_eq!(signature.signature_value().map(<[u8]>::len), Some(64));
}

#[test]
fn a_dss_enveloped_signature_reads_its_references_and_transforms() {
    let document = open("xades-foreign/dss-enveloped-ecdsa.xml");
    let [content, properties] = only(&document).references() else {
        panic!("two references expected");
    };
    assert_eq!(content.uri(), Some(""));
    assert_eq!(content.reference_type(), None);
    assert_eq!(
        content.transforms(),
        [
            Transform::XPathFilter2(vec![XPathFilter {
                filter: "subtract".into(),
                expression: "/descendant::ds:Signature".into(),
            }]),
            Transform::Canonicalization {
                method: Canonicalization::Exclusive,
                inclusive_prefixes: Vec::new(),
            },
        ]
    );
    assert_eq!(content.digest_algorithm(), Some(DigestAlgorithm::Sha256));
    assert_eq!(content.digest_value().map(<[u8]>::len), Some(32));
    assert_eq!(properties.reference_type(), Some(SIGNED_PROPERTIES));
}

#[test]
fn a_dss_signature_reads_its_v2_properties() {
    let document = open("xades-foreign/dss-enveloped-ecdsa.xml");
    let signature = only(&document);
    let Some(SigningCertificate::V2(certificates)) = signature.signing_certificate() else {
        panic!("SigningCertificateV2 expected");
    };
    assert_eq!(
        certificates[0].digest_method(),
        "http://www.w3.org/2001/04/xmlenc#sha512"
    );
    assert!(matches!(
        certificates[0].issuer_serial(),
        Some(IssuerSerial::Der(Some(_)))
    ));
    assert_eq!(
        signature.signer_location(),
        Some(
            &SignerLocation::new()
                .country("ES")
                .locality("Testville")
                .postal_address(["1 Test Street", "Test Province", "00000"])
        )
    );
    assert_eq!(
        signature.signer_attributes().unwrap().roles(),
        ["supplier", "tester"]
    );
    assert_eq!(
        signature.signed_assertions(),
        [
            r#"<xades:SignedAssertion><assertion xmlns="urn:rades:test">signed</assertion></xades:SignedAssertion>"#
        ]
    );
    assert_eq!(signature.certified_roles(), [""; 0]);
}

#[test]
fn a_policy_by_uri_and_commitment_types_by_uri_decode_into_the_shared_types() {
    let document = open("xades-foreign/dss-enveloped-ecdsa.xml");
    let signature = only(&document);
    let policy = ExplicitPolicy::new(
        PolicyIdentifier::Uri("http://example.org/rades/policy".into()),
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        vec![0x5a; 32],
    )
    .qualifier(PolicyQualifier::Spuri(
        "http://example.org/rades/policy.pdf".into(),
    ));
    assert_eq!(
        signature.signature_policy(),
        Some(&SignaturePolicy::Explicit(policy))
    );
    assert_eq!(
        signature.commitment_types(),
        [
            CommitmentTypeIndication::new(CommitmentType::ProofOfApproval),
            CommitmentTypeIndication::new(CommitmentType::Other(OtherCommitmentType::from_uri(
                "http://example.org/rades/commitment"
            ))),
        ]
    );
    assert_eq!(
        signature.commitment_scopes(),
        [
            CommitmentScope::AllSignedObjects,
            CommitmentScope::AllSignedObjects
        ]
    );
}

#[test]
fn a_policy_by_oid_as_urn_with_a_sha1_hash_decodes() {
    let document = open("xades-foreign/dss-enveloping-rsa.xml");
    let signature = only(&document);
    let age = ExplicitPolicy::age_v1_9();
    let expected = ExplicitPolicy::new(
        ObjectIdentifier::new_unwrap("2.16.724.1.3.1.1.2.1.9"),
        PolicyHashAlgorithm::Sha1,
        age.hash().to_vec(),
    );
    assert_eq!(
        signature.signature_policy(),
        Some(&SignaturePolicy::Explicit(expected))
    );
}

#[test]
fn a_dss_countersignature_reads_under_its_target() {
    let document = open("xades-foreign/dss-countersigned.xml");
    let signature = only(&document);
    assert_eq!(
        signature.certificate(),
        Some(&common::certificate("signer-rsa"))
    );
    let [countersignature] = signature.countersignatures() else {
        panic!("one countersignature expected");
    };
    assert_eq!(
        countersignature.certificate(),
        Some(&common::certificate("signer-ecdsa"))
    );
    let target = format!("#{}", signature.signature_value_id().unwrap());
    assert_eq!(
        countersignature.references()[0].uri(),
        Some(target.as_str())
    );
}

#[test]
fn an_autofirma_signature_reads_its_v1_properties() {
    let document = open("autofirma/xades-enveloping-rsa.xml");
    let signature = only(&document);
    assert_eq!(signature.generation(), Generation::Xades132);
    assert_eq!(
        signature.certificate(),
        Some(&common::certificate("signer-rsa"))
    );
    assert_eq!(signature.certificates().len(), 3);
    assert_eq!(
        signature.canonicalization(),
        Some(Canonicalization::Inclusive10)
    );
    assert_eq!(
        signature.signing_time(),
        Some(SigningTime::from_unix_seconds(AUTOFIRMA_TIME).unwrap())
    );
    let Some(SigningCertificate::V1(certificates)) = signature.signing_certificate() else {
        panic!("v1 SigningCertificate expected");
    };
    let Some(IssuerSerial::Text { issuer, serial }) = certificates[0].issuer_serial() else {
        panic!("v1 IssuerSerial expected");
    };
    assert_eq!(issuer, "CN=rades test intermediate CA, O=rades test");
    assert!(serial.bytes().all(|b| b.is_ascii_digit()));
    let content = &signature.references()[0];
    assert_eq!(
        content.reference_type(),
        Some("http://www.w3.org/2000/09/xmldsig#Object")
    );
    assert_eq!(content.transforms(), [Transform::Base64]);
    assert_eq!(content.digest_algorithm(), Some(DigestAlgorithm::Sha512));
}

#[test]
fn an_autofirma_age_signature_reads_the_age_policy_and_its_xpath_filter() {
    let document = open("autofirma/xades-enveloped-rsa-age.xml");
    let signature = only(&document);
    assert_eq!(
        signature.signature_policy(),
        Some(&SignaturePolicy::Explicit(ExplicitPolicy::age_v1_9()))
    );
    assert_eq!(
        signature.references()[0].transforms(),
        [
            Transform::Canonicalization {
                method: Canonicalization::Inclusive10,
                inclusive_prefixes: Vec::new(),
            },
            Transform::EnvelopedSignature,
            Transform::XPath("not(ancestor-or-self::ds:Signature)".into()),
        ]
    );
}

#[test]
fn an_autofirma_facturae_invoice_reads_the_facturae_policy_and_its_role() {
    let document = open("autofirma/xades-facturae-rsa.xml");
    let signature = only(&document);
    assert_eq!(
        signature.signature_policy(),
        Some(&SignaturePolicy::Explicit(ExplicitPolicy::facturae_v3_1()))
    );
    assert_eq!(signature.signer_attributes().unwrap().roles(), ["emisor"]);
    assert_eq!(
        signature.certificate(),
        Some(&common::certificate("signer-rsa"))
    );
}

#[test]
fn the_facturae_policy_is_named_by_its_uri_alone_under_the_published_sha1() {
    let policy = ExplicitPolicy::facturae_v3_1();
    assert_eq!(
        policy.identifier().uri(),
        Some(
            "http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf"
        )
    );
    assert_eq!(policy.identifier().oid(), None);
    assert_eq!(policy.hash_algorithm(), PolicyHashAlgorithm::Sha1);
    assert_eq!(
        policy.hash(),
        [
            0x3a, 0x18, 0xb1, 0x97, 0xab, 0xa9, 0x0f, 0xa6, 0xaf, 0xf0, 0xde, 0xe9, 0x12, 0xf0,
            0xc0, 0x06, 0x11, 0x0b, 0xea, 0x13
        ]
    );
    assert!(policy.qualifiers().is_empty());
}

#[test]
fn autofirma_signatures_of_every_packaging_read() {
    for (file, algorithm) in [
        (
            "autofirma/xades-enveloped-rsa-sha512.xml",
            SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha512),
        ),
        (
            "autofirma/xades-detached-rsa.xml",
            SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        ),
    ] {
        let document = open(file);
        let signature = only(&document);
        assert_eq!(signature.signature_algorithm(), Some(algorithm), "{file}");
        assert_eq!(
            signature.certificate(),
            Some(&common::certificate("signer-rsa")),
            "{file}"
        );
        assert_eq!(document.uncovered_elements(), [], "{file}");
    }
}

#[test]
fn an_autofirma_countersignature_reads_under_its_target() {
    let document = open("autofirma/xades-countersigned-rsa.xml");
    let signature = only(&document);
    let [countersignature] = signature.countersignatures() else {
        panic!("one countersignature expected");
    };
    assert_eq!(
        countersignature.signature_algorithm(),
        Some(SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha512))
    );
    assert_eq!(countersignature.countersignatures(), []);
}
