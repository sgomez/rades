//! The explicit signature policy of a XAdES B-B signature through the public API.

use crate::common;

use rades::xades::{self, Document, Options};
use rades::{
    DigestAlgorithm, DisplayText, DocSpecification, Error, ExplicitPolicy, NoticeReference,
    ObjectIdentifier, PolicyHashAlgorithm, PolicyIdentifier, PolicyQualifier, SignatureAlgorithm,
    SignaturePolicy, SigningTime, UserNotice,
};

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const OID: &str = "2.16.724.1.3.1.1.2.1.9";
const URI: &str = "http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf";

fn try_sign(options: &Options) -> Result<String, Error> {
    let pending = xades::sign_enveloping(
        b"hello",
        "text/plain",
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(1_792_584_000).unwrap(),
        options,
    )?;
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    Ok(String::from_utf8(pending.complete(&[value]).unwrap()).unwrap())
}

fn sign(policy: ExplicitPolicy) -> String {
    try_sign(&Options::default().signature_policy(policy)).unwrap()
}

fn read(xml: &str) -> ExplicitPolicy {
    let document = Document::open(xml.as_bytes()).unwrap();
    match document.signatures()[0].signature_policy() {
        Some(SignaturePolicy::Explicit(policy)) => policy.clone(),
        other => panic!("no explicit policy: {other:?}"),
    }
}

fn oid() -> ObjectIdentifier {
    OID.parse().unwrap()
}

#[test]
fn no_policy_is_written_by_default() {
    let xml = try_sign(&Options::default()).unwrap();
    assert!(!xml.contains("SignaturePolicy"));
}

#[test]
fn a_policy_by_oid_is_written_as_a_urn_with_its_sha1_hash_and_spuri() {
    let xml = sign(ExplicitPolicy::age_v1_9());
    assert!(xml.contains(&format!(
        "<xades:Identifier>urn:oid:{OID}</xades:Identifier>"
    )));
    assert!(xml.contains(
        "<xades:SigPolicyHash><ds:DigestMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\">\
         </ds:DigestMethod><ds:DigestValue>G7roucf600+f03r/o0bAOQ6WAs0=</ds:DigestValue>"
    ));
    assert!(xml.contains("<xades:SPURI>https://sede.administracion.gob.es/politica_de_firma_anexo_1.pdf</xades:SPURI>"));
    assert_eq!(read(&xml), ExplicitPolicy::age_v1_9());
}

#[test]
fn an_identifier_with_a_qualifier_reads_as_an_oid() {
    let xml = sign(ExplicitPolicy::age_v1_9()).replace(
        &format!("<xades:Identifier>urn:oid:{OID}"),
        &format!("<xades:Identifier Qualifier=\"OIDAsURI\">{OID}"),
    );
    assert_eq!(read(&xml), ExplicitPolicy::age_v1_9());
}

#[test]
fn the_policy_follows_the_signing_certificate() {
    let xml = sign(ExplicitPolicy::age_v1_9());
    let certificate = xml.find("</xades:SigningCertificateV2>").unwrap();
    let policy = xml.find("<xades:SignaturePolicyIdentifier>").unwrap();
    let formats = xml.find("</xades:SignedSignatureProperties>").unwrap();
    assert!(certificate < policy && policy < formats);
}

#[test]
fn a_policy_by_uri_is_written_as_the_uri_alone() {
    let policy = ExplicitPolicy::new(
        PolicyIdentifier::Uri(URI.to_owned()),
        PolicyHashAlgorithm::Sha1,
        vec![7; 20],
    );
    let xml = sign(policy.clone());
    assert!(xml.contains(&format!("<xades:Identifier>{URI}</xades:Identifier>")));
    assert!(!xml.contains("urn:oid"));
    assert!(!xml.contains("SigPolicyQualifiers"));
    assert_eq!(read(&xml), policy);
}

#[test]
fn a_policy_with_both_names_the_oid_and_gives_the_uri_as_spuri() {
    let policy = ExplicitPolicy::new(
        PolicyIdentifier::Both {
            oid: oid(),
            uri: URI.to_owned(),
        },
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        vec![7; 32],
    );
    let xml = sign(policy);
    assert!(xml.contains(&format!(
        "<xades:Identifier>urn:oid:{OID}</xades:Identifier>"
    )));
    assert_eq!(xml.matches("<xades:SPURI>").count(), 1);
    let read = read(&xml);
    assert_eq!(read.identifier(), &PolicyIdentifier::Oid(oid()));
    assert_eq!(read.qualifiers(), &[PolicyQualifier::Spuri(URI.to_owned())]);
}

#[test]
fn an_spuri_the_caller_gave_is_not_repeated_for_the_uri() {
    let policy = ExplicitPolicy::new(
        PolicyIdentifier::Both {
            oid: oid(),
            uri: URI.to_owned(),
        },
        PolicyHashAlgorithm::Sha1,
        vec![7; 20],
    )
    .qualifier(PolicyQualifier::Spuri(URI.to_owned()));
    assert_eq!(sign(policy).matches("<xades:SPURI>").count(), 1);
}

#[test]
fn a_hash_of_the_wrong_length_is_refused() {
    let policy = ExplicitPolicy::new(oid(), PolicyHashAlgorithm::Sha1, vec![7; 32]);
    let error = try_sign(&Options::default().signature_policy(policy)).unwrap_err();
    assert!(matches!(
        error,
        Error::PolicyHashLength {
            expected: 20,
            actual: 32,
            ..
        }
    ));
}

#[test]
fn user_notices_and_document_specifications_are_written() {
    let policy = ExplicitPolicy::new(oid(), PolicyHashAlgorithm::Sha1, vec![7; 20])
        .qualifier(PolicyQualifier::UserNotice(UserNotice {
            notice_ref: Some(NoticeReference {
                organization: DisplayText::Utf8("Org <1>".to_owned()),
                notice_numbers: vec![1, 2],
            }),
            explicit_text: Some(DisplayText::Utf8("Read & agree".to_owned())),
        }))
        .qualifier(PolicyQualifier::DocSpecification(DocSpecification::Oid(
            "1.2.3.4".parse().unwrap(),
        )))
        .qualifier(PolicyQualifier::DocSpecification(DocSpecification::Uri(
            "http://example.com/spec".to_owned(),
        )));
    let xml = sign(policy);
    assert!(xml.contains(
        "<xades:SigPolicyQualifier><xades:SPUserNotice><xades:NoticeRef>\
         <xades:Organization>Org &lt;1&gt;</xades:Organization><xades:NoticeNumbers>\
         <xades:int>1</xades:int><xades:int>2</xades:int></xades:NoticeNumbers></xades:NoticeRef>\
         <xades:ExplicitText>Read &amp; agree</xades:ExplicitText></xades:SPUserNotice>\
         </xades:SigPolicyQualifier>"
    ));
    assert!(xml.contains(
        "<xades:SigPolicyQualifier><xades:SPDocSpecification><xades:Identifier>urn:oid:1.2.3.4\
         </xades:Identifier></xades:SPDocSpecification></xades:SigPolicyQualifier>"
    ));
    assert!(xml.contains(
        "<xades:SPDocSpecification><xades:Identifier>http://example.com/spec</xades:Identifier>"
    ));
}

#[test]
fn the_facturae_policy_is_named_by_its_uri_alone_under_the_published_sha1() {
    let policy = ExplicitPolicy::facturae_v3_1();
    assert_eq!(policy.identifier().uri(), Some(URI));
    assert_eq!(policy.identifier().oid(), None);
    assert_eq!(policy.hash_algorithm(), PolicyHashAlgorithm::Sha1);
    assert_eq!(
        policy.hash(),
        [
            0x3a, 0x18, 0xb1, 0x97, 0xab, 0xa9, 0x0f, 0xa6, 0xaf, 0xf0, 0xde, 0xe9, 0x12, 0xf0,
            0xc0, 0x06, 0x11, 0x0b, 0xea, 0x13
        ]
    );
    assert_eq!(policy.qualifiers(), []);
}
