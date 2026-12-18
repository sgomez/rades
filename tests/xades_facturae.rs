//! The `FacturaE` recipe: a baseline B-B signature with what policy v3.1 fixes already decided.

mod common;

use rades::xades::{
    Canonicalization, Document, EnvelopedForm, FacturaeOptions, FacturaeRole, Options,
    PendingSignature, Property, Signature, SigningCertificate, Transform,
};
use rades::{
    DigestAlgorithm, Error, ExplicitPolicy, SignatureAlgorithm, SignaturePolicy, SigningTime,
};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const INVOICE: &str = "xades/invoice-3.2.2.xml";
const C14N10: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const END: &[u8] = b"</fe:Facturae>\n";

fn pending(invoice: &[u8]) -> Result<PendingSignature, Error> {
    pending_with(invoice, &FacturaeOptions::default())
}

fn pending_with(invoice: &[u8], options: &FacturaeOptions) -> Result<PendingSignature, Error> {
    Document::open(invoice).unwrap().sign_facturae(
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        options,
    )
}

fn sign_bytes(invoice: &[u8]) -> Vec<u8> {
    let pending = pending(invoice).unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn sign() -> String {
    String::from_utf8(sign_bytes(&common::read(INVOICE))).unwrap()
}

fn only_signature(xml: &[u8]) -> Signature {
    let document = Document::open(xml).unwrap();
    let [signature] = document.signatures() else {
        panic!("one signature expected");
    };
    signature.clone()
}

fn inclusive10() -> Transform {
    Transform::Canonicalization {
        method: Canonicalization::Inclusive10,
        inclusive_prefixes: Vec::new(),
    }
}

#[test]
fn the_signature_is_the_last_child_of_facturae_and_the_rest_of_the_invoice_keeps_its_bytes() {
    let invoice = common::read(INVOICE);
    let signed = sign().into_bytes();
    let head = &invoice[..invoice.len() - END.len()];
    assert!(signed.starts_with(head));
    assert!(signed[head.len()..].starts_with(b"<ds:Signature Id=\""));
    assert!(signed.ends_with(&[b"</ds:Signature>", END].concat()));
    let xml = String::from_utf8(signed).unwrap();
    assert_eq!(xml.matches("<ds:Signature ").count(), 1);
}

#[test]
fn the_invoice_the_key_info_and_the_signed_properties_are_referenced_in_that_order() {
    let xml = sign();
    let signature = only_signature(xml.as_bytes());
    let [invoice, key_info, properties] = signature.references() else {
        panic!("three references expected");
    };
    assert_eq!(invoice.uri(), Some(""));
    assert_eq!(invoice.reference_type(), None);
    assert_eq!(
        invoice.transforms(),
        [Transform::EnvelopedSignature, inclusive10()]
    );
    let key_info_id = key_info.uri().unwrap().strip_prefix('#').unwrap();
    assert!(xml.contains(&format!("<ds:KeyInfo Id=\"{key_info_id}\">")));
    assert_eq!(key_info.transforms(), [inclusive10()]);
    assert_eq!(
        properties.reference_type(),
        Some("http://uri.etsi.org/01903#SignedProperties")
    );
    assert_eq!(properties.transforms(), [inclusive10()]);
}

#[test]
fn signed_info_is_canonicalized_with_inclusive_c14n_1_0() {
    let xml = sign();
    let signature = only_signature(xml.as_bytes());
    assert_eq!(
        signature.canonicalization(),
        Some(Canonicalization::Inclusive10)
    );
    assert_eq!(signature.canonicalization_method(), C14N10);
}

#[test]
fn the_signature_is_under_policy_3_1_with_the_signer_certificate_in_key_info() {
    let xml = sign();
    let signature = only_signature(xml.as_bytes());
    assert_eq!(
        signature.signature_policy(),
        Some(&SignaturePolicy::Explicit(ExplicitPolicy::facturae_v3_1()))
    );
    assert!(xml.contains(
        "<xades:SigPolicyId><xades:Identifier>http://www.facturae.es/politica_de_firma_formato_\
         facturae/politica_de_firma_formato_facturae_v3_1.pdf</xades:Identifier>"
    ));
    assert!(xml.contains(
        "<ds:DigestMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\"></ds:DigestMethod>\
         <ds:DigestValue>Ohixl6upD6av8N7pEvDABhEL6hM=</ds:DigestValue>"
    ));
    assert_eq!(
        signature.certificate(),
        Some(&common::certificate("signer-rsa"))
    );
}

#[test]
fn only_the_properties_the_recipe_fixes_are_written() {
    let xml = sign();
    let signature = only_signature(xml.as_bytes());
    let names: Vec<&str> = signature.properties().iter().map(Property::name).collect();
    assert_eq!(
        names,
        [
            "SigningTime",
            "SigningCertificateV2",
            "SignaturePolicyIdentifier",
            "DataObjectFormat",
            "DataObjectFormat",
        ]
    );
    assert!(signature.properties().iter().all(Property::is_signed));
    assert!(matches!(
        signature.signing_certificate(),
        Some(SigningCertificate::V2(_))
    ));
    for absent in [
        "IssuerSerialV2",
        "SignerRole",
        "CommitmentTypeIndication",
        "SignatureProductionPlace",
        "AllDataObjectsTimeStamp",
        "UnsignedProperties",
    ] {
        assert!(!xml.contains(absent), "{absent}");
    }
    assert_eq!(
        signature.signing_time(),
        Some(SigningTime::from_unix_seconds(SIGNING_TIME).unwrap())
    );
}

#[test]
fn the_invoice_is_text_xml_and_the_key_info_has_its_own_data_object_format() {
    let xml = sign();
    let signature = only_signature(xml.as_bytes());
    let [invoice, key_info, _] = signature.references() else {
        panic!("three references expected");
    };
    for (reference, mime_type) in [(invoice, "text/xml"), (key_info, "text/xml")] {
        assert!(xml.contains(&format!(
            "<xades:DataObjectFormat ObjectReference=\"#{}\"><xades:MimeType>{mime_type}\
             </xades:MimeType></xades:DataObjectFormat>",
            reference.id().unwrap()
        )));
    }
}

#[test]
fn the_same_inputs_give_the_same_bytes() {
    assert_eq!(sign(), sign());
}

#[test]
fn what_rades_adds_is_in_the_invoices_encoding() {
    let invoice = common::replace(
        &common::replace(
            &common::read(INVOICE),
            b"encoding=\"UTF-8\"",
            b"encoding=\"ISO-8859-1\"",
        ),
        b"Test service",
        b"Test servic\xe9",
    );
    let signed = sign_bytes(&invoice);
    let head = &invoice[..invoice.len() - END.len()];
    assert!(signed.starts_with(head));
    assert!(signed.ends_with(END));
    assert!(std::str::from_utf8(&signed).is_err());
    assert_eq!(only_signature(&signed).references().len(), 3);
}

#[test]
fn a_signed_invoice_is_refused() {
    assert!(matches!(
        pending(sign().as_bytes()),
        Err(Error::AlreadySigned)
    ));
}

#[test]
fn a_co_signature_of_a_facturae_invoice_is_refused() {
    let result = Document::open(sign().as_bytes())
        .unwrap()
        .co_sign_enveloped(
            EnvelopedForm::Open,
            "text/xml",
            &common::certificate("signer-ecdsa"),
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            SigningTime::from_unix_seconds(SIGNING_TIME + 3600).unwrap(),
            &Options::default(),
        );
    assert!(matches!(result, Err(Error::EarlierSignatureBroken { .. })));
}

#[test]
fn each_role_is_written_in_spanish_in_signer_role_v2() {
    for (role, claimed) in [
        (FacturaeRole::Supplier, "emisor"),
        (FacturaeRole::Customer, "receptor"),
        (FacturaeRole::ThirdParty, "tercero"),
    ] {
        let options = FacturaeOptions::default().signer_role(role);
        let pending = pending_with(&common::read(INVOICE), &options).unwrap();
        let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
        let xml = String::from_utf8(pending.complete(&[value]).unwrap()).unwrap();
        assert!(xml.contains(&format!(
            "<xades:SignerRoleV2><xades:ClaimedRoles><xades:ClaimedRole>{claimed}\
             </xades:ClaimedRole></xades:ClaimedRoles></xades:SignerRoleV2>"
        )));
        assert_eq!(xml.matches("<xades:SignerRoleV2>").count(), 1);
        let signature = only_signature(xml.as_bytes());
        let names: Vec<&str> = signature.properties().iter().map(Property::name).collect();
        assert!(names.contains(&"SignerRoleV2"), "{names:?}");
    }
}

#[test]
fn the_last_role_given_replaces_the_previous_one() {
    let options = FacturaeOptions::default()
        .signer_role(FacturaeRole::Supplier)
        .signer_role(FacturaeRole::Customer);
    let pending = pending_with(&common::read(INVOICE), &options).unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let xml = String::from_utf8(pending.complete(&[value]).unwrap()).unwrap();
    assert!(xml.contains("<xades:ClaimedRole>receptor</xades:ClaimedRole>"));
    assert!(!xml.contains("emisor"));
}

fn refused(invoice: &[u8], algorithm: SignatureAlgorithm) -> Error {
    Document::open(invoice)
        .unwrap()
        .sign_facturae(
            &common::certificate("signer-rsa"),
            algorithm,
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            &FacturaeOptions::default(),
        )
        .unwrap_err()
}

fn in_namespace(namespace: &[u8]) -> Vec<u8> {
    common::replace(
        &common::read(INVOICE),
        b"http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml",
        namespace,
    )
}

#[test]
fn the_versions_3_2_and_3_2_1_are_signed_as_3_2_2_is() {
    for version in ["3.2", "3.2.1"] {
        let invoice = common::read(&format!("xades/invoice-{version}.xml"));
        let signed = sign_bytes(&invoice);
        assert!(signed.starts_with(&invoice[..invoice.len() - END.len()]));
        assert_eq!(only_signature(&signed).references().len(), 3);
    }
}

#[test]
fn a_root_that_is_not_facturae_is_refused() {
    let other_root = common::replace(&common::read(INVOICE), b"fe:Facturae", b"fe:Invoice");
    let other_namespace = in_namespace(b"http://example.com/invoice");
    let no_namespace = b"<Facturae><a/></Facturae>";
    for invoice in [&other_root[..], &other_namespace[..], &no_namespace[..]] {
        assert_eq!(refused(invoice, RSA_SHA256), Error::NotFacturae);
    }
}

#[test]
fn versions_3_0_and_3_1_are_refused_by_name() {
    for (namespace, version) in [
        ("http://www.facturae.es/Facturae/2007/v3.0/Facturae", "3.0"),
        ("http://www.facturae.es/Facturae/2007/v3.1/Facturae", "3.1"),
    ] {
        let error = refused(&in_namespace(namespace.as_bytes()), RSA_SHA256);
        assert_eq!(error, Error::FacturaeVersionRefused { version });
        assert!(error.to_string().contains(version));
    }
}

#[test]
fn an_invoice_holding_any_signature_is_refused_even_a_foreign_one() {
    let invoice = common::replace(
        &common::read(INVOICE),
        END,
        b"<ds:Signature><ds:SignedInfo/></ds:Signature></fe:Facturae>\n",
    );
    assert_eq!(refused(&invoice, RSA_SHA256), Error::AlreadySigned);
}

#[test]
fn rsa_pss_is_refused() {
    let pss = SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha256);
    assert_eq!(refused(&common::read(INVOICE), pss), Error::FacturaeRsaPss);
}

#[test]
fn rsa_pkcs1_and_ecdsa_sign_with_sha_256_384_and_512() {
    for digest in [
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha384,
        DigestAlgorithm::Sha512,
    ] {
        for (signer, algorithm) in [
            ("signer-rsa", SignatureAlgorithm::RsaPkcs1v15(digest)),
            ("signer-ecdsa", SignatureAlgorithm::Ecdsa(digest)),
        ] {
            let pending = Document::open(&common::read(INVOICE))
                .unwrap()
                .sign_facturae(
                    &common::certificate(signer),
                    algorithm,
                    SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
                    &FacturaeOptions::default(),
                )
                .unwrap_or_else(|e| panic!("{algorithm}: {e}"));
            assert_eq!(pending.data_to_sign().len(), 1, "{algorithm}");
        }
    }
}

#[test]
fn an_inherited_xml_attribute_on_the_root_is_refused() {
    let invoice = common::replace(
        &common::read(INVOICE),
        b"<fe:Facturae ",
        b"<fe:Facturae xml:lang=\"es\" ",
    );
    assert_eq!(
        refused(&invoice, RSA_SHA256),
        Error::InheritedXmlAttribute {
            attribute: "xml:lang".to_owned()
        }
    );
}
