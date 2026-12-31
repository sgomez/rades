//! Where the signing certificate of an XML signature is found, and what its reference says of it.

use crate::common;

use std::time::Duration;

use base64ct::{Base64, Encoding as _};
use common::xades::*;
use der::Encode as _;
use rades::validation::{Context, FindingKind, SignatureReport};
use rades::xades::Document;
use sha2::Digest as _;

const NOW: Duration = Duration::from_secs(SIGNING_TIME);

fn report(xml: &str) -> SignatureReport {
    let report = Document::open(xml.as_bytes()).unwrap().validate(&Context::new(NOW));
    report.signatures()[0].clone()
}

/// The findings but the chain that is never found.
fn findings(signature: &HandMade) -> Vec<FindingKind> {
    let report = report(&signature.build());
    let kinds = report.findings().iter().map(|finding| finding.kind().clone());
    kinds
        .filter(|kind| *kind != FindingKind::NoCertificateChainFound)
        .collect()
}

fn signer(signature: &HandMade) -> Option<rades::Certificate> {
    report(&signature.build()).summary().signing_certificate().cloned()
}

fn with(signed: &str) -> HandMade {
    HandMade {
        signed: signing_time() + signed,
        ..HandMade::new(XADES_132)
    }
}

fn v1(signer: &str, issuer: &str, serial: &str) -> String {
    let named = issuer_serial(issuer, serial);
    property("SigningCertificate", &cert(XADES_132, signer, &named))
}

fn certificate_values(signers: &[&str]) -> String {
    let values: String = signers
        .iter()
        .map(|signer| property("EncapsulatedX509Certificate", &base64_certificate(signer)))
        .collect();
    property("CertificateValues", &values)
}

const KEY_VALUE: &str = "<ds:KeyValue><ds:RSAKeyValue><ds:Modulus>AQAB</ds:Modulus>\
                         <ds:Exponent>AQAB</ds:Exponent></ds:RSAKeyValue></ds:KeyValue>";

#[test]
fn a_chain_goes_through_the_certificates_of_the_signature() {
    let anchors = [common::certificate("root")];
    let context = Context::new(NOW).trust_anchors(&anchors);
    let length = |signers: &[&str]| {
        let signature = HandMade {
            key_info: x509_data(signers),
            ..HandMade::new(XADES_132)
        };
        let document = Document::open(signature.build().as_bytes()).unwrap();
        let report = document.validate(&context);
        let chain = report.signatures()[0].chain();
        chain.map(|chain| chain.certificates().len())
    };
    assert_eq!(length(&["signer-rsa"]), None);
    assert_eq!(length(&["signer-rsa", "intermediate"]), Some(3));
}

#[test]
fn a_certificate_only_in_the_certificate_values_is_found_through_the_signed_digest() {
    let signature = HandMade {
        key_info: KEY_VALUE.to_owned(),
        unsigned: certificate_values(&["signer-ecdsa", "signer-rsa"]),
        ..HandMade::new(XADES_132)
    };
    common::assert_golden("xades/certificate-values.xml", signature.build().as_bytes());
    assert_eq!(findings(&signature), []);
    assert_eq!(signer(&signature), Some(common::certificate("signer-rsa")));
}

#[test]
fn without_a_signed_digest_the_signer_is_the_first_of_the_key_info() {
    let signature = HandMade {
        key_info: x509_data(&["signer-ecdsa", "signer-rsa"]),
        unsigned: certificate_values(&["signer-rsa"]),
        ..with("")
    };
    assert_eq!(signer(&signature), Some(common::certificate("signer-ecdsa")));
    let signature = HandMade {
        key_info: KEY_VALUE.to_owned(),
        unsigned: certificate_values(&["signer-rsa"]),
        ..with("")
    };
    assert_eq!(signer(&signature), None);
}

#[test]
fn the_certificates_of_the_attribute_authorities_are_not_the_signers() {
    let values = certificate_values(&["signer-rsa"]);
    let signature = HandMade {
        key_info: KEY_VALUE.to_owned(),
        unsigned: values.replace("CertificateValues", "AttrAuthoritiesCertValues"),
        ..HandMade::new(XADES_132)
    };
    assert_eq!(signer(&signature), None);
}

#[test]
fn a_bare_key_value_identifies_nobody() {
    let signature = HandMade {
        key_info: KEY_VALUE.to_owned(),
        ..HandMade::new(XADES_132)
    };
    assert_eq!(findings(&signature), [FindingKind::NoSigningCertificateFound]);
    assert_eq!(signer(&signature), None);
}

#[test]
fn a_signed_key_info_does_not_replace_the_signing_certificate_property() {
    let signature = HandMade {
        signs_key_info: true,
        ..with("")
    };
    assert_eq!(
        findings(&signature),
        [FindingKind::NoSigningCertificateReference]
    );
}

#[test]
fn two_signing_certificate_properties_are_several_references() {
    let v2 = property(
        "SigningCertificateV2",
        &cert(XADES_132, "signer-rsa", ""),
    );
    let signature = with(&(signing_certificate(XADES_132) + &v2));
    assert_eq!(
        findings(&signature),
        [FindingKind::SeveralSigningCertificateReferences]
    );
}

#[test]
fn a_v1_issuer_serial_that_names_another_certificate_is_a_mismatch() {
    for (issuer, serial) in [
        ("CN=rades test root CA,O=rades test", RSA_SERIAL),
        ("O=rades test", RSA_SERIAL),
        ("not a name", RSA_SERIAL),
        ("CN=#0c0", RSA_SERIAL),
        (RSA_ISSUER, DN_SERIAL),
        (RSA_ISSUER, "not a number"),
    ] {
        let signature = with(&v1("signer-rsa", issuer, serial));
        assert_eq!(
            findings(&signature),
            [FindingKind::IssuerSerialMismatch],
            "{issuer}, {serial}"
        );
    }
}

#[test]
fn a_reference_to_another_certificate_is_not_found_and_not_a_mismatch() {
    let signature = with(&v1("signer-ecdsa", RSA_ISSUER, DN_SERIAL));
    assert_eq!(findings(&signature), [FindingKind::NoSigningCertificateFound]);
}

#[test]
fn the_same_v1_issuer_name_written_another_way_is_no_mismatch() {
    let own = common::certificate("dn").issuer();
    let spaced = "C=ES, O=\\ #rades\\, \\\"test\\\"\\; \\<\\C3\\B1\\> \\\\ \\+\\ , \
                  SERIALNUMBER=TINES-00000000T + OU=\\#unit, \
                  OID.2.5.4.97=VATES-00000000, CN=rades test DN";
    let quoted = "cn=rades test DN,2.5.4.97=#0c0e56415445532d3030303030303030,\
                  ou=\"#unit\"+serialnumber=TINES-00000000T,\
                  o=\" #rades, \\\"test\\\"; <ñ> \\\\ + \";c=ES";
    for issuer in [own.as_str(), spaced, quoted] {
        let signature = HandMade {
            signer: "dn",
            key_info: x509_data(&["dn"]),
            ..with(&v1("dn", issuer, DN_SERIAL))
        };
        assert_eq!(findings(&signature), [], "{issuer}");
    }
}

fn v2(issuer: &str, serial: &[u8]) -> String {
    let issuer: x509_cert::name::Name = issuer.parse().unwrap();
    let directory = common::der_tlv(0xa4, &issuer.to_der().unwrap());
    let der = [
        common::der_tlv(0x30, &directory),
        common::der_tlv(0x02, serial),
    ]
    .concat();
    let value = Base64::encode_string(&common::der_tlv(0x30, &der));
    let named = property("IssuerSerialV2", &value);
    property("SigningCertificateV2", &cert(XADES_132, "signer-rsa", &named))
}

#[test]
fn a_v2_issuer_serial_is_compared_with_the_certificate() {
    let certificate = common::certificate("signer-rsa");
    let serial = certificate.serial_number();
    assert_eq!(findings(&with(&v2(RSA_ISSUER, serial))), []);
    for other in [v2("O=rades test", serial), v2(RSA_ISSUER, &[1])] {
        assert_eq!(
            findings(&with(&other)),
            [FindingKind::IssuerSerialMismatch]
        );
    }
}

/// The findings of a V1 reference that writes `serial` for `signer-rsa` with the serial number 0.
fn of_serial_zero(serial: &str) -> Vec<FindingKind> {
    let original = common::certificate_der("signer-rsa");
    let number = common::certificate("signer-rsa").serial_number().to_vec();
    let zero = common::substitute(&original, &common::der_tlv(0x02, &number), b"\x02\x01\x00");
    let digest = |der: &[u8]| Base64::encode_string(&sha2::Sha256::digest(der));
    let signed = v1("signer-rsa", RSA_ISSUER, serial).replace(&digest(&original), &digest(&zero));
    let key_info = x509_data(&["signer-rsa"]);
    findings(&HandMade {
        key_info: key_info.replace(&base64_certificate("signer-rsa"), &Base64::encode_string(&zero)),
        ..with(&signed)
    })
}

#[test]
fn a_v1_serial_number_is_compared_as_a_number() {
    let padded = "0".repeat(100) + RSA_SERIAL;
    assert_eq!(findings(&with(&v1("signer-rsa", RSA_ISSUER, &padded))), []);
    for zero in ["0", "00"] {
        assert_eq!(of_serial_zero(zero), [], "{zero}");
    }
    for other in ["", "1"] {
        let mismatch = FindingKind::IssuerSerialMismatch;
        assert_eq!(of_serial_zero(other), [mismatch], "{other}");
    }
}
