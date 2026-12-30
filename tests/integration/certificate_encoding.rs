//! Certificates that are not encoded as rades would, whose bytes have to stay as received.

use base64ct::{Base64, Encoding as _};
use rades::cades::{self, Certificates, Content};
use rades::validation::{Context, FindingKind};
use rades::{Certificate, DigestAlgorithm, SignatureAlgorithm, SigningTime, jades, xades};
use sha2::Digest as _;

use crate::cades_validate::validate;
use crate::cades_validate_time_stamps::token_findings;
use crate::common;
use crate::common::cms::{children, content_info, signed_data, tlv};
use crate::common::token::Token;
use crate::jades_validate::{NOW, TIME, b64url, findings, with_headers};

const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

/// The certificate of `name`, self-signed, its `notBefore` in a `GeneralizedTime`, which rades
/// would encode as a `UTCTime`.
fn certificate_der(name: &str) -> Vec<u8> {
    let sha256_with_rsa = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00";
    let mut tbs = children(&children(&common::certificate_der(name))[0]);
    tbs[2] = sha256_with_rsa.to_vec();
    tbs[3] = tbs[5].clone();
    let mut validity = children(&tbs[4]);
    validity[0] = tlv(0x18, &[b"20", &validity[0][2..]].concat());
    tbs[4] = tlv(0x30, &validity.concat());
    let tbs = tlv(0x30, &tbs.concat());
    let value = [&[0], &common::sign_rsa_sha256_with(name, &tbs)[..]].concat();
    tlv(
        0x30,
        &[&tbs, &sha256_with_rsa[..], &tlv(0x03, &value)].concat(),
    )
}

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(TIME).unwrap()
}

fn cades_with(certificate: &Certificate) -> Vec<u8> {
    let chain = Certificates::Chain(vec![
        Certificate::from_der(&certificate_der("tsa")).unwrap(),
    ]);
    let options = cades::Options::default().certificates(chain);
    let pending =
        cades::sign(Content::Attached(b"hello"), certificate, RS256, time(), &options).unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

/// The set is in DER order, whatever that of the chain.
fn assert_embedded(signature: &[u8], der: &[u8]) {
    let embedded = children(&signed_data(signature)[3]);
    assert!(embedded.iter().any(|certificate| certificate == der));
    assert!(embedded.contains(&certificate_der("tsa")));
    assert_eq!(embedded.len(), 2);
}

#[test]
fn cades_embeds_and_validates_the_certificate_as_received() {
    let der = certificate_der("signer-rsa");
    let signature = cades_with(&Certificate::from_der(&der).unwrap());
    assert_embedded(&signature, &der);
    let report = validate(&signature, &Context::new(NOW));
    assert_eq!(crate::cades_validate::kinds(&report), []);
}

#[test]
fn a_pem_certificate_is_embedded_as_received() {
    let der = certificate_der("signer-rsa");
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        Base64::encode_string(&der)
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    );
    let signature = cades_with(&Certificate::from_pem(&pem).unwrap());
    assert_embedded(&signature, &der);
}

#[test]
fn the_certificate_in_another_encoding_is_not_the_referenced_one() {
    let der = certificate_der("signer-rsa");
    let mut fields = signed_data(&cades_with(&Certificate::from_der(&der).unwrap()));
    let mut certificate = children(&der);
    let mut tbs = children(&certificate[0]);
    tbs[4] = children(&children(&common::certificate_der("signer-rsa"))[0])[4].clone();
    certificate[0] = tlv(0x30, &tbs.concat());
    fields[3] = tlv(0xa0, &tlv(0x30, &certificate.concat()));
    let report = validate(&content_info(&fields), &Context::new(NOW));
    let kinds = crate::cades_validate::kinds(&report);
    assert_eq!(kinds, [FindingKind::NoSigningCertificateFound]);
}

#[test]
fn cades_validates_a_reference_to_the_certificate_as_received() {
    let der = certificate_der("tsa");
    let token = Token::with_certificate("bt-detached-rsa", "tsa", der);
    assert_eq!(token_findings(&token.sign()), []);
}

#[test]
fn xades_embeds_and_validates_the_certificate_as_received() {
    let der = certificate_der("signer-rsa");
    let pending = xades::sign_enveloping(
        b"hello",
        "text/plain",
        &Certificate::from_der(&der).unwrap(),
        RS256,
        time(),
        &xades::Options::default(),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let xml = String::from_utf8(pending.complete(&[value]).unwrap()).unwrap();
    assert!(xml.contains(&Base64::encode_string(&der)));
    assert!(xml.contains(&Base64::encode_string(&sha2::Sha256::digest(&der))));
    let document = xades::Document::open(xml.as_bytes()).unwrap();
    let report = document.validate(&Context::new(NOW));
    let kinds: Vec<FindingKind> = crate::xades_validate::kinds(&report.signatures()[0]);
    assert_eq!(kinds, []);
}

#[test]
fn jades_embeds_the_certificate_as_received() {
    let der = certificate_der("signer-rsa");
    let chain = certificate_der("tsa");
    let pending = jades::sign(
        jades::Payload::Attached(b"hello"),
        jades::Serialization::Compact,
        &Certificate::from_der(&der).unwrap(),
        RS256,
        time(),
        &jades::Options::default().certificate_chain([Certificate::from_der(&chain).unwrap()]),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let jws = pending.complete(&[value]).unwrap();
    let header = jws.split(|byte| *byte == b'.').next().unwrap();
    let header = base64ct::Base64UrlUnpadded::decode_vec(std::str::from_utf8(header).unwrap());
    let header = String::from_utf8(header.unwrap()).unwrap();
    assert!(header.contains(&Base64::encode_string(&der)));
    assert!(header.contains(&Base64::encode_string(&chain)));
    assert_eq!(findings(&jws), []);
}

#[test]
fn jades_validates_a_reference_to_the_certificate_as_received() {
    let der = certificate_der("signer-rsa");
    let digest = b64url(&sha2::Sha256::digest(&der));
    let x5c = Base64::encode_string(&der);
    let header = format!(r#""alg":"RS256","iat":{TIME},"x5t#S256":"{digest}","x5c":["{x5c}"]"#);
    assert_eq!(findings(&with_headers(&header, "")), []);
}
