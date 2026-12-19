//! Enveloping XAdES B-B through the public API: the two phases, the properties and the refusals.

use crate::common;

use rades::xades::{self, Canonicalization, Options};
use rades::{DataToSign, DigestAlgorithm, Error, SignatureAlgorithm, SignatureValue, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(SIGNING_TIME).unwrap()
}

fn value(signer: &str, data: &DataToSign) -> SignatureValue {
    match data.algorithm() {
        SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1(signer, data),
        SignatureAlgorithm::RsaPss(_) => common::sign_rsa_pss(signer, data),
        _ => common::sign_ecdsa(signer, data),
    }
}

fn sign_with(
    content: &[u8],
    signer: &str,
    algorithm: SignatureAlgorithm,
    options: &Options,
) -> (Vec<u8>, DataToSign) {
    let pending = xades::sign_enveloping(
        content,
        "text/plain",
        &common::certificate(signer),
        algorithm,
        time(),
        options,
    )
    .unwrap();
    let data = pending.data_to_sign()[0].clone();
    let value = value(signer, &data);
    (pending.complete(&[value]).unwrap(), data)
}

fn sign(content: &[u8]) -> String {
    let (xml, _) = sign_with(content, "signer-rsa", RSA_SHA256, &Options::default());
    String::from_utf8(xml).unwrap()
}

/// The text between `start` and the next `end`, both left out.
fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let from = text.find(start).unwrap_or_else(|| panic!("no {start}")) + start.len();
    let to = from + text[from..].find(end).unwrap();
    &text[from..to]
}

fn base64_decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0;
    for byte in text
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
    {
        let index = ALPHABET.iter().position(|&a| a == byte).unwrap();
        buffer = (buffer << 6) | u32::try_from(index).unwrap();
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).unwrap());
        }
    }
    out
}

fn sha(digest: DigestAlgorithm, bytes: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    match digest {
        DigestAlgorithm::Sha256 => sha2::Sha256::digest(bytes).to_vec(),
        DigestAlgorithm::Sha384 => sha2::Sha384::digest(bytes).to_vec(),
        _ => sha2::Sha512::digest(bytes).to_vec(),
    }
}

#[test]
fn the_content_is_enveloped_in_base64_and_its_reference_digests_it() {
    let xml = sign(b"hello");
    let id = between(
        &xml,
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"",
        "\"",
    );
    assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ds:Signature"));
    assert!(xml.ends_with(&format!(
        "<ds:Object Id=\"o-{id}\">aGVsbG8=</ds:Object></ds:Signature>"
    )));
    let reference = between(
        &xml,
        &format!("<ds:Reference Id=\"r-{id}-1\""),
        "</ds:Reference>",
    );
    assert!(reference.starts_with(&format!(
        " Type=\"http://www.w3.org/2000/09/xmldsig#Object\" URI=\"#o-{id}\"><ds:Transforms>\
         <ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"></ds:Transform>\
         </ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\">"
    )));
    let digest = base64_decode(between(reference, "<ds:DigestValue>", "<"));
    assert_eq!(digest, sha(DigestAlgorithm::Sha256, b"hello"));
}

#[test]
fn any_bytes_are_enveloped() {
    let content: Vec<u8> = (0..=255).collect();
    let xml = sign(&content);
    let object = between(&xml, "<ds:Object Id=\"o-", "</ds:Object>");
    assert_eq!(
        base64_decode(&object[object.find('>').unwrap() + 1..]),
        content
    );
}

#[test]
fn the_data_to_sign_is_the_canonical_signed_info_in_each_canonicalization() {
    for (c14n, uri) in [
        (
            Canonicalization::Exclusive,
            "http://www.w3.org/2001/10/xml-exc-c14n#",
        ),
        (
            Canonicalization::Inclusive10,
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
        ),
        (
            Canonicalization::Inclusive11,
            "http://www.w3.org/2006/12/xml-c14n11",
        ),
    ] {
        let options = Options::default().signature_canonicalization(c14n);
        let (xml, data) = sign_with(b"hello", "signer-rsa", RSA_SHA256, &options);
        let xml = String::from_utf8(xml).unwrap();
        let signed_info = between(&xml, "<ds:SignedInfo>", "</ds:SignedInfo>");
        let expected = format!("<ds:SignedInfo xmlns:ds=\"{DS}\">{signed_info}</ds:SignedInfo>");
        assert_eq!(String::from_utf8(data.bytes().to_vec()).unwrap(), expected);
        assert!(signed_info.starts_with(&format!(
            "<ds:CanonicalizationMethod Algorithm=\"{uri}\"></ds:CanonicalizationMethod>"
        )));
    }
}

#[test]
fn the_signed_properties_reference_names_its_type_and_its_canonicalization_last() {
    let options = Options::default().signature_canonicalization(Canonicalization::Inclusive11);
    let (xml, _) = sign_with(b"hello", "signer-rsa", RSA_SHA256, &options);
    let xml = String::from_utf8(xml).unwrap();
    let id = between(
        &xml,
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"",
        "\"",
    );
    let signed_info = between(&xml, "<ds:SignedInfo>", "</ds:SignedInfo>");
    let last = &signed_info[signed_info.rfind("<ds:Reference").unwrap()..];
    assert!(last.starts_with(&format!(
        "<ds:Reference Type=\"http://uri.etsi.org/01903#SignedProperties\" URI=\"#xades-{id}\">\
         <ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2006/12/xml-c14n11\">\
         </ds:Transform></ds:Transforms>"
    )));
    assert_eq!(signed_info.matches("<ds:Reference ").count(), 2);
}

#[test]
fn signed_properties_carry_the_signing_time_the_certificate_digest_and_the_mime_type() {
    let xml = sign(b"hello");
    let id = between(
        &xml,
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"",
        "\"",
    );
    let qualifying = between(
        &xml,
        "<ds:Object><xades:QualifyingProperties",
        "</ds:Object>",
    );
    assert!(qualifying.starts_with(&format!(
        " xmlns:xades=\"http://uri.etsi.org/01903/v1.3.2#\" Target=\"#{id}\">\
         <xades:SignedProperties Id=\"xades-{id}\"><xades:SignedSignatureProperties>\
         <xades:SigningTime>2026-10-21T12:00:00Z</xades:SigningTime><xades:SigningCertificateV2>\
         <xades:Cert><xades:CertDigest><ds:DigestMethod \
         Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod><ds:DigestValue>"
    )));
    let certificate_digest = base64_decode(between(qualifying, "<ds:DigestValue>", "<"));
    assert_eq!(
        certificate_digest,
        sha(
            DigestAlgorithm::Sha256,
            &common::certificate_der("signer-rsa")
        )
    );
    assert!(!qualifying.contains("IssuerSerial"));
    assert!(qualifying.ends_with(&format!(
        "</xades:SignedSignatureProperties><xades:SignedDataObjectProperties>\
         <xades:DataObjectFormat ObjectReference=\"#r-{id}-1\"><xades:MimeType>text/plain\
         </xades:MimeType></xades:DataObjectFormat></xades:SignedDataObjectProperties>\
         </xades:SignedProperties></xades:QualifyingProperties>"
    )));
}

#[test]
fn key_info_carries_the_signer_certificate() {
    let xml = sign(b"hello");
    let key_info = between(&xml, "<ds:KeyInfo>", "</ds:KeyInfo>");
    let certificate = between(
        key_info,
        "<ds:X509Data><ds:X509Certificate>",
        "</ds:X509Certificate></ds:X509Data>",
    );
    assert_eq!(
        base64_decode(certificate),
        common::certificate_der("signer-rsa")
    );
}

#[test]
fn the_signature_value_verifies_over_the_data_to_sign() {
    use rsa::pkcs8::DecodePublicKey;
    let (xml, data) = sign_with(b"hello", "signer-rsa", RSA_SHA256, &Options::default());
    let xml = String::from_utf8(xml).unwrap();
    let value = base64_decode(
        between(&xml, "\">", "</ds:SignatureValue>")
            .rsplit('>')
            .next()
            .unwrap(),
    );
    let key =
        rsa::RsaPublicKey::from_public_key_der(&common::certificate_spki("signer-rsa")).unwrap();
    key.verify(
        rsa::Pkcs1v15Sign::new_unprefixed(),
        &data.digest_info().unwrap(),
        &value,
    )
    .unwrap();
}

#[test]
fn the_same_inputs_give_the_same_bytes_and_other_content_other_ids() {
    let first = sign(b"hello");
    assert_eq!(first, sign(b"hello"));
    let other = sign(b"bye");
    let id = |xml: &str| between(xml, "Id=\"", "\"").to_owned();
    assert_ne!(id(&first), id(&other));
}

#[test]
fn each_algorithm_writes_its_uris() {
    let more = "http://www.w3.org/2001/04/xmldsig-more#";
    let cases = [
        (
            SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
            "signer-rsa",
            format!("{more}rsa-sha256"),
        ),
        (
            SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha384),
            "signer-rsa",
            format!("{more}rsa-sha384"),
        ),
        (
            SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha512),
            "signer-rsa",
            format!("{more}rsa-sha512"),
        ),
        (
            SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha256),
            "signer-rsa",
            "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1".to_owned(),
        ),
        (
            SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha384),
            "signer-rsa",
            "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1".to_owned(),
        ),
        (
            SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha512),
            "signer-rsa",
            "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1".to_owned(),
        ),
        (
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            "signer-ecdsa",
            format!("{more}ecdsa-sha256"),
        ),
        (
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
            "signer-ecdsa-p384",
            format!("{more}ecdsa-sha384"),
        ),
        (
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha512),
            "signer-ecdsa-p521",
            format!("{more}ecdsa-sha512"),
        ),
    ];
    for (algorithm, signer, uri) in cases {
        let digest = algorithm.digest_algorithm().unwrap();
        let digest_uri = match digest {
            DigestAlgorithm::Sha256 => "http://www.w3.org/2001/04/xmlenc#sha256",
            DigestAlgorithm::Sha384 => "http://www.w3.org/2001/04/xmldsig-more#sha384",
            _ => "http://www.w3.org/2001/04/xmlenc#sha512",
        };
        let (xml, _) = sign_with(b"hello", signer, algorithm, &Options::default());
        let xml = String::from_utf8(xml).unwrap();
        assert!(
            xml.contains(&format!("<ds:SignatureMethod Algorithm=\"{uri}\">")),
            "{algorithm}"
        );
        assert_eq!(
            xml.matches(&format!("<ds:DigestMethod Algorithm=\"{digest_uri}\">"))
                .count(),
            3,
            "{algorithm}"
        );
        let reference = between(&xml, "<ds:Reference Id=\"", "</ds:Reference>");
        let digest_value = base64_decode(between(reference, "<ds:DigestValue>", "<"));
        assert_eq!(digest_value, sha(digest, b"hello"), "{algorithm}");
    }
}

#[test]
fn an_ecdsa_value_is_written_as_r_and_s_at_the_width_of_the_curve_order() {
    for (signer, algorithm, width) in [
        (
            "signer-ecdsa",
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            64,
        ),
        (
            "signer-ecdsa-p384",
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
            96,
        ),
        (
            "signer-ecdsa-p521",
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha512),
            132,
        ),
    ] {
        let pending = xades::sign_enveloping(
            b"hello",
            "text/plain",
            &common::certificate(signer),
            algorithm,
            time(),
            &Options::default(),
        )
        .unwrap();
        let der = common::sign_ecdsa_der(signer, &pending.data_to_sign()[0]);
        let raw = match width {
            64 => p256::ecdsa::Signature::from_der(&der)
                .unwrap()
                .to_bytes()
                .to_vec(),
            96 => p384::ecdsa::Signature::from_der(&der)
                .unwrap()
                .to_bytes()
                .to_vec(),
            _ => p521::ecdsa::Signature::from_der(&der)
                .unwrap()
                .to_bytes()
                .to_vec(),
        };
        let xml =
            String::from_utf8(pending.complete(&[SignatureValue::new(der)]).unwrap()).unwrap();
        let value = base64_decode(
            between(&xml, "</ds:SignedInfo><ds:SignatureValue Id=\"", "</")
                .split('>')
                .nth(1)
                .unwrap(),
        );
        assert_eq!(value.len(), width);
        assert_eq!(value, raw);
    }
}

#[test]
fn rsa_pkcs1_with_sha3_is_refused_before_any_data_to_sign() {
    for digest in [
        DigestAlgorithm::Sha3_256,
        DigestAlgorithm::Sha3_384,
        DigestAlgorithm::Sha3_512,
    ] {
        let algorithm = SignatureAlgorithm::RsaPkcs1v15(digest);
        let error = xades::sign_enveloping(
            b"hello",
            "text/plain",
            &common::certificate("signer-rsa"),
            algorithm,
            time(),
            &Options::default(),
        )
        .unwrap_err();
        assert_eq!(error, Error::NoXmlSignatureMethod { algorithm });
    }
}

#[test]
fn an_algorithm_that_does_not_fit_the_key_is_refused() {
    let error = xades::sign_enveloping(
        b"hello",
        "text/plain",
        &common::certificate("signer-ecdsa"),
        RSA_SHA256,
        time(),
        &Options::default(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::AlgorithmMismatch { .. }), "{error}");
}

#[test]
fn an_empty_mime_type_is_refused() {
    let error = xades::sign_enveloping(
        b"hello",
        " ",
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        &Options::default(),
    )
    .unwrap_err();
    assert_eq!(error, Error::EmptyText { field: "mime type" });
}

#[test]
fn the_mime_type_is_escaped() {
    let pending = xades::sign_enveloping(
        b"hello",
        "text/plain; a=\"<&>\"",
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        &Options::default(),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let xml = String::from_utf8(pending.complete(&[value]).unwrap()).unwrap();
    assert!(xml.contains("<xades:MimeType>text/plain; a=\"&lt;&amp;&gt;\"</xades:MimeType>"));
}

#[test]
fn signature_values_of_the_wrong_shape_are_refused() {
    let pending = |signer: &str, algorithm| {
        xades::sign_enveloping(
            b"hello",
            "text/plain",
            &common::certificate(signer),
            algorithm,
            time(),
            &Options::default(),
        )
        .unwrap()
    };
    let rsa = pending("signer-rsa", RSA_SHA256);
    assert_eq!(
        rsa.clone().complete(&[]).unwrap_err(),
        Error::SignatureValueCount {
            expected: 1,
            actual: 0
        }
    );
    assert_eq!(
        rsa.complete(&[SignatureValue::new(vec![1; 10])])
            .unwrap_err(),
        Error::SignatureValueLength {
            expected: 384,
            actual: 10
        }
    );
    let ecdsa = pending(
        "signer-ecdsa",
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
    );
    let error = ecdsa
        .complete(&[SignatureValue::new(vec![1; 64])])
        .unwrap_err();
    assert!(matches!(error, Error::InvalidEcdsaSignature(_)), "{error}");
}

#[test]
fn the_signed_properties_reference_digests_their_exclusive_canonical_form() {
    let xml = sign(b"hello");
    let properties = between(
        &xml,
        "<xades:SignedProperties ",
        "</xades:SignedProperties>",
    );
    let xades = "http://uri.etsi.org/01903/v1.3.2#";
    let canonical = format!(
        "<xades:SignedProperties xmlns:xades=\"{xades}\" {}</xades:SignedProperties>",
        properties
            .replace(
                "<ds:DigestMethod ",
                &format!("<ds:DigestMethod xmlns:ds=\"{DS}\" ")
            )
            .replace(
                "<ds:DigestValue>",
                &format!("<ds:DigestValue xmlns:ds=\"{DS}\">")
            )
    );
    let reference = between(&xml, "#SignedProperties\"", "</ds:Reference>");
    let digest = base64_decode(between(reference, "<ds:DigestValue>", "<"));
    assert_eq!(digest, sha(DigestAlgorithm::Sha256, canonical.as_bytes()));
}

#[test]
fn a_canonicalization_with_comments_is_refused_before_any_data_to_sign() {
    for c14n in [
        Canonicalization::Inclusive10WithComments,
        Canonicalization::Inclusive11WithComments,
        Canonicalization::ExclusiveWithComments,
    ] {
        let error = xades::sign_enveloping(
            b"hello",
            "text/plain",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            &Options::default().signature_canonicalization(c14n),
        )
        .unwrap_err();
        assert_eq!(error, Error::CanonicalizationWithComments);
    }
}

#[test]
fn reading_the_signature_returns_what_was_signed() {
    let algorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384);
    let options = Options::default().signature_canonicalization(Canonicalization::Inclusive11);
    let (xml, _) = sign_with(b"hello", "signer-ecdsa-p384", algorithm, &options);
    let document = xades::Document::open(&xml).unwrap();
    let [signature] = document.signatures() else {
        panic!("one signature expected");
    };
    assert_eq!(signature.generation(), xades::Generation::Xades132);
    assert_eq!(signature.signature_algorithm(), Some(algorithm));
    assert_eq!(
        signature.canonicalization(),
        Some(Canonicalization::Inclusive11)
    );
    assert_eq!(signature.signature_value().map(<[u8]>::len), Some(96));
    assert_eq!(signature.signing_time(), Some(time()));
    assert_eq!(
        signature.certificate(),
        Some(&common::certificate("signer-ecdsa-p384"))
    );
    let [content, properties] = signature.references() else {
        panic!("two references expected");
    };
    assert_eq!(content.transforms(), [xades::Transform::Base64]);
    assert_eq!(
        content.digest_value(),
        Some(sha(DigestAlgorithm::Sha384, b"hello").as_slice())
    );
    assert_eq!(
        properties.reference_type(),
        Some("http://uri.etsi.org/01903#SignedProperties")
    );
    assert_eq!(document.uncovered_elements(), []);
}
