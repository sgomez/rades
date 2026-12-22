//! Time stamps with bytes after the token, or in a malformed attribute, in each container.

use crate::cades_validate::{NOW, kinds, oid};
use crate::common;
use crate::jades_validate::{TIME, b64url, certificate_members};

use base64ct::{Base64, Encoding as _};
use common::cms::{attribute, resigned, signer_infos, tlv, with_signer_infos, with_unsigned};
use common::foreign::{Foreign, cms, whole};
use common::token::{Token, original};
use common::zip::asic_s;
use rades::asic::Container;
use rades::cades::{self, Defect};
use rades::jades::Jws;
use rades::pades::{Document, SignatureContent};
use rades::time_stamp::TimeStampToken;
use rades::validation::{Context, FileReport, Finding, FindingKind, TimeStampReport};

const SIGNATURE_TIME_STAMP: &str = "1.2.840.113549.1.9.16.2.14";
const CONTENT_TIME_STAMP: &str = "1.2.840.113549.1.9.16.2.20";
const TRAILING: [Defect; 1] = [Defect::TrailingBytes];

/// The time stamp is read and only lacks its chain.
fn assert_sound(report: &TimeStampReport) {
    let found: Vec<_> = report.findings().iter().map(Finding::kind).collect();
    assert_eq!(found, [&FindingKind::NoCertificateChainFound]);
    assert!(report.gen_time().is_some());
}

fn trailed(token: &[u8], byte: u8) -> Vec<u8> {
    [token, &[byte]].concat()
}

/// A token over `data` within the validity of every test certificate.
fn token(data: &[u8]) -> Vec<u8> {
    Token::over(data, TIME).sign()
}

fn malformed(attribute: &str) -> Defect {
    let oid = rades::ObjectIdentifier::new_unwrap(attribute);
    Defect::MalformedAttribute { oid }
}

#[test]
fn a_document_time_stamp_is_read_whatever_follows_its_token() {
    let stamp = Foreign {
        sub_filter: "ETSI.RFC3161",
        entries: "",
        byte_range: whole,
    };
    for (byte, defects) in [(0, &[][..]), (b'\n', &TRAILING), (1, &TRAILING)] {
        let pdf = stamp.build(|covered| trailed(&token(covered), byte));
        let document = Document::open(&pdf).unwrap();
        let signature = document.signature_fields()[0].signature().unwrap();
        let SignatureContent::TimeStamp(token) = signature.content() else {
            panic!("{:?}", signature.content())
        };
        assert_eq!(token.defects(), defects);
        let report = document.validate(&Context::new(NOW));
        assert_sound(&report.document_time_stamps()[0].1);
        if byte == 1 {
            common::assert_golden("pades/validate-stamp-trailing-bytes.pdf", &pdf);
        }
    }
}

#[test]
fn a_time_stamp_file_is_read_whatever_follows_its_token() {
    let content = common::read("cades/content.txt");
    let file = |bytes: &[u8]| {
        asic_s("content.txt", &content, Some(("META-INF/timestamp.tst", bytes))).bytes()
    };
    let bytes = file(&trailed(&token(&content), b'\n'));
    let container = Container::open(&bytes).unwrap();
    let token = container.signature_files()[0].time_stamp().unwrap();
    assert_eq!(token.defects(), TRAILING);
    let stamp = |container: &Container| {
        let report = container.validate(&Context::new(NOW)).unwrap();
        let FileReport::TimeStamp(stamp) = report.files()[0].report() else {
            panic!("{report:?}")
        };
        stamp.clone()
    };
    assert_sound(&stamp(&container));
    common::assert_golden("asic/s-time-stamp-trailing-bytes.asics", &bytes);

    // What is no token still has its signature checked.
    let other = file(&trailed(&cms(&content), b'\n'));
    let report = stamp(&Container::open(&other).unwrap());
    assert!(report.tsa_certificate().is_some());
}

#[test]
fn a_time_stamp_in_an_octet_string_is_read_whatever_follows_its_token() {
    let signature = common::read("cades/bb-detached-rsa-sha256.p7m");
    let value = tlv(0x04, &trailed(&original("bt-detached-rsa"), 1));
    let stamp = attribute(&oid(SIGNATURE_TIME_STAMP), &value);
    let info = with_unsigned(&signer_infos(&signature)[0], &stamp);
    let stamped = with_signer_infos(&signature, &[info]);
    let decoded = cades::decode(&stamped).unwrap();
    assert_eq!(decoded.defects(), []);
    let token = &decoded.signers()[0].signature_time_stamps()[0];
    assert_eq!(token.defects(), TRAILING);
    assert_eq!(token.as_bytes(), original("bt-detached-rsa"));
    let content = common::read("cades/content.txt");
    let report = decoded.validate(&Context::new(NOW).detached_content(&content));
    assert_sound(&report.signatures()[0].signature_time_stamps()[0]);
    let name = "cades/bt-detached-rsa-sha256-token-trailing-bytes.p7m";
    common::assert_golden(name, &stamped);
}

#[test]
fn a_time_stamp_of_a_jws_is_read_whatever_follows_its_token() {
    let container = |token: &[u8]| {
        let token = Base64::encode_string(&trailed(token, 1));
        format!(r#"{{"tstTokens":[{{"val":"{token}"}}]}}"#)
    };
    let payload = b64url(b"hello");
    let protected = b64url(
        format!(
            r#"{{"alg":"RS256","iat":{TIME},{},"adoTst":{}}}"#,
            certificate_members("signer-rsa"),
            container(&token(payload.as_bytes()))
        )
        .as_bytes(),
    );
    let value = b64url(&common::sign_rsa_sha256(format!("{protected}.{payload}").as_bytes()));
    let sig_tst = format!(r#"{{"sigTst":{}}}"#, container(&token(value.as_bytes())));
    let jws = format!(
        r#"{{"payload":"{payload}","protected":"{protected}","header":{{"etsiU":["{}"]}},"signature":"{value}"}}"#,
        b64url(sig_tst.as_bytes())
    );
    let opened = Jws::open(jws.as_bytes()).unwrap();
    let signature = &opened.signatures()[0];
    let (content, stamps) = (signature.content_time_stamps(), signature.signature_time_stamps());
    let tokens: Vec<&TimeStampToken> = content.iter().chain(&stamps).collect();
    assert_eq!(tokens.len(), 2);
    assert!(tokens.iter().all(|token| token.defects() == TRAILING));
    let report = opened.validate(&Context::new(NOW));
    let report = &report.signatures()[0];
    assert_eq!(kinds(report), []);
    assert_sound(&report.content_time_stamps()[0]);
    assert_sound(&report.signature_time_stamps()[0]);
    let name = "jades/flattened-rs256-time-stamps-trailing-bytes.json";
    common::assert_golden(name, jws.as_bytes());
}

#[test]
fn a_content_time_stamp_without_exactly_one_value_is_a_defect() {
    let signature = common::read("cades/bb-attached-rsa-sha256.p7m");
    let two = original("content").repeat(2);
    let signature = resigned(&signature, |attributes| {
        attributes.push(attribute(&oid(CONTENT_TIME_STAMP), &two));
    });
    let decoded = cades::decode(&signature).unwrap();
    assert_eq!(decoded.defects(), [malformed(CONTENT_TIME_STAMP)]);
    assert_eq!(decoded.signers()[0].content_time_stamps(), []);
    let report = decoded.validate(&Context::new(NOW));
    assert_eq!(kinds(&report.signatures()[0]), []);
}

#[test]
fn a_pdf_signature_with_a_malformed_time_stamp_attribute_is_reported() {
    let pdf = Foreign::default().build(|covered| {
        let signature = crate::pades_oddities::pades_cms(covered);
        // Without their certificates, for which the space is too small.
        let certificate = common::certificate_der("tsa");
        let two = common::substitute(&original("content"), &certificate, b"").repeat(2);
        let stamp = attribute(&oid(SIGNATURE_TIME_STAMP), &two);
        let info = with_unsigned(&signer_infos(&signature)[0], &stamp);
        with_signer_infos(&signature, &[info])
    });
    let document = Document::open(&pdf).unwrap();
    let signature = document.signature_fields()[0].signature().unwrap();
    let SignatureContent::Cms(decoded) = signature.content() else {
        panic!("{:?}", signature.content())
    };
    assert_eq!(decoded.defects(), [malformed(SIGNATURE_TIME_STAMP)]);
    let report = document.validate(&Context::new(NOW));
    assert_eq!(kinds(&report.signatures()[0].1), []);
    common::assert_golden("pades/validate-time-stamp-two-values.pdf", &pdf);
}
