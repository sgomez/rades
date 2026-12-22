//! What `pades::Document` tells of the signatures a PDF has and of the PDF itself.

use crate::common;

use common::hex;
use common::pdf::one_page;
use rades::SigningTime;
use rades::cades;
use rades::pades::{CertificationLevel, Document, SignatureContent};

/// A PDF with one signature field whose dictionary has `entries` and these `/Contents`.
fn signed(entries: &str, contents: &[u8]) -> Vec<u8> {
    one_page(
        "/AcroForm 4 0 R",
        &[
            (4, "<< /Fields [5 0 R] >>"),
            (5, "<< /FT /Sig /T (First) /V 6 0 R >>"),
            (
                6,
                &format!(
                    "<< {entries} /ByteRange [0 20 30 10] /Contents <{}> >>",
                    hex(contents)
                ),
            ),
        ],
    )
    .build()
}

fn padded(signature: &[u8]) -> Vec<u8> {
    [signature, &[0; 40]].concat()
}

fn content_of(bytes: &[u8]) -> SignatureContent {
    let document = Document::open(bytes).unwrap();
    document.signature_fields()[0]
        .signature()
        .unwrap()
        .content()
        .clone()
}

#[test]
fn the_cms_of_each_cms_sub_filter_is_decoded() {
    let der = common::read("cades/bt-detached-rsa-sha256.p7m");
    for sub_filter in [
        "ETSI.CAdES.detached",
        "adbe.pkcs7.detached",
        "adbe.pkcs7.sha1",
    ] {
        let bytes = signed(&format!("/SubFilter /{sub_filter}"), &padded(&der));

        let SignatureContent::Cms(decoded) = content_of(&bytes) else {
            panic!("{sub_filter} is not decoded");
        };

        assert_eq!(decoded, cades::decode(&der).unwrap(), "{sub_filter}");
        let [signer] = decoded.signers() else {
            panic!("one signer expected");
        };
        assert_eq!(
            signer.certificate(),
            Some(&common::certificate("signer-rsa"))
        );
        assert_eq!(signer.signature_time_stamps().len(), 1);
    }
}

#[test]
fn a_token_is_decoded_whatever_the_type_says() {
    let token = common::tsa::token("content", &common::time_stamp_request("content"));
    for entries in [
        "/Type /DocTimeStamp /SubFilter /ETSI.RFC3161",
        "/Type /Sig /SubFilter /ETSI.RFC3161",
        "/SubFilter /ETSI.RFC3161",
    ] {
        let bytes = signed(entries, &padded(token.as_bytes()));

        assert_eq!(
            content_of(&bytes),
            SignatureContent::TimeStamp(Box::new(token.clone())),
            "{entries}"
        );
    }
}

#[test]
fn only_the_cades_sub_filter_can_be_baseline() {
    let der = common::read("cades/bt-detached-rsa-sha256.p7m");
    for (sub_filter, baseline) in [
        ("ETSI.CAdES.detached", true),
        ("adbe.pkcs7.detached", false),
        ("adbe.pkcs7.sha1", false),
        ("ETSI.RFC3161", false),
    ] {
        let bytes = signed(&format!("/SubFilter /{sub_filter}"), &der);
        let document = Document::open(&bytes).unwrap();
        let signature = document.signature_fields()[0].signature().unwrap();
        assert_eq!(signature.is_pades_baseline(), baseline, "{sub_filter}");
    }
}

#[test]
fn ber_is_read_with_and_without_padding() {
    let ber = common::read("pki/cades-bb-ber.p7m");
    let expected = cades::decode(&ber).unwrap();
    for contents in [ber.clone(), padded(&ber)] {
        let bytes = signed("/SubFilter /ETSI.CAdES.detached", &contents);
        assert_eq!(content_of(&bytes), SignatureContent::Cms(expected.clone()));
    }
}

#[test]
fn the_attributes_rades_never_writes_are_read() {
    let der = common::read("pki/cades-bb.p7m");
    let bytes = signed("/SubFilter /adbe.pkcs7.detached", &padded(&der));
    let SignatureContent::Cms(decoded) = content_of(&bytes) else {
        panic!("not decoded");
    };
    assert!(decoded.signers()[0].signing_time().is_some());
}

#[test]
fn what_cannot_be_decoded_comes_back_raw_with_the_reason() {
    let der = common::read("pki/cades-bb.p7m");
    let cases = [
        (
            "/SubFilter /PBAD.PAdES",
            vec![0xde, 0xad],
            "/SubFilter /PBAD.PAdES",
        ),
        ("", vec![0xde, 0xad], "no /SubFilter"),
        (
            "/SubFilter /ETSI.CAdES.detached",
            vec![0x30, 3, 2, 1, 1],
            "OBJECT IDENTIFIER",
        ),
        ("/SubFilter /ETSI.RFC3161", der.clone(), "token"),
        (
            "/SubFilter /ETSI.RFC3161",
            [der, vec![1]].concat(),
            "padding",
        ),
    ];
    for (entries, contents, reason) in cases {
        let bytes = signed(entries, &contents);
        let SignatureContent::Raw { reason: actual } = content_of(&bytes) else {
            panic!("{entries} is not raw");
        };
        assert!(actual.contains(reason), "{actual:?} lacks {reason:?}");
        let document = Document::open(&bytes).unwrap();
        let raw = document.signature_fields()[0]
            .signature()
            .unwrap()
            .contents();
        assert_eq!(raw, contents);
    }
}

#[test]
fn a_cms_without_a_sub_filter_is_decoded_with_a_defect() {
    let bytes = signed("", &common::read("pki/cades-bb.p7m"));
    let SignatureContent::Cms(cms) = content_of(&bytes) else {
        panic!("not decoded");
    };
    assert_eq!(cms.defects(), [rades::cades::Defect::UnknownSubFilter]);
}

#[test]
fn a_contents_of_zeros_is_an_unfilled_signature() {
    for contents in [vec![0; 64], vec![]] {
        let bytes = signed("/SubFilter /ETSI.CAdES.detached", &contents);
        assert_eq!(content_of(&bytes), SignatureContent::Unfilled);
    }
}

#[test]
fn the_texts_and_the_time_of_the_dictionary_are_told() {
    let bytes = signed(
        "/SubFilter /ETSI.CAdES.detached /Reason (Approved) /Location (Seville) \
         /ContactInfo (me@example.com) /Name (Jane Doe) /M (D:20260102030405+01'00')",
        &[],
    );
    let document = Document::open(&bytes).unwrap();
    let signature = document.signature_fields()[0].signature().unwrap();
    assert_eq!(signature.reason(), Some("Approved"));
    assert_eq!(signature.location(), Some("Seville"));
    assert_eq!(signature.contact_info(), Some("me@example.com"));
    assert_eq!(signature.name(), Some("Jane Doe"));
    let time = SigningTime::from_unix_seconds(1_767_319_445).unwrap();
    assert_eq!(signature.signing_time(), Some(time));
}

#[test]
fn a_missing_text_and_a_date_of_any_precision_are_told() {
    let cases = [
        ("D:2026", Some(1_767_225_600)),
        ("D:20260101000000Z", Some(1_767_225_600)),
        ("2026010100", Some(1_767_225_600)),
        ("D:20260304123000+01'00", Some(1_772_623_800)),
        ("D:20260304103000-01'00'", Some(1_772_623_800)),
        ("D:20260304180000+05'30'", Some(1_772_627_400)),
        ("D:20261301", None),
        ("yesterday", None),
    ];
    for (date, expected) in cases {
        let bytes = signed(&format!("/M ({date})"), &[]);
        let document = Document::open(&bytes).unwrap();
        let signature = document.signature_fields()[0].signature().unwrap();
        assert_eq!(signature.reason(), None);
        let expected = expected.map(|seconds| SigningTime::from_unix_seconds(seconds).unwrap());
        assert_eq!(signature.signing_time(), expected, "{date}");
    }
}

fn certified(perms: &str, reference: &str) -> Vec<u8> {
    one_page(
        &format!("/AcroForm 4 0 R {perms}"),
        &[
            (4, "<< /Fields [5 0 R] >>"),
            (5, "<< /FT /Sig /T (First) /V 6 0 R >>"),
            (6, &format!("<< /Type /Sig {reference} >>")),
            (7, "<< /Type /Sig /Reference [8 0 R] >>"),
            (
                8,
                "<< /TransformMethod /DocMDP /TransformParams << /P 1 >> >>",
            ),
            (
                9,
                "<< /TransformMethod /FieldMDP /TransformParams << /Action /All >> >>",
            ),
        ],
    )
    .build()
}

fn level(bytes: &[u8]) -> Option<CertificationLevel> {
    let document = Document::open(bytes).unwrap();
    document.certification()
}

#[test]
fn the_certification_is_found_in_perms_and_in_the_references() {
    let docmdp = |p: &str| {
        format!("/Reference [<< /TransformMethod /DocMDP /TransformParams << /P {p} >> >>]")
    };
    assert_eq!(level(&certified("", "")), None);
    assert_eq!(
        level(&certified("/Perms << /DocMDP 7 0 R >>", "")),
        Some(CertificationLevel::NoChanges)
    );
    assert_eq!(
        level(&certified("/Perms << /DocMDP 6 0 R >>", &docmdp("2"))),
        Some(CertificationLevel::FormFilling)
    );
    assert_eq!(
        level(&certified("", &docmdp("2"))),
        Some(CertificationLevel::FormFilling)
    );
    assert_eq!(
        level(&certified("", &docmdp("3"))),
        Some(CertificationLevel::Annotations)
    );
    assert_eq!(
        level(&certified("", &docmdp("7"))),
        Some(CertificationLevel::Unknown(7))
    );
    assert_eq!(
        level(&certified(
            "",
            "/Reference [<< /TransformMethod /DocMDP >>]"
        )),
        Some(CertificationLevel::FormFilling)
    );
    assert_eq!(
        level(&certified("/Perms << /DocMDP 7 0 R >>", &docmdp("3"))),
        Some(CertificationLevel::NoChanges)
    );
    assert_eq!(
        level(&certified("/Perms << /UR3 7 0 R >>", "/Reference [9 0 R]")),
        None
    );
}

#[test]
fn the_xfa_form_and_the_validation_data_are_told() {
    let cases = [
        ("", false, false),
        ("/AcroForm << /XFA [(a) 4 0 R] >>", true, false),
        ("/AcroForm << /XFA null >>", false, false),
        ("/DSS << >>", false, true),
        ("/AcroForm << /XFA 4 0 R >> /DSS 4 0 R", true, true),
    ];
    for (catalog, xfa, dss) in cases {
        let bytes = one_page(catalog, &[(4, "<< >>")]).build();
        let document = Document::open(&bytes).unwrap();
        assert_eq!(document.has_xfa(), xfa, "{catalog}");
        assert_eq!(document.has_validation_data(), dss, "{catalog}");
    }
}
