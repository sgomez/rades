//! What `Document::validate` finds of the signatures and document time stamps of a PDF.

use crate::cades_validate::{NOW, kinds, oid, with_field};
use crate::common;

use std::ops::Range;

use common::cms::{children, content_info, resigned, signed_data, tlv};
use common::foreign::{Foreign, cms, foreign, whole};
use common::legacy::{Hash, Scheme, resign};
use common::pades::SIGNING_TIME;
use common::pdf::{one_page, replace};
use common::token::{IMPRINT, Token};
use rades::cades::{self, Content, Options};
use rades::pades::{Change, Document};
use rades::validation::{
    ChangeRule, Context, DocumentReport, Finding, FindingKind, FormatFault, Material, ReadAlgorithm,
    SignatureReport, SignedObject, TimeStampReport,
};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

const SIGNING_TIME_ATTRIBUTE: &str = "1.2.840.113549.1.9.5";
const SIGNATURE_VALUE: usize = 5;

fn validate(pdf: &[u8]) -> DocumentReport {
    Document::open(pdf).unwrap().validate(&Context::new(NOW))
}

/// The report of the only signature, in the field `Foreign`.
fn signature(pdf: &[u8]) -> SignatureReport {
    let report = validate(pdf);
    assert_eq!(report.document_time_stamps(), []);
    let [(name, signature)] = report.signatures() else {
        panic!("one signature expected")
    };
    assert_eq!(name, "Foreign");
    signature.clone()
}

fn stamp(pdf: &[u8]) -> TimeStampReport {
    let report = validate(pdf);
    assert_eq!(report.signatures(), []);
    let [(name, stamp)] = report.document_time_stamps() else {
        panic!("one document time stamp expected")
    };
    assert_eq!(name, "Foreign");
    stamp.clone()
}

/// The findings of a time stamp, but the chain that is never found.
fn stamp_kinds(pdf: &[u8]) -> Vec<FindingKind> {
    let stamp = stamp(pdf);
    let kinds = stamp.findings().iter().map(Finding::kind).cloned();
    kinds
        .filter(|kind| *kind != FindingKind::NoCertificateChainFound)
        .collect()
}

fn format(fault: FormatFault) -> FindingKind {
    FindingKind::FormatFailure { fault }
}

const HASH_FAILURE: FindingKind = FindingKind::HashFailure {
    object: SignedObject::Content,
};
const NO_CONTENT: FindingKind = FindingKind::SignedDataNotFound {
    object: SignedObject::Content,
};

/// The CMS of [`cms`] without `signing-time`, as EN 319 142-1 asks.
fn pades_cms(covered: &[u8]) -> Vec<u8> {
    resigned(&cms(covered), |attributes| {
        attributes.retain(|a| children(a)[0] != oid(SIGNING_TIME_ATTRIBUTE));
    })
}

fn golden(name: &str, pdf: &[u8]) {
    common::assert_golden(&format!("pades/validate-{name}.pdf"), pdf);
}

/// A token of the test TSA over `covered`.
fn token(covered: &[u8]) -> Vec<u8> {
    let mut token = Token::of("content", "tsa");
    let mut imprint = children(&token.info[IMPRINT]);
    imprint[1] = tlv(0x04, &Hash::Sha256.digest(covered));
    token.info[IMPRINT] = tlv(0x30, &imprint.concat());
    token.sign()
}

const STAMP: Foreign<'_> = Foreign {
    sub_filter: "ETSI.RFC3161",
    entries: "",
    byte_range: whole,
};

#[test]
fn each_signature_and_document_time_stamp_is_reported_by_its_field() {
    let report = validate(&common::read("pades/bt-doc-between.pdf"));
    let names: Vec<_> = report.signatures().iter().map(|(name, _)| name).collect();
    assert_eq!(names, ["Signature1", "Signature3"]);
    for (name, signature) in report.signatures() {
        assert_eq!(kinds(signature), [], "{name}");
    }
    let [(name, stamp)] = report.document_time_stamps() else {
        panic!("one document time stamp expected")
    };
    assert_eq!(name, "Signature2");
    assert_eq!(stamp.tsa_certificate(), Some(&common::certificate("tsa")));
    let chain: Vec<_> = stamp.findings().iter().map(Finding::kind).collect();
    assert_eq!(chain, [&FindingKind::NoCertificateChainFound]);
}

#[test]
fn an_encrypted_pdf_is_validated_once_opened_with_its_password() {
    for (file, expected) in [
        ("bb-encrypted-aes-256-streams", vec![]),
        ("bb-encrypted-aes-256-tampered-reason", vec![HASH_FAILURE]),
    ] {
        let pdf = common::read(&format!("pades/{file}.pdf"));
        let document = Document::open_with_password(&pdf, "owner").unwrap();
        let report = document.validate(&Context::new(NOW));
        assert_eq!(kinds(&report.signatures()[0].1), expected, "{file}");
    }
}

#[test]
fn the_detached_content_of_the_context_is_ignored() {
    let pdf = common::read("pades/bb-rsa-sha256.pdf");
    let context = Context::new(NOW).detached_content(b"other");
    let report = Document::open(&pdf).unwrap().validate(&context);
    assert_eq!(kinds(&report.signatures()[0].1), []);
}

#[test]
fn content_inside_the_cms_does_not_stand_for_the_pdf() {
    let pdf = Foreign::default().build(|_| common::read("pki/cades-bb.p7m"));
    assert_eq!(kinds(&signature(&pdf)), [HASH_FAILURE]);
}

#[test]
fn the_date_of_the_dictionary_is_the_claimed_time_only_without_signing_time() {
    let other_date = Foreign {
        entries: "/M (D:20261022120000Z)",
        ..Foreign::default()
    };
    let claimed = |pdf: &[u8]| {
        let document = Document::open(pdf).unwrap();
        let field = document.signature_fields()[0].signature().unwrap();
        let summary = field.summary().unwrap();
        let report = signature(pdf);
        assert_eq!(report.summary(), &summary);
        assert_eq!(kinds(&report), []);
        summary.claimed_signing_time().unwrap().as_secs()
    };
    assert_eq!(claimed(&other_date.build(cms)), SIGNING_TIME);
    let day = 24 * 60 * 60;
    assert_eq!(claimed(&other_date.build(pades_cms)), SIGNING_TIME + day);

    let without = Foreign {
        entries: "",
        ..Foreign::default()
    };
    let without = without.build(pades_cms);
    assert_eq!(kinds(&signature(&without)), [FindingKind::NoClaimedSigningTime]);
    golden("no-claimed-time", &without);
}

/// Every fault of a `/ByteRange` with its name, and whether the bytes it covers can be checked.
type Fault = (&'static str, bool, fn(Range<usize>, usize) -> Vec<usize>);

const BYTE_RANGE_FAULTS: [Fault; 9] = [
    ("missing-length", false, |c, _| vec![0, c.start, c.end]),
    ("one-range", true, |c, _| vec![0, c.start]),
    ("past-end", false, |c, len| {
        vec![0, c.start, c.end, len - c.end + 1]
    }),
    ("overlap", false, |c, len| {
        vec![0, c.start, c.start - 1, len - c.start + 1]
    }),
    ("no-start", true, |c, len| {
        vec![1, c.start - 1, c.end, len - c.end]
    }),
    ("wide-gap-before", true, |c, len| {
        vec![0, c.start - 1, c.end, len - c.end]
    }),
    ("wide-gap-after", true, |c, len| {
        vec![0, c.start, c.end + 1, len - c.end - 1]
    }),
    ("narrow-gap", true, |c, len| {
        vec![0, c.start + 1, c.end, len - c.end]
    }),
    ("no-end", true, |c, len| {
        vec![0, c.start, c.end, len - c.end - 7]
    }),
];

#[test]
fn a_byte_range_that_does_not_cover_all_but_the_contents_is_a_format_failure() {
    for (name, checked, byte_range) in BYTE_RANGE_FAULTS {
        let case = Foreign {
            byte_range,
            ..Foreign::default()
        };
        let pdf = case.build(pades_cms);
        let mut expected = vec![format(FormatFault::InvalidByteRange)];
        expected.extend((!checked).then_some(NO_CONTENT));
        assert_eq!(kinds(&signature(&pdf)), expected, "{name}");
        golden(&format!("byte-range-{name}"), &pdf);

        let pdf = Foreign { byte_range, ..STAMP }.build(token);
        assert_eq!(stamp_kinds(&pdf), expected, "{name}");
        if name == "wide-gap-before" {
            golden("stamp-byte-range", &pdf);
        }
    }
}

#[test]
fn a_byte_range_that_ends_with_the_line_of_its_revision_is_whole() {
    let line_break_left_out = Foreign {
        byte_range: |c, len| vec![0, c.start, c.end, len - c.end - 1],
        ..Foreign::default()
    };
    assert_eq!(kinds(&signature(&line_break_left_out.build(pades_cms))), []);
}

#[test]
fn a_dictionary_outside_what_it_covers_is_a_format_failure() {
    let signed = foreign("ETSI.CAdES.detached", &common::foreign::Contents::Cms);
    let text = String::from_utf8_lossy(&signed);
    let at = text.find("5 0 obj\n").unwrap();
    // The bytes above 127 of the header count as three in the text.
    let dictionary = &text[at + 8..at + text[at..].find("\nendobj").unwrap()];
    let copied = dictionary.replace("(D:20261021120000Z)", "(D:20201021120000Z)");
    let section = common::pades::last(&signed, b"\nxref\n") + 1;
    let object = signed.len();
    let table = object + "5 0 obj\n\nendobj\n".len() + copied.len();
    let update = format!(
        "5 0 obj\n{copied}\nendobj\nxref\n5 1\n{object:010} 00000 n \ntrailer\n\
         << /Size 7 /Root 1 0 R /Prev {section} >>\nstartxref\n{table}\n%%EOF\n"
    );
    let forged = [&signed[..], update.as_bytes()].concat();
    let path = ["AcroForm", "Fields", "0", "V", "M"].map(str::to_owned);
    let expected = [
        format(FormatFault::InvalidByteRange),
        FindingKind::ChangeNotAllowed {
            revision: 0,
            change: Change::Unrecognized { path: path.into() },
            rule: ChangeRule::General,
        },
    ];
    assert_eq!(kinds(&signature(&forged)), expected);
    golden("dictionary-not-covered", &forged);
}

#[test]
fn a_cms_without_exactly_one_signer_is_a_format_failure() {
    let two = Foreign::default().build(|covered| {
        let pending = cades::co_sign(
            &pades_cms(covered),
            Some(Content::Detached(covered)),
            &common::certificate("signer-ecdsa"),
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            &Options::default(),
        )
        .unwrap();
        let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
        pending.complete(&[value]).unwrap()
    });
    let failure = format(FormatFault::NotOneSigner);
    assert_eq!(kinds(&signature(&two)), std::slice::from_ref(&failure));
    golden("two-signers", &two);

    let none = Foreign::default().build(|covered| {
        let mut fields = signed_data(&pades_cms(covered));
        *fields.last_mut().unwrap() = tlv(0x31, b"");
        content_info(&fields)
    });
    let report = signature(&none);
    let expected = [failure, FindingKind::NoSigningCertificateFound];
    assert_eq!(kinds(&report), expected);
    let summary = report.summary();
    assert_eq!(summary.signing_certificate(), None);
    assert_eq!(summary.algorithm(), &ReadAlgorithm::Unsupported(String::new()));
    let claimed = summary.claimed_signing_time().unwrap();
    assert_eq!(claimed.as_secs(), SIGNING_TIME);
}

#[test]
fn an_adbe_pkcs7_sha1_signature_is_over_the_sha1_of_the_bytes() {
    let sha1 = Foreign {
        sub_filter: "adbe.pkcs7.sha1",
        ..Foreign::default()
    };
    let encapsulated = |covered: &[u8]| {
        let digest = Hash::Sha1.digest(covered);
        let cms = cms(&digest);
        let mut fields = signed_data(&cms);
        let content = tlv(0xa0, &tlv(0x04, &digest));
        fields[2] = tlv(0x30, &[oid("1.2.840.113549.1.7.1"), content].concat());
        content_info(&fields)
    };
    let weak = |kind: &FindingKind| {
        matches!(kind, FindingKind::WeakAlgorithm { material: Material::MessageDigest, algorithm, .. } if algorithm == "SHA-1")
    };
    let pdf = sha1.build(encapsulated);
    let found = kinds(&signature(&pdf));
    assert!(matches!(&found[..], [kind] if weak(kind)), "{found:?}");
    golden("adbe-pkcs7-sha1", &pdf);

    let tampered = replace(&pdf, "[0 0 200 200]", "[0 0 300 200]");
    let found = kinds(&signature(&tampered));
    assert!(
        matches!(&found[..], [hash, kind] if *hash == HASH_FAILURE && weak(kind)),
        "{found:?}"
    );

    let signer_too = sha1.build(|covered| {
        let digest = tlv(0x04, &Hash::Sha1.digest(&Hash::Sha1.digest(covered)));
        let cms = encapsulated(covered);
        resign(&cms, "signer-rsa", Scheme::Pkcs1, Hash::Sha1, |attributes| {
            let message_digest = oid("1.2.840.113549.1.9.4");
            attributes.retain(|a| ![message_digest.clone(), oid("1.2.840.113549.1.9.52")].contains(&children(a)[0]));
            attributes.push(common::cms::attribute(&message_digest, &digest));
        })
    });
    let found = kinds(&signature(&signer_too));
    assert_eq!(found.iter().filter(|kind| weak(kind)).count(), 1, "{found:?}");
}

#[test]
fn a_document_time_stamp_is_checked_over_its_byte_range() {
    let whole = STAMP.build(token);
    assert_eq!(stamp_kinds(&whole), []);
    golden("stamp", &whole);
    let other = STAMP.build(|_| token(b"other"));
    assert_eq!(stamp_kinds(&other), [HASH_FAILURE]);
    let forged = STAMP.build(|covered| {
        with_field(&token(covered), SIGNATURE_VALUE, tlv(0x04, &[1; 384]))
    });
    assert_eq!(stamp_kinds(&forged), [FindingKind::SigCryptoFailure]);
}

#[test]
fn a_document_time_stamp_that_is_no_token_is_a_format_failure() {
    let failure = format(FormatFault::NotTimeStampToken);
    let pdf = STAMP.build(pades_cms);
    let report = stamp(&pdf);
    assert_eq!(report.gen_time(), None);
    let signer = common::certificate("signer-rsa");
    assert_eq!(report.tsa_certificate(), Some(&signer));
    assert!(stamp_kinds(&pdf).contains(&failure));
    golden("stamp-not-token", &pdf);
    let garbage = STAMP.build(|_| vec![0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(stamp_kinds(&garbage), [failure]);
}

#[test]
fn what_is_no_signature_is_not_reported() {
    let empty = one_page(
        "/AcroForm 4 0 R",
        &[
            (4, "<< /Fields [5 0 R] >>"),
            (5, "<< /FT /Sig /T (Empty) >>"),
        ],
    )
    .build();
    let zeros = Foreign::default().build(|_| Vec::new());
    let garbage = Foreign::default().build(|_| vec![0xde, 0xad, 0xbe, 0xef]);
    for pdf in [empty, zeros, garbage] {
        let report = validate(&pdf);
        assert_eq!(report.signatures(), []);
        assert_eq!(report.document_time_stamps(), []);
    }
}
