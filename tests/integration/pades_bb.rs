//! What a PAdES B-B has: its signature dictionary, its CMS and its golden vectors.

use crate::common;

use common::pades::{RSA_SHA256, SIGNING_TIME, pending, sign, sign_with};
use common::pdf::{PdfBuilder, one_page, replace};
use common::{FixedRng, assert_golden, certificate, split};
use der::Decode;
use der::asn1::{ObjectIdentifier, OctetString, SetOfVec};
use rades::pades::{Document, Options, SignatureContent};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SignatureValue, SigningTime};
use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_384, Sha3_512};
use x509_cert::attr::Attribute;

const DIGESTS: [(DigestAlgorithm, &str, &str, &str); 6] = [
    (
        DigestAlgorithm::Sha256,
        "sha256",
        "signer-ecdsa",
        "ecdsa-p256",
    ),
    (
        DigestAlgorithm::Sha384,
        "sha384",
        "signer-ecdsa-p384",
        "ecdsa-p384",
    ),
    (
        DigestAlgorithm::Sha512,
        "sha512",
        "signer-ecdsa-p521",
        "ecdsa-p521",
    ),
    (
        DigestAlgorithm::Sha3_256,
        "sha3-256",
        "signer-ecdsa",
        "ecdsa-p256",
    ),
    (
        DigestAlgorithm::Sha3_384,
        "sha3-384",
        "signer-ecdsa-p384",
        "ecdsa-p384",
    ),
    (
        DigestAlgorithm::Sha3_512,
        "sha3-512",
        "signer-ecdsa-p521",
        "ecdsa-p521",
    ),
];

fn digest(algorithm: DigestAlgorithm, data: &[u8]) -> Vec<u8> {
    match algorithm {
        DigestAlgorithm::Sha256 => Sha256::digest(data).to_vec(),
        DigestAlgorithm::Sha384 => Sha384::digest(data).to_vec(),
        DigestAlgorithm::Sha512 => Sha512::digest(data).to_vec(),
        DigestAlgorithm::Sha3_256 => Sha3_256::digest(data).to_vec(),
        DigestAlgorithm::Sha3_384 => Sha3_384::digest(data).to_vec(),
        DigestAlgorithm::Sha3_512 => Sha3_512::digest(data).to_vec(),
        _ => unreachable!(),
    }
}

/// Every algorithm with its signer and the name of its golden vector.
fn algorithms() -> Vec<(String, &'static str, SignatureAlgorithm)> {
    let each = DIGESTS.map(|(digest, name, signer, curve)| {
        [
            (
                format!("rsa-{name}"),
                "signer-rsa",
                SignatureAlgorithm::RsaPkcs1v15(digest),
            ),
            (
                format!("rsapss-{name}"),
                "signer-rsa",
                SignatureAlgorithm::RsaPss(digest),
            ),
            (
                format!("{curve}-{name}"),
                signer,
                SignatureAlgorithm::Ecdsa(digest),
            ),
        ]
    });
    each.into_iter().flatten().collect()
}

/// A page with nothing to add a field to: no form and no annotations.
fn blank() -> Vec<u8> {
    one_page("", &[]).build()
}

/// The bytes the `/ByteRange` covers, and those between its two ranges.
fn covered(pdf: &[u8]) -> (Vec<u8>, &[u8]) {
    let document = Document::open(pdf).unwrap();
    let field = document.signature_fields().last().unwrap();
    let ranges = field.signature().unwrap().byte_range().unwrap();
    let [first, second] = ranges else {
        panic!("two ranges expected");
    };
    assert_eq!((first.start, second.end), (0, pdf.len()));
    let covered = [&pdf[first.clone()], &pdf[second.clone()]].concat();
    (covered, &pdf[first.end..second.start])
}

/// The CMS of the last signature, and the zeros after it.
fn contents(pdf: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let document = Document::open(pdf).unwrap();
    let field = document.signature_fields().last().unwrap();
    let contents = field.signature().unwrap().contents();
    let (_, _, rest) = split(contents);
    let cms = &contents[..contents.len() - rest.len()];
    (cms.to_vec(), rest.to_vec())
}

#[test]
fn the_signature_dictionary_has_the_entries_of_a_b_b_and_no_other() {
    let signed = sign(&blank(), &Options::default());
    let text = String::from_utf8_lossy(&signed).into_owned();
    let (_, dictionary) = text.split_once("\n4 0 obj\n").unwrap();
    let (dictionary, _) = dictionary.split_once("\nendobj").unwrap();
    let (before, contents) = dictionary.split_once(" /Contents ").unwrap();
    let (before, range) = before.split_once(" /ByteRange ").unwrap();
    assert_eq!(
        before,
        "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached \
         /M (D:20261021120000Z)"
    );
    assert!(
        range.starts_with("[0 ") && range.trim_end().ends_with(']'),
        "{range}"
    );
    let contents = contents.strip_prefix('<').unwrap();
    let contents = contents.strip_suffix("> >>").unwrap();
    assert!(contents.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn the_byte_range_covers_all_but_the_contents_with_their_delimiters() {
    let signed = sign(&blank(), &Options::default());
    let (_, gap) = covered(&signed);
    assert!(gap.starts_with(b"<") && gap.ends_with(b">"));
    assert!(gap[1..gap.len() - 1].iter().all(u8::is_ascii_hexdigit));
}

#[test]
fn the_signed_attributes_are_those_of_a_b_b_over_the_covered_bytes() {
    for (name, signer, algorithm) in algorithms() {
        let signed = sign_with(&blank(), signer, algorithm, &Options::default());
        let pending = pending(&blank(), signer, algorithm, &Options::default()).unwrap();
        let data = pending.data_to_sign()[0].bytes();
        let attributes = SetOfVec::<Attribute>::from_der(data).unwrap();
        let mut oids: Vec<String> = attributes.iter().map(|a| a.oid.to_string()).collect();
        oids.sort();
        // signing-certificate-v2, content-type and message-digest
        let expected = [
            "1.2.840.113549.1.9.16.2.47",
            "1.2.840.113549.1.9.3",
            "1.2.840.113549.1.9.4",
        ];
        assert_eq!(oids, expected, "{name}");

        let value = |oid: &str| {
            let attribute = attributes.iter().find(|a| a.oid.to_string() == oid);
            attribute.unwrap().values.get(0).unwrap().clone()
        };
        let content_type = value("1.2.840.113549.1.9.3").decode_as::<ObjectIdentifier>();
        assert_eq!(content_type.unwrap().to_string(), "1.2.840.113549.1.7.1");
        let message_digest = value("1.2.840.113549.1.9.4").decode_as::<OctetString>();
        let expected = digest(algorithm.digest_algorithm().unwrap(), &covered(&signed).0);
        assert_eq!(message_digest.unwrap().as_bytes(), expected, "{name}");

        // The CMS signs these attributes, under another tag, and has no unsigned one.
        let (cms, _) = contents(&signed);
        assert!(cms.windows(data.len() - 1).any(|w| *w == data[1..]));
        let decoded = rades::cades::decode(&cms).unwrap();
        assert_eq!(decoded.signers().len(), 1);
        assert_eq!(decoded.signers()[0].unsigned_attributes(), []);
    }
}

#[test]
fn unused_space_is_zeros() {
    let algorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
    let shortest = SignatureValue::new(vec![0x30, 6, 2, 1, 1, 2, 1, 1]);
    let pending = pending(&blank(), "signer-ecdsa", algorithm, &Options::default()).unwrap();
    let (_, unused) = contents(&pending.complete(&[shortest]).unwrap());
    assert!(!unused.is_empty() && unused.iter().all(|b| *b == 0));
}

#[test]
fn the_same_inputs_give_the_same_pdf() {
    let options = Options::default().new_field("Approval");
    assert_eq!(sign(&blank(), &options), sign(&blank(), &options));
}

#[test]
fn the_chain_is_embedded_on_request_without_duplicates() {
    let embedded = |options: &Options| {
        let (cms, _) = contents(&sign(&blank(), options));
        let names = ["signer-rsa", "intermediate", "root"];
        names.map(|name| {
            let certificate = common::certificate_der(name);
            cms.windows(certificate.len())
                .filter(|w| *w == certificate)
                .count()
        })
    };
    assert_eq!(embedded(&Options::default()), [1, 0, 0]);
    let chain = ["intermediate", "signer-rsa", "root", "intermediate"].map(certificate);
    let options = Options::default().chain(chain.to_vec());
    assert_eq!(embedded(&options), [1, 1, 1]);
}

#[test]
fn an_algorithm_or_values_that_do_not_fit_are_refused() {
    let options = Options::default();
    let error = pending(&blank(), "signer-ecdsa", RSA_SHA256, &options)
        .err()
        .unwrap();
    assert!(matches!(error, Error::AlgorithmMismatch { .. }));
    let pending = pending(&blank(), "signer-rsa", RSA_SHA256, &options).unwrap();
    let (expected, actual) = (1, 0);
    let error = Error::SignatureValueCount { expected, actual };
    assert_eq!(pending.complete(&[]), Err(error));
}

/// A PDF with a text field and an annotation; `direct` says where the form and the arrays are.
fn with_form(direct: bool) -> Vec<u8> {
    let (form, annotations) = if direct {
        ("<< /Fields [6 0 R] >>", "[6 0 R]")
    } else {
        ("4 0 R", "5 0 R")
    };
    PdfBuilder::new("1.7")
        .object(1, &format!("<< /Type /Catalog /Pages 2 0 R /AcroForm {form} >>"))
        .object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
        .object(
            3,
            &format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> \
                 /Annots {annotations} >>"
            ),
        )
        .object(4, "<< /Fields 5 0 R >>")
        .object(5, "[6 0 R]")
        .object(
            6,
            "<< /Type /Annot /Subtype /Widget /FT /Tx /T (Notes) /V (Hello) \
             /Rect [0 0 0 0] /P 3 0 R >>",
        )
        .table("/Root 1 0 R /ID [<00112233445566778899aabbccddeeff> <00112233445566778899aabbccddeeff>]")
        .build()
}

#[test]
fn every_algorithm_matches_its_golden_vector() {
    for (name, signer, algorithm) in algorithms() {
        let signed = sign_with(&blank(), signer, algorithm, &Options::default());
        assert_golden(&format!("pades/bb-{name}.pdf"), &signed);
    }
}

#[test]
fn every_place_of_the_form_matches_its_golden_vector() {
    let no_fields = one_page("/AcroForm 4 0 R", &[(4, "<< /DR << >> >>")]).build();
    for (name, pdf) in [
        ("direct", with_form(true)),
        ("referenced", with_form(false)),
        ("no-fields", no_fields),
    ] {
        let signed = sign(&pdf, &Options::default());
        assert_golden(&format!("pades/bb-form-{name}.pdf"), &signed);
    }
}

#[test]
fn every_option_matches_its_golden_vector() {
    let chain = ["intermediate", "root"].map(certificate);
    for (name, options) in [
        ("field-name", Options::default().new_field("Año 1")),
        ("chain", Options::default().chain(chain.to_vec())),
    ] {
        assert_golden(&format!("pades/bb-{name}.pdf"), &sign(&blank(), &options));
    }
}

#[test]
fn tampered_copies_match_their_golden_vectors() {
    let signed = sign(&blank(), &Options::default());
    let field = "/T (Signature1)";
    for (name, from, to) in [
        ("dictionary", "(D:20261021120000Z)", "(D:20261021120001Z)"),
        ("field", field, "/T (Signature2)"),
        ("trailer", "/Size 6 ", "/Size 7 "),
    ] {
        let tampered = replace(&signed, from, to);
        assert_golden(
            &format!("pades/bb-rsa-sha256-tampered-{name}.pdf"),
            &tampered,
        );
    }
    let mut content = signed.clone();
    let at = signed.windows(9).position(|w| w == b"[0 0 200 ").unwrap();
    content[at + 5] = b'3';
    assert_golden("pades/bb-rsa-sha256-tampered-content.pdf", &content);
}

#[test]
fn the_signing_time_is_a_date_in_utc() {
    for (seconds, date) in [
        (1_893_553_445, "D:20300102030405Z"),
        (253_402_300_799, "D:99991231235959Z"),
    ] {
        let time = SigningTime::from_unix_seconds(seconds).unwrap();
        let pdf = blank();
        let document = Document::open(&pdf).unwrap();
        let options = Options::default();
        let pending = document.sign(
            &certificate("signer-rsa"),
            RSA_SHA256,
            time,
            &options,
            &mut FixedRng(0x91),
        );
        let value = SignatureValue::new(vec![1; 384]);
        let signed = pending.unwrap().complete(&[value]).unwrap();
        replace(&signed, &format!("/M ({date})"), "");
    }
}

#[test]
fn the_signature_reads_back_as_what_was_signed() {
    for (name, signer, algorithm) in algorithms() {
        let signed = sign_with(&blank(), signer, algorithm, &Options::default());
        let document = Document::open(&signed).unwrap();
        let signature = document.signature_fields()[0].signature().unwrap();
        assert!(signature.is_pades_baseline());
        assert!(!signature.bytes_follow());
        let time = SigningTime::from_unix_seconds(SIGNING_TIME).unwrap();
        assert_eq!(signature.signing_time(), Some(time));
        let SignatureContent::Cms(cms) = signature.content() else {
            panic!("{name}: {:?}", signature.content());
        };
        assert_eq!(cms.signers()[0].certificate(), Some(&certificate(signer)));
        assert_eq!(document.certification(), None);
    }
}
