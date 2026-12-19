//! Several signatures in a row: each one in a revision of its own, the earlier bytes untouched.

use crate::common;

use common::assert_golden;
use common::pades::{RSA_SHA256, sign_with};
use common::pdf::{one_page, replace};
use rades::pades::{Document, Options, SignatureContent};
use rades::{DigestAlgorithm, SignatureAlgorithm};

const ECDSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);

fn blank() -> Vec<u8> {
    one_page("", &[]).build()
}

/// `pdf` signed in turn by each signer, with the revisions it had after each signature.
fn signed_by(pdf: Vec<u8>, signers: &[(&str, SignatureAlgorithm)]) -> Vec<Vec<u8>> {
    let mut revisions = vec![pdf];
    for (signer, algorithm) in signers {
        let last = revisions.last().unwrap();
        revisions.push(sign_with(last, signer, *algorithm, &Options::default()));
    }
    revisions
}

const THREE: [(&str, SignatureAlgorithm); 3] = [
    ("signer-rsa", RSA_SHA256),
    ("signer-ecdsa", ECDSA_SHA256),
    ("signer-rsa", RSA_SHA256),
];

#[test]
fn each_signature_keeps_every_byte_of_the_earlier_revisions() {
    let revisions = signed_by(blank(), &THREE);
    for (earlier, later) in revisions.iter().zip(&revisions[1..]) {
        assert!(later.starts_with(earlier));
        assert!(later.len() > earlier.len());
    }
}

#[test]
fn every_signature_is_in_its_own_field_and_keeps_its_contents() {
    let revisions = signed_by(blank(), &THREE);
    let last = Document::open(revisions.last().unwrap()).unwrap();
    let names: Vec<_> = last
        .signature_fields()
        .iter()
        .map(rades::pades::SignatureField::name)
        .collect();
    assert_eq!(names, ["Signature1", "Signature2", "Signature3"]);

    for (count, revision) in revisions[1..].iter().enumerate() {
        let document = Document::open(revision).unwrap();
        assert_eq!(document.signature_fields().len(), count + 1);
        for (earlier, now) in last
            .signature_fields()
            .iter()
            .zip(document.signature_fields())
        {
            let (earlier, now) = (earlier.signature().unwrap(), now.signature().unwrap());
            assert_eq!(earlier.contents(), now.contents());
            assert_eq!(earlier.byte_range(), now.byte_range());
            assert_eq!(earlier.content(), now.content());
        }
    }
    for (index, field) in last.signature_fields().iter().enumerate() {
        let signature = field.signature().unwrap();
        assert!(signature.is_pades_baseline());
        assert!(matches!(signature.content(), SignatureContent::Cms(_)));
        // Only the signature of the last field covers the whole file.
        assert_eq!(signature.bytes_follow(), index < 2);
    }
}

#[test]
fn the_signatures_match_their_golden_vectors() {
    let revisions = signed_by(blank(), &THREE);
    assert_golden("pades/multi-two.pdf", &revisions[2]);
    assert_golden("pades/multi-three.pdf", &revisions[3]);
}

#[test]
fn tampered_copies_match_their_golden_vectors() {
    let signed = &signed_by(blank(), &THREE)[3];
    let at = signed.windows(13).position(|w| w == b"[0 0 200 200]");
    let mut page = signed.clone();
    page[at.unwrap() + 5] = b'3';
    assert_golden("pades/multi-three-tampered-content.pdf", &page);
    let second = replace(signed, "/T (Signature2)", "/T (Signature9)");
    assert_golden("pades/multi-three-tampered-second-field.pdf", &second);
}
