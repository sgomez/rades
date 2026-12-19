//! Signing over PDFs that AutoFirma signed (`tests/autofirma`), which AutoFirma then verifies.

use crate::common;

use common::assert_golden;
use common::pades::sign;
use rades::pades::{Document, Options, SignatureContent, SignatureKind};

const CASES: [(&str, usize); 2] = [("rsa", 1), ("rsa-ecdsa", 2)];

#[test]
fn a_signature_over_the_pdfs_of_autofirma_keeps_theirs_and_matches_its_golden_vector() {
    for (name, count) in CASES {
        let earlier = common::read(&format!("autofirma/pdf-{name}.pdf"));
        let signed = sign(&earlier, &Options::default());

        assert!(signed.starts_with(&earlier), "{name}");
        let document = Document::open(&signed).unwrap();
        let fields = document.signature_fields();
        assert_eq!(fields.len(), count + 1, "{name}");
        for field in &fields[..count] {
            let theirs = field.signature().unwrap();
            assert_eq!(theirs.kind(), SignatureKind::Signature);
            assert!(matches!(theirs.content(), SignatureContent::Cms(_)));
        }
        assert!(fields[count].signature().unwrap().is_pades_baseline());
        assert_golden(&format!("pades/autofirma-{name}-then-rades.pdf"), &signed);
    }
}

#[test]
fn a_tampered_copy_matches_its_golden_vector() {
    let signed = sign(&common::read("autofirma/pdf-rsa.pdf"), &Options::default());
    let at = signed.windows(13).position(|w| w == b"[0 0 200 200]");
    let mut tampered = signed.clone();
    tampered[at.unwrap() + 5] = b'3';
    assert_golden(
        "pades/autofirma-rsa-then-rades-tampered-content.pdf",
        &tampered,
    );
}
