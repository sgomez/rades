//! Golden vectors of the `FacturaE` recipe; `oracles/dss` validates every signature in them and
//! `oracles/autofirma` verifies them.

mod common;

use rades::xades::{Document, FacturaeOptions};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

#[test]
fn an_invoice_of_each_version_signed_with_no_role_matches_its_golden_vectors() {
    for version in ["3.2", "3.2.1", "3.2.2"] {
        let pending = Document::open(&common::read(&format!("xades/invoice-{version}.xml")))
            .unwrap()
            .sign_facturae(
                &common::certificate("signer-rsa"),
                RSA_SHA256,
                SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
                &FacturaeOptions::default(),
            )
            .unwrap();
        let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
        let signed = pending.complete(&[value]).unwrap();
        common::assert_golden(&format!("xades/facturae-{version}.xml"), &signed);
        let tampered = common::replace(&signed, b"<InvoiceTotal>121.00", b"<InvoiceTotal>721.00");
        common::assert_golden(&format!("xades/facturae-{version}-tampered.xml"), &tampered);
    }
}
