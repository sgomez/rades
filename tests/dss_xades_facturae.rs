//! Golden vectors of the `FacturaE` recipe; `oracles/dss` validates every signature in them and
//! `oracles/autofirma` verifies them.

mod common;

use common::tsa::stamp_xml;
use rades::cades::SignerPath;
use rades::xades::{Canonicalization, Document, FacturaeOptions, FacturaeRole};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

fn sign(options: &FacturaeOptions) -> Vec<u8> {
    let pending = Document::open(&common::read("xades/invoice-3.2.2.xml"))
        .unwrap()
        .sign_facturae(
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            options,
        )
        .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn tamper(xml: &[u8]) -> Vec<u8> {
    common::replace(xml, b"<InvoiceTotal>121.00", b"<InvoiceTotal>721.00")
}

fn golden(name: &str, options: &FacturaeOptions) {
    let signed = sign(options);
    common::assert_golden(&format!("xades/{name}.xml"), &signed);
    common::assert_golden(&format!("xades/{name}-tampered.xml"), &tamper(&signed));
}

#[test]
fn an_invoice_signed_with_no_role_matches_its_golden_vectors() {
    golden("facturae-3.2.2", &FacturaeOptions::default());
}

#[test]
fn an_invoice_signed_with_each_role_matches_its_golden_vectors() {
    for (name, role) in [
        ("supplier", FacturaeRole::Supplier),
        ("customer", FacturaeRole::Customer),
        ("third-party", FacturaeRole::ThirdParty),
    ] {
        golden(
            &format!("facturae-3.2.2-{name}"),
            &FacturaeOptions::default().signer_role(role),
        );
    }
}

#[test]
fn a_time_stamped_invoice_matches_its_golden_vectors() {
    let stamped = stamp_xml(
        &sign(&FacturaeOptions::default()),
        &SignerPath::signer(0),
        Canonicalization::Inclusive10,
        DigestAlgorithm::Sha256,
        "bt-xades-facturae",
    );
    common::assert_golden("xades/bt-facturae-3.2.2.xml", &stamped);
    common::assert_golden("xades/bt-facturae-3.2.2-tampered.xml", &tamper(&stamped));
}
