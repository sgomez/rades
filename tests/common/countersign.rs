//! Signatures to countersign, and countersigning them through `xades::Document`.

use rades::xades::{self, CountersignatureForm, Document, EnvelopedForm, Options, SignaturePath};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SignatureValue, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
pub const SIGNING_TIME: u64 = 1_792_584_000;
pub const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
pub const ECDSA_SHA384: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384);
pub const CANONICAL: &str = "<doc xmlns=\"urn:example\"><line>Hello, world</line></doc>";
pub const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const COUNTERSIGNED: &str = "http://uri.etsi.org/01903#CountersignedSignature";

pub fn time(offset: u64) -> SigningTime {
    SigningTime::from_unix_seconds(SIGNING_TIME + offset).unwrap()
}

pub fn sign(xml: &[u8], form: EnvelopedForm) -> Vec<u8> {
    let pending = Document::open(xml)
        .unwrap()
        .sign_enveloped(
            form,
            "text/xml",
            &super::certificate("signer-rsa"),
            RSA_SHA256,
            time(0),
            &Options::default(),
        )
        .unwrap();
    let value = super::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

pub fn enveloping() -> Vec<u8> {
    let pending = xades::sign_enveloping(
        b"Hello",
        "text/plain",
        &super::certificate("signer-rsa"),
        RSA_SHA256,
        time(0),
        &Options::default(),
    )
    .unwrap();
    let value = super::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

pub fn countersign_with(
    xml: &[u8],
    targets: &[SignaturePath],
    form: CountersignatureForm,
    options: &Options,
) -> Result<Vec<u8>, Error> {
    let pending = Document::open(xml)?.countersign(
        targets,
        form,
        &super::certificate("signer-ecdsa"),
        ECDSA_SHA384,
        time(3600),
        options,
    )?;
    let values: Vec<SignatureValue> = pending
        .data_to_sign()
        .iter()
        .map(|data| super::sign_ecdsa("signer-ecdsa", data))
        .collect();
    pending.complete(&values)
}

pub fn countersign(xml: &[u8], form: CountersignatureForm) -> Result<Vec<u8>, Error> {
    countersign_with(
        xml,
        &[SignaturePath::signature(0)],
        form,
        &Options::default(),
    )
}
