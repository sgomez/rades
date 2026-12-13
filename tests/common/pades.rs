//! Signing PDFs with the test keys.

use rades::pades::{Document, Options, PendingSignature};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

pub const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
/// 2026-10-21T12:00:00Z, within the test signers' validity.
pub const SIGNING_TIME: u64 = 1_792_584_000;

pub fn pending(
    pdf: &[u8],
    signer: &str,
    algorithm: SignatureAlgorithm,
    options: &Options,
) -> Result<PendingSignature, Error> {
    let time = SigningTime::from_unix_seconds(SIGNING_TIME).unwrap();
    let certificate = super::certificate(signer);
    Document::open(pdf).unwrap().sign(
        &certificate,
        algorithm,
        time,
        options,
        &mut super::FixedRng(0x91),
    )
}

pub fn sign_with(
    pdf: &[u8],
    signer: &str,
    algorithm: SignatureAlgorithm,
    options: &Options,
) -> Vec<u8> {
    complete(
        pending(pdf, signer, algorithm, options).unwrap(),
        signer,
        algorithm,
    )
}

pub fn complete(pending: PendingSignature, signer: &str, algorithm: SignatureAlgorithm) -> Vec<u8> {
    let data = &pending.data_to_sign()[0];
    let value = match algorithm {
        SignatureAlgorithm::RsaPkcs1v15(_) => super::sign_rsa_pkcs1(signer, data),
        SignatureAlgorithm::RsaPss(_) => super::sign_rsa_pss(signer, data),
        SignatureAlgorithm::Ecdsa(_) => super::sign_ecdsa(signer, data),
        _ => unreachable!(),
    };
    pending.complete(&[value]).unwrap()
}

/// Signs with `signer-rsa` and SHA-256.
pub fn sign(pdf: &[u8], options: &Options) -> Vec<u8> {
    sign_with(pdf, "signer-rsa", RSA_SHA256, options)
}

/// Where the last `text` of `pdf` starts.
pub fn last(pdf: &[u8], text: &[u8]) -> usize {
    pdf.windows(text.len()).rposition(|w| w == text).unwrap()
}
