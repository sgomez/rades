//! Time stamps of the test TSA: requests rades built and the responses OpenSSL gave them.

use rades::DigestAlgorithm;
use rades::cades::{self, SignerPath};
use rades::pades::Document;
use rades::time_stamp::{TimeStampRequest, TimeStampToken};
use rades::xades;

use super::{FixedRng, assert_golden, read};

/// The position of the only signer with this certificate of the test PKI.
pub fn position(signature: &[u8], signer: &str) -> usize {
    let certificate = super::certificate(signer);
    let decoded = cades::decode(signature).unwrap();
    let signers = decoded.signers();
    let found = |s: &cades::Signer| s.certificate() == Some(&certificate);
    assert_eq!(signers.iter().filter(|s| found(s)).count(), 1, "{signer}");
    signers.iter().position(found).unwrap()
}

/// The token of `tests/tsa/<name>.tsr`, which answers `request`, kept as `<name>.tsq`.
pub fn token(name: &str, request: &TimeStampRequest) -> TimeStampToken {
    assert_golden(&format!("tsa/{name}.tsq"), request.as_bytes());
    request.check(&read(&format!("tsa/{name}.tsr"))).unwrap()
}

/// The signature with the value of `signer` stamped by `tests/tsa/<name>.tsr`.
pub fn stamp(signature: &[u8], signer: &str, algorithm: DigestAlgorithm, name: &str) -> Vec<u8> {
    stamp_at(
        signature,
        &SignerPath::signer(position(signature, signer)),
        algorithm,
        name,
    )
}

/// The signature with the value of the signer at `path` stamped by `tests/tsa/<name>.tsr`.
pub fn stamp_at(
    signature: &[u8],
    path: &SignerPath,
    algorithm: DigestAlgorithm,
    name: &str,
) -> Vec<u8> {
    let request =
        cades::signature_time_stamp_request(signature, path, algorithm, None, &mut FixedRng(0x91))
            .unwrap();
    cades::add_signature_time_stamp(signature, path, &token(name, &request)).unwrap()
}

/// The PDF with the signature of `field` stamped by `tests/tsa/<name>.tsr`.
pub fn stamp_pdf(pdf: &[u8], field: &str, algorithm: DigestAlgorithm, name: &str) -> Vec<u8> {
    let document = Document::open(pdf).unwrap();
    let request = document
        .signature_time_stamp_request(field, algorithm, None, &mut FixedRng(0x91))
        .unwrap();
    document
        .add_signature_time_stamp(field, &token(name, &request))
        .unwrap()
}

/// The XML with the signature at `path` stamped by `tests/tsa/<name>.tsr`.
pub fn stamp_xml(
    xml: &[u8],
    path: &SignerPath,
    canonicalization: xades::Canonicalization,
    algorithm: DigestAlgorithm,
    name: &str,
) -> Vec<u8> {
    let document = xades::Document::open(xml).unwrap();
    let request = document
        .signature_time_stamp_request(path, canonicalization, algorithm, None, &mut FixedRng(0x91))
        .unwrap();
    document
        .add_signature_time_stamp(path, canonicalization, &token(name, &request))
        .unwrap()
}

/// The JWS with the signature at `path` stamped by `tests/tsa/<name>.tsr`.
pub fn stamp_jws(jws: &[u8], path: &SignerPath, algorithm: DigestAlgorithm, name: &str) -> Vec<u8> {
    let opened = rades::jades::Jws::open(jws).unwrap();
    let request = opened
        .signature_time_stamp_request(path, algorithm, None, &mut FixedRng(0x91))
        .unwrap();
    opened
        .add_signature_time_stamp(path, &token(name, &request))
        .unwrap()
}
