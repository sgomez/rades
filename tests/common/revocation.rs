//! Signing with the certificates of `tests/revocation`, whose keys of signers are one.

use rades::cades::{self, Certificates, Content, Options, SignerPath};
use rades::time_stamp::{TimeStampRequest, TimeStampToken};
use rades::{
    Certificate, DataToSign, DigestAlgorithm, SignatureAlgorithm, SignatureValue, SigningTime,
};

use super::FixedRng;
use super::cms::{children, tlv};
use super::token::{GEN_TIME, IMPRINT, Token};

/// 2026-06-01T00:00:00Z, before every revocation and CRL of the cases.
const SIGNED_AT: u64 = 1_780_272_000;
/// The same as a `GeneralizedTime`, the time of the stamps.
const STAMPED_AT: &[u8] = b"20260601000000Z";

pub const ES256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);

pub fn certificate(name: &str) -> Certificate {
    super::certificate(&format!("../revocation/{name}"))
}

pub fn certificates(names: &[&str]) -> Vec<Certificate> {
    names.iter().map(|name| certificate(name)).collect()
}

pub fn signing_time() -> SigningTime {
    SigningTime::from_unix_seconds(SIGNED_AT).unwrap()
}

pub fn value(data: &DataToSign) -> SignatureValue {
    value_of("signer", data)
}

fn value_of(key: &str, data: &DataToSign) -> SignatureValue {
    super::sign_ecdsa(&format!("../revocation/{key}"), data)
}

/// The CAdES B-B of `signer`, which embeds `chain`.
pub fn cades(signer: &str, chain: &[&str]) -> Vec<u8> {
    cades_with_key("signer", signer, chain)
}

/// The same for a signer with a key of its own.
pub fn cades_with_key(key: &str, signer: &str, chain: &[&str]) -> Vec<u8> {
    let mut options = Options::default();
    if !chain.is_empty() {
        options = options.certificates(Certificates::Chain(certificates(chain)));
    }
    let pending = cades::sign(
        Content::Attached(&super::read("cades/content.txt")),
        &certificate(signer),
        ES256,
        signing_time(),
        &options,
    )
    .unwrap();
    let value = value_of(key, &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

/// The token `tsa` gives for `request` on 2026-06-01, which `openssl ts` cannot date.
pub fn token(tsa: &str, request: &TimeStampRequest) -> TimeStampToken {
    token_at(&format!("../revocation/{tsa}"), request, STAMPED_AT)
}

/// The token of `tsa`, of the test PKI, for `request` at `time`, a `GeneralizedTime`.
pub fn token_at(tsa: &str, request: &TimeStampRequest, time: &[u8]) -> TimeStampToken {
    // The nonce of `content.tsr` is that of every request made with `rng`.
    let mut token = Token::of("content", tsa);
    token.info[IMPRINT] = children(request.as_bytes())[1].clone();
    token.info[GEN_TIME] = tlv(0x18, time);
    let granted = tlv(0x30, &tlv(0x02, &[0]));
    let response = tlv(0x30, &[granted, token.sign()].concat());
    request.check(&response).unwrap()
}

/// The generator of every time-stamp request.
pub fn rng() -> FixedRng {
    FixedRng(0x91)
}

/// The CAdES B-T of `signer`, stamped by `tsa`.
pub fn cades_bt(signer: &str, chain: &[&str], tsa: &str) -> Vec<u8> {
    let signature = cades(signer, chain);
    let path = SignerPath::signer(0);
    let algorithm = DigestAlgorithm::Sha256;
    let request =
        cades::signature_time_stamp_request(&signature, &path, algorithm, None, &mut rng())
            .unwrap();
    cades::add_signature_time_stamp(&signature, &path, &token(tsa, &request)).unwrap()
}
