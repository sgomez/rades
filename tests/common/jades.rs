//! Hand-written JWS over the test PKI; the signature values are never verified, so any bytes do.

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use sha2::Digest as _;

pub const VALUE: &[u8] = b"not a real signature value";

pub fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

pub fn b64(bytes: &[u8]) -> String {
    Base64::encode_string(bytes)
}

/// A protected header of a B-B signature by `signer-rsa`, with `extra` members after `iat`.
pub fn protected(extra: &str) -> String {
    let certificate = super::certificate_der("signer-rsa");
    let thumbprint = b64url(&sha2::Sha256::digest(&certificate));
    format!(
        r#"{{"alg":"RS256","x5c":["{}"],"x5t#S256":"{thumbprint}","iat":1700000000{extra}}}"#,
        b64(&certificate)
    )
}

pub fn compact(protected: &str, payload: &[u8]) -> Vec<u8> {
    format!(
        "{}.{}.{}",
        b64url(protected.as_bytes()),
        b64url(payload),
        b64url(VALUE)
    )
    .into_bytes()
}

/// The members of one signature in a JSON serialization: `protected`, `header` if any, `signature`.
pub fn entry(protected: &str, header: Option<&str>) -> String {
    let header = header.map_or(String::new(), |h| format!(r#","header":{h}"#));
    format!(
        r#""protected":"{}"{header},"signature":"{}""#,
        b64url(protected.as_bytes()),
        b64url(VALUE)
    )
}

pub fn flattened(protected: &str, header: Option<&str>, payload: &[u8]) -> Vec<u8> {
    format!(
        r#"{{"payload":"{}",{}}}"#,
        b64url(payload),
        entry(protected, header)
    )
    .into_bytes()
}

pub fn general(entries: &[String], payload: &[u8]) -> Vec<u8> {
    let signatures: Vec<String> = entries.iter().map(|e| format!("{{{e}}}")).collect();
    format!(
        r#"{{"payload":"{}","signatures":[{}]}}"#,
        b64url(payload),
        signatures.join(",")
    )
    .into_bytes()
}
