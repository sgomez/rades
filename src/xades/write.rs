//! Text of what rades writes: escaping, base64 and algorithm URIs.

use super::XadesError;
use crate::xml::{self, Document, NodeId};
use crate::{DigestAlgorithm, Error, SignatureAlgorithm};

pub(super) const XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
pub(super) const EXC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub(super) const SIGNED_PROPERTIES: &str = "http://uri.etsi.org/01903#SignedProperties";
pub(super) const COUNTERSIGNED: &str = "http://uri.etsi.org/01903#CountersignedSignature";
pub(super) const OBJECT: &str = "http://www.w3.org/2000/09/xmldsig#Object";

pub(super) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\r' => out.push_str("&#13;"),
            c => out.push(c),
        }
    }
    out
}

pub(super) fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) fn digest_uri(digest: DigestAlgorithm) -> &'static str {
    match digest {
        DigestAlgorithm::Sha256 => "http://www.w3.org/2001/04/xmlenc#sha256",
        DigestAlgorithm::Sha384 => "http://www.w3.org/2001/04/xmldsig-more#sha384",
        DigestAlgorithm::Sha512 => "http://www.w3.org/2001/04/xmlenc#sha512",
        DigestAlgorithm::Sha3_256 => "http://www.w3.org/2007/05/xmldsig-more#sha3-256",
        DigestAlgorithm::Sha3_384 => "http://www.w3.org/2007/05/xmldsig-more#sha3-384",
        DigestAlgorithm::Sha3_512 => "http://www.w3.org/2007/05/xmldsig-more#sha3-512",
    }
}

pub(super) fn signature_uri(algorithm: SignatureAlgorithm) -> Result<&'static str, Error> {
    use DigestAlgorithm as D;
    use SignatureAlgorithm as S;
    Ok(match algorithm {
        S::RsaPkcs1v15(D::Sha256) => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        S::RsaPkcs1v15(D::Sha384) => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
        S::RsaPkcs1v15(D::Sha512) => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
        S::RsaPss(D::Sha256) => "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1",
        S::RsaPss(D::Sha384) => "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1",
        S::RsaPss(D::Sha512) => "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1",
        S::RsaPss(D::Sha3_256) => "http://www.w3.org/2007/05/xmldsig-more#sha3-256-rsa-MGF1",
        S::RsaPss(D::Sha3_384) => "http://www.w3.org/2007/05/xmldsig-more#sha3-384-rsa-MGF1",
        S::RsaPss(D::Sha3_512) => "http://www.w3.org/2007/05/xmldsig-more#sha3-512-rsa-MGF1",
        S::Ecdsa(D::Sha256) => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
        S::Ecdsa(D::Sha384) => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
        S::Ecdsa(D::Sha512) => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
        S::Ecdsa(D::Sha3_256) => "http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-256",
        S::Ecdsa(D::Sha3_384) => "http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-384",
        S::Ecdsa(D::Sha3_512) => "http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-512",
        other => return Err(XadesError::UnsupportedAlgorithm(other.to_string()).into()),
    })
}

/// `ds:DigestMethod` and `ds:DigestValue`.
pub(super) fn digest(algorithm: DigestAlgorithm, value: &[u8]) -> String {
    format!(
        "<ds:DigestMethod Algorithm=\"{}\"/><ds:DigestValue>{}</ds:DigestValue>",
        digest_uri(algorithm),
        base64(value)
    )
}

/// A declaration of `prefix` if it is not bound to `uri` on `element`.
pub(super) fn declaration(doc: Option<(&Document, NodeId)>, prefix: &str, uri: &str) -> String {
    let bound =
        doc.is_some_and(|(doc, e)| doc.namespaces(e).get(prefix).map(String::as_str) == Some(uri));
    if bound {
        String::new()
    } else {
        format!(" xmlns:{prefix}=\"{uri}\"")
    }
}

/// An exclusive canonicalization with its `ds:CanonicalizationMethod`.
pub(super) fn exclusive() -> xml::Canonicalization {
    xml::Canonicalization::new(xml::Method::Exclusive, false)
}

/// `xades:EncapsulatedTimeStamp` in a time-stamp property named `name`.
pub(super) fn time_stamp(name: &str, id: &str, declarations: &str, token: &[u8]) -> String {
    format!(
        "<xades:{name}{declarations} Id=\"{id}\"><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/>\
         <xades:EncapsulatedTimeStamp Id=\"e{id}\">{}</xades:EncapsulatedTimeStamp></xades:{name}>",
        base64(token)
    )
}
