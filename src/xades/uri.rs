//! The identifiers XML Signature and `XAdES` name algorithms and types by.

use crate::{DigestAlgorithm, Error, SignatureAlgorithm};

pub(super) const XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
pub(super) const SIGNED_PROPERTIES: &str = "http://uri.etsi.org/01903#SignedProperties";
pub(super) const COUNTERSIGNED: &str = "http://uri.etsi.org/01903#CountersignedSignature";
pub(super) const OBJECT: &str = "http://www.w3.org/2000/09/xmldsig#Object";
pub(super) const MANIFEST: &str = "http://www.w3.org/2000/09/xmldsig#Manifest";
pub(super) const BASE64: &str = "http://www.w3.org/2000/09/xmldsig#base64";
pub(super) const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
pub(super) const FILTER2: &str = "http://www.w3.org/2002/06/xmldsig-filter2";

/// RFC 6931 and RFC 9231.
pub(super) fn digest(algorithm: DigestAlgorithm) -> &'static str {
    match algorithm {
        DigestAlgorithm::Sha1 => "http://www.w3.org/2000/09/xmldsig#sha1",
        DigestAlgorithm::Sha256 => "http://www.w3.org/2001/04/xmlenc#sha256",
        DigestAlgorithm::Sha384 => "http://www.w3.org/2001/04/xmldsig-more#sha384",
        DigestAlgorithm::Sha512 => "http://www.w3.org/2001/04/xmlenc#sha512",
        DigestAlgorithm::Sha3_256 => "http://www.w3.org/2007/05/xmldsig-more#sha3-256",
        DigestAlgorithm::Sha3_384 => "http://www.w3.org/2007/05/xmldsig-more#sha3-384",
        DigestAlgorithm::Sha3_512 => "http://www.w3.org/2007/05/xmldsig-more#sha3-512",
    }
}

/// RFC 6931 and RFC 9231; RSA PKCS#1 v1.5 with SHA-3 has none.
pub(super) fn signature(algorithm: SignatureAlgorithm) -> Result<&'static str, Error> {
    use DigestAlgorithm as D;
    use SignatureAlgorithm as S;
    Ok(match algorithm {
        S::RsaPkcs1v15(D::Sha1) => "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
        S::RsaPss(D::Sha1) => "http://www.w3.org/2007/05/xmldsig-more#sha1-rsa-MGF1",
        S::Ecdsa(D::Sha1) => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1",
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
        S::RsaPkcs1v15(_) => return Err(Error::NoXmlSignatureMethod { algorithm }),
        S::Ed25519 => {
            return Err(Error::AlgorithmNotInFormat {
                algorithm,
                format: "XAdES",
            });
        }
    })
}
