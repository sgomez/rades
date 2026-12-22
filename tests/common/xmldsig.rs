//! `XAdES` signatures written here in canonical form, with algorithms rades does not create with.

use base64ct::{Base64, Encoding as _};
use der::Decode;
use der::asn1::UintRef;

use super::cms::children;
use super::legacy::{Hash, Scheme, signature_value};

const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const MORE: &str = "http://www.w3.org/2001/04/xmldsig-more#";
const MORE_2007: &str = "http://www.w3.org/2007/05/xmldsig-more#";
const MORE_2021: &str = "http://www.w3.org/2021/04/xmldsig-more#";

pub fn digest_uri(hash: Hash) -> String {
    let enc = "http://www.w3.org/2001/04/xmlenc#";
    match hash {
        Hash::Md5 => format!("{MORE}md5"),
        Hash::Sha1 => format!("{DSIG}sha1"),
        Hash::Sha224 => format!("{MORE}sha224"),
        Hash::Sha256 => format!("{enc}sha256"),
        Hash::Sha384 => format!("{MORE}sha384"),
        Hash::Sha512 => format!("{enc}sha512"),
        Hash::Sha3_256 => format!("{MORE_2007}sha3-256"),
        Hash::Sha3_384 => format!("{MORE_2007}sha3-384"),
        Hash::Sha3_512 => format!("{MORE_2007}sha3-512"),
    }
}

fn name(hash: Hash) -> &'static str {
    match hash {
        Hash::Md5 => "md5",
        Hash::Sha1 => "sha1",
        Hash::Sha224 => "sha224",
        Hash::Sha256 => "sha256",
        Hash::Sha384 => "sha384",
        Hash::Sha512 => "sha512",
        Hash::Sha3_256 => "sha3-256",
        Hash::Sha3_384 => "sha3-384",
        Hash::Sha3_512 => "sha3-512",
    }
}

/// The `SignatureMethod` of RFC 6931 and RFC 9231.
pub fn signature_uri(scheme: Scheme, hash: Hash) -> String {
    let name = name(hash);
    let sha3 = name.starts_with("sha3-");
    match scheme {
        Scheme::Pkcs1 if hash == Hash::Sha1 => format!("{DSIG}rsa-sha1"),
        Scheme::Pkcs1 => format!("{MORE}rsa-{name}"),
        Scheme::Pss => format!("{MORE_2007}{name}-rsa-MGF1"),
        Scheme::Ecdsa if sha3 => format!("{MORE_2021}ecdsa-{name}"),
        Scheme::Ecdsa => format!("{MORE}ecdsa-{name}"),
    }
}

/// An enveloping `XAdES` B-B signature of "Hello".
#[derive(Clone, Copy)]
pub struct Signed {
    pub signer: &'static str,
    pub scheme: Scheme,
    /// The hash of the signature value.
    pub value: Hash,
    /// The hash of both references.
    pub references: Hash,
    /// The hash of the signed digest of the certificate.
    pub certificate: Hash,
}

impl Signed {
    /// With `hash` everywhere.
    pub fn new(signer: &'static str, scheme: Scheme, hash: Hash) -> Self {
        Self {
            signer,
            scheme,
            value: hash,
            references: hash,
            certificate: hash,
        }
    }

    pub fn build(self) -> String {
        let certificate = super::certificate_der(self.signer);
        let object = "Id=\"content\">Hello</ds:Object>";
        let properties = format!(
            "<xades:SignedSignatureProperties><xades:SigningTime>2026-10-21T12:00:00Z\
             </xades:SigningTime><xades:SigningCertificateV2><xades:Cert><xades:CertDigest>\
             {}</xades:CertDigest></xades:Cert></xades:SigningCertificateV2>\
             </xades:SignedSignatureProperties><xades:SignedDataObjectProperties>\
             <xades:DataObjectFormat ObjectReference=\"#reference\"><xades:MimeType>text/plain\
             </xades:MimeType></xades:DataObjectFormat></xades:SignedDataObjectProperties>\
             </xades:SignedProperties>",
            digest(self.certificate, &certificate)
        );
        let canonical_object = format!("<ds:Object xmlns:ds=\"{DSIG}\" {object}");
        let canonical_properties = format!(
            "<xades:SignedProperties xmlns:ds=\"{DSIG}\" xmlns:xades=\"{XADES}\" \
             Id=\"properties\">{properties}"
        );
        let kind = " Type=\"http://uri.etsi.org/01903#SignedProperties\"";
        let info = format!(
            "{}{}<ds:Reference Id=\"reference\" URI=\"#content\">{}</ds:Reference>\
             <ds:Reference{kind} URI=\"#properties\">{}</ds:Reference></ds:SignedInfo>",
            method("CanonicalizationMethod", EXCLUSIVE),
            method("SignatureMethod", &signature_uri(self.scheme, self.value)),
            digest(self.references, canonical_object.as_bytes()),
            digest(self.references, canonical_properties.as_bytes()),
        );
        let canonical_info = format!("<ds:SignedInfo xmlns:ds=\"{DSIG}\">{info}");
        let mut value = signature_value(
            self.signer,
            self.scheme,
            self.value,
            canonical_info.as_bytes(),
        );
        if self.scheme == Scheme::Ecdsa {
            value = raw(&value, order_len(self.signer));
        }
        format!(
            "<ds:Signature xmlns:ds=\"{DSIG}\" Id=\"signature\"><ds:SignedInfo>{info}\
             <ds:SignatureValue>{}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>\
             <ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>\
             <ds:Object {object}<ds:Object><xades:QualifyingProperties xmlns:xades=\"{XADES}\" \
             Target=\"#signature\"><xades:SignedProperties Id=\"properties\">{properties}\
             </xades:QualifyingProperties></ds:Object></ds:Signature>",
            Base64::encode_string(&value),
            Base64::encode_string(&certificate),
        )
    }
}

fn method(name: &str, uri: &str) -> String {
    format!("<ds:{name} Algorithm=\"{uri}\"></ds:{name}>")
}

fn digest(hash: Hash, bytes: &[u8]) -> String {
    format!(
        "{}<ds:DigestValue>{}</ds:DigestValue>",
        method("DigestMethod", &digest_uri(hash)),
        Base64::encode_string(&hash.digest(bytes))
    )
}

pub fn order_len(signer: &str) -> usize {
    match signer {
        "signer-ecdsa" | "signer-ecdsa-brainpool" | "signer-sha1-issued" => 32,
        "signer-ecdsa-p384" | "signer-ecdsa-brainpool384" => 48,
        "signer-ecdsa-p521" => 66,
        other => panic!("no curve of {other}"),
    }
}

/// `r ‖ s` of a DER `ECDSA-Sig-Value`.
pub fn raw(der: &[u8], order_len: usize) -> Vec<u8> {
    let mut raw = vec![0; 2 * order_len];
    for (integer, half) in children(der).iter().zip(raw.chunks_mut(order_len)) {
        let integer = UintRef::from_der(integer).unwrap();
        let bytes = integer.as_bytes();
        half[order_len - bytes.len()..].copy_from_slice(bytes);
    }
    raw
}
