//! XAdES signatures written by hand in their canonical form, so that any property can be signed.

use base64ct::{Base64, Encoding as _};
use sha2::{Digest as _, Sha256};

use super::legacy::{Hash, Scheme, signature_value};
use super::xmldsig::{digest_uri, order_len, raw, signature_uri};

pub const XADES_111: &str = "http://uri.etsi.org/01903/v1.1.1#";
pub const XADES_122: &str = "http://uri.etsi.org/01903/v1.2.2#";
pub const XADES_132: &str = "http://uri.etsi.org/01903/v1.3.2#";

/// The decimal serial numbers of `signer-rsa` and `dn`.
pub const RSA_SERIAL: &str = "682784923242738117447147561005795245861048712259";
pub const DN_SERIAL: &str = "122690405043404397734573505423193385017043678364";
/// The issuer of `signer-rsa`.
pub const RSA_ISSUER: &str = "CN=rades test intermediate CA,O=rades test";

/// 2026-12-31T00:00:00Z, within the validity of every certificate used here.
pub const SIGNING_TIME: u64 = 1_798_675_200;

const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";

fn digest(bytes: &[u8]) -> String {
    Base64::encode_string(&Sha256::digest(bytes))
}

fn text(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The base64 of the signer's certificate.
pub fn base64_certificate(signer: &str) -> String {
    Base64::encode_string(&super::certificate_der(signer))
}

pub fn signing_time() -> String {
    "<xades:SigningTime>2026-12-31T00:00:00Z</xades:SigningTime>".to_owned()
}

/// A `Cert` of `signer`, its `IssuerSerial` or `IssuerSerialV2` in `issuer_serial`. In XAdES 1.1.1
/// the digest elements are XAdES's own.
pub fn cert(namespace: &str, signer: &str, issuer_serial: &str) -> String {
    let prefix = if namespace == XADES_111 {
        "xades"
    } else {
        "ds"
    };
    let digest = digest(&super::certificate_der(signer));
    let method = digest_uri(Hash::Sha256);
    format!(
        "<xades:Cert><xades:CertDigest>\
         <{prefix}:DigestMethod Algorithm=\"{method}\"></{prefix}:DigestMethod>\
         <{prefix}:DigestValue>{digest}</{prefix}:DigestValue></xades:CertDigest>\
         {issuer_serial}</xades:Cert>"
    )
}

pub fn issuer_serial(issuer: &str, serial: &str) -> String {
    format!(
        "<xades:IssuerSerial><ds:X509IssuerName>{}</ds:X509IssuerName>\
         <ds:X509SerialNumber>{serial}</ds:X509SerialNumber></xades:IssuerSerial>",
        text(issuer)
    )
}

pub fn property(name: &str, content: &str) -> String {
    format!("<xades:{name}>{content}</xades:{name}>")
}

/// The v1 `SigningCertificate` of `signer-rsa`, correct.
pub fn signing_certificate(namespace: &str) -> String {
    let named = issuer_serial(RSA_ISSUER, RSA_SERIAL);
    property("SigningCertificate", &cert(namespace, "signer-rsa", &named))
}

/// A signature over `<a Id="a1">` and its signed properties.
pub struct HandMade {
    pub namespace: &'static str,
    /// The key that signs: `signer-rsa` or `dn`.
    pub signer: &'static str,
    /// The `SignedSignatureProperties`.
    pub signed: String,
    /// The content of `KeyInfo`.
    pub key_info: String,
    /// Whether a reference signs `KeyInfo`.
    pub signs_key_info: bool,
    /// The `UnsignedSignatureProperties`.
    pub unsigned: String,
}

fn property_ds(name: &str, content: &str) -> String {
    ["<ds:", name, ">", content, "</ds:", name, ">"].concat()
}

pub fn x509_data(signers: &[&str]) -> String {
    let certificates: String = signers
        .iter()
        .map(|signer| property_ds("X509Certificate", &base64_certificate(signer)))
        .collect();
    format!("<ds:X509Data>{certificates}</ds:X509Data>")
}

impl HandMade {
    pub fn new(namespace: &'static str) -> Self {
        Self {
            namespace,
            signer: "signer-rsa",
            signed: signing_time() + &signing_certificate(namespace),
            key_info: x509_data(&["signer-rsa"]),
            signs_key_info: false,
            unsigned: String::new(),
        }
    }

    pub fn build(&self) -> String {
        let ns = self.namespace;
        let kind = if ns == XADES_132 {
            "http://uri.etsi.org/01903#SignedProperties".to_owned()
        } else {
            format!("{ns}SignedProperties")
        };
        let body = format!(
            "<xades:SignedSignatureProperties>{}</xades:SignedSignatureProperties>",
            self.signed
        );
        let canonical = format!(
            "<xades:SignedProperties xmlns:ds=\"{DSIG}\" xmlns:xades=\"{ns}\" Id=\"p\">{body}\
             </xades:SignedProperties>"
        );
        let key_info = &self.key_info;
        let mut references = reference("#a1", "", &digest(b"<a Id=\"a1\">Hello</a>"));
        references += &reference("#p", &kind, &digest(canonical.as_bytes()));
        if self.signs_key_info {
            let canonical =
                format!("<ds:KeyInfo xmlns:ds=\"{DSIG}\" Id=\"ki\">{key_info}</ds:KeyInfo>");
            references += &reference("#ki", "", &digest(canonical.as_bytes()));
        }
        let (signer, scheme) = if self.signer == "dn" {
            ("signer-ecdsa", Scheme::Ecdsa)
        } else {
            (self.signer, Scheme::Pkcs1)
        };
        let method = signature_uri(scheme, Hash::Sha256);
        let info = format!(
            "<ds:CanonicalizationMethod Algorithm=\"{C14N}\"></ds:CanonicalizationMethod>\
             <ds:SignatureMethod Algorithm=\"{method}\"></ds:SignatureMethod>\
             {references}</ds:SignedInfo>"
        );
        let signed_info = format!("<ds:SignedInfo xmlns:ds=\"{DSIG}\">{info}");
        let mut value = signature_value(signer, scheme, Hash::Sha256, signed_info.as_bytes());
        if scheme == Scheme::Ecdsa {
            value = raw(&value, order_len(signer));
        }
        let value = Base64::encode_string(&value);
        let unsigned = if self.unsigned.is_empty() {
            String::new()
        } else {
            format!(
                "<xades:UnsignedProperties><xades:UnsignedSignatureProperties>{}\
                 </xades:UnsignedSignatureProperties></xades:UnsignedProperties>",
                self.unsigned
            )
        };
        format!(
            "<doc><a Id=\"a1\">Hello</a><ds:Signature xmlns:ds=\"{DSIG}\" Id=\"sig\">\
             <ds:SignedInfo>{info}<ds:SignatureValue>{value}</ds:SignatureValue>\
             <ds:KeyInfo Id=\"ki\">{key_info}</ds:KeyInfo><ds:Object>\
             <xades:QualifyingProperties xmlns:xades=\"{ns}\" Target=\"#sig\">\
             <xades:SignedProperties Id=\"p\">{body}</xades:SignedProperties>{unsigned}\
             </xades:QualifyingProperties></ds:Object></ds:Signature></doc>"
        )
    }
}

fn reference(uri: &str, kind: &str, digest: &str) -> String {
    let kind = if kind.is_empty() {
        String::new()
    } else {
        format!(" Type=\"{kind}\"")
    };
    let method = digest_uri(Hash::Sha256);
    format!(
        "<ds:Reference{kind} URI=\"{uri}\"><ds:DigestMethod Algorithm=\"{method}\">\
         </ds:DigestMethod><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference>"
    )
}
