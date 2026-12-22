//! Plain XMLDSig signatures written by hand, for what rades never signs.

use base64ct::{Base64, Encoding as _};
use rades::validation::{Context, SignatureReport};
use rades::xades::Document;
use sha2::Digest as _;

pub const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

pub fn transform(algorithm: &str, inside: &str) -> String {
    format!("<ds:Transform Algorithm=\"{algorithm}\">{inside}</ds:Transform>")
}

/// A reference with these attributes over `octets`. In exclusive canonical form if the attributes
/// and transforms are.
pub fn reference(attributes: &str, transforms: &str, octets: &[u8]) -> String {
    let transforms = match transforms {
        "" => String::new(),
        _ => format!("<ds:Transforms>{transforms}</ds:Transforms>"),
    };
    format!(
        "<ds:Reference {attributes}>{transforms}<ds:DigestMethod Algorithm=\"{SHA256}\">\
         </ds:DigestMethod><ds:DigestValue>{}</ds:DigestValue></ds:Reference>",
        Base64::encode_string(&sha2::Sha256::digest(octets))
    )
}

/// A `ds:Signature` of `signer-rsa` over `references`, with `objects` after its `ds:KeyInfo`.
pub fn signature(references: &str, objects: &str) -> String {
    let info = format!(
        "<ds:CanonicalizationMethod Algorithm=\"{EXCLUSIVE}\"></ds:CanonicalizationMethod>\
         <ds:SignatureMethod Algorithm=\"{RSA_SHA256}\"></ds:SignatureMethod>\
         {references}</ds:SignedInfo>"
    );
    let canonical = format!("<ds:SignedInfo xmlns:ds=\"{DSIG}\">{info}");
    let value = Base64::encode_string(&super::sign_rsa_sha256(canonical.as_bytes()));
    let certificate = Base64::encode_string(&super::certificate_der("signer-rsa"));
    format!(
        "<ds:Signature xmlns:ds=\"{DSIG}\" Id=\"s\"><ds:SignedInfo>{info}\
         <ds:SignatureValue>{value}</ds:SignatureValue><ds:KeyInfo Id=\"k\"><ds:X509Data>\
         <ds:X509Certificate>{certificate}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>\
         {objects}</ds:Signature>"
    )
}

/// The one report of `xml` at `context`.
pub fn report(xml: &str, context: &Context<'_>) -> SignatureReport {
    let report = Document::open(xml.as_bytes()).unwrap().validate(context);
    let [report] = report.signatures() else {
        panic!("one signature expected")
    };
    report.clone()
}

/// `xml`, whose one signature rades made with `signer-rsa`, signed again after changing its
/// `ds:SignedInfo`.
pub fn sign_again(xml: &str) -> String {
    let between = |start: &str, end: &str| {
        let (_, rest) = xml.split_once(start).unwrap();
        rest.split_once(end).unwrap().0
    };
    let info = between("<ds:SignedInfo>", "</ds:SignedInfo>");
    let canonical = format!("<ds:SignedInfo xmlns:ds=\"{DSIG}\">{info}</ds:SignedInfo>");
    let value = between("<ds:SignatureValue", "</ds:SignatureValue>");
    let (_, value) = value.split_once('>').unwrap();
    let signed = Base64::encode_string(&super::sign_rsa_sha256(canonical.as_bytes()));
    xml.replacen(value, &signed, 1)
}
