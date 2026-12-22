//! A XAdES signature written by hand over two elements, whose content time stamps can be anything.

use crate::common;
use crate::xades_validate::sha256;

use std::fmt::Write as _;

use base64ct::{Base64, Encoding as _};
use common::xades::{XADES_132, cert, property, x509_data};

pub(super) const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
pub(super) const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
pub(super) const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

/// The two signed elements in inclusive form, which has the `xmlns:x` of the root, and in the
/// exclusive one, which has not.
pub(super) const HELLO: &str = "<a xmlns:x=\"urn:x\" Id=\"a1\">Hello</a>";
pub(super) const WORLD: &str = "<b xmlns:x=\"urn:x\" Id=\"b1\">World</b>";
pub(super) const HELLO_EXCLUSIVE: &str = "<a Id=\"a1\">Hello</a>";
pub(super) const WORLD_EXCLUSIVE: &str = "<b Id=\"b1\">World</b>";

/// The `Id` and the `URI` of a reference, and the octets it digests.
pub(super) type Signs<'a> = (&'a str, &'a str, &'a str);

pub(super) const BOTH: [Signs<'_>; 2] = [("r1", "#a1", HELLO), ("r2", "#b1", WORLD)];

/// A XAdES signature by `signer`, claiming to sign at `claimed`, over what `objects` digest and
/// with more `SignedDataObjectProperties`.
pub(super) fn signed_by(signer: &str, claimed: &str, objects: &[Signs<'_>], stamps: &str) -> String {
    transformed_by(signer, claimed, objects, stamps, "")
}

/// [`signed_by`] with this `ds:Transform` in the first reference, which must leave its octets.
pub(super) fn transformed_by(
    signer: &str,
    claimed: &str,
    objects: &[Signs<'_>],
    stamps: &str,
    transform: &str,
) -> String {
    let certificate = property("SigningCertificateV2", &cert(XADES_132, signer, ""));
    let formats = objects.iter().fold(String::new(), |mut out, (id, ..)| {
        let _ = write!(
            out,
            "<xades:DataObjectFormat ObjectReference=\"#{id}\">\
             <xades:MimeType>text/plain</xades:MimeType></xades:DataObjectFormat>"
        );
        out
    });
    let body = property(
        "SignedSignatureProperties",
        &(property("SigningTime", claimed) + &certificate),
    ) + &property("SignedDataObjectProperties", &(formats + stamps));
    let properties = format!(
        "<xades:SignedProperties xmlns:ds=\"{DSIG}\" xmlns:x=\"urn:x\" xmlns:xades=\"{XADES_132}\" \
         Id=\"p\">{body}</xades:SignedProperties>"
    );
    let entry = |attributes: &str, transforms: &str, digest: &str| {
        format!(
            "<ds:Reference {attributes}>{transforms}<ds:DigestMethod Algorithm=\"{SHA256}\"></ds:DigestMethod>\
             <ds:DigestValue>{digest}</ds:DigestValue></ds:Reference>"
        )
    };
    let mut references = String::new();
    let mut transforms = match transform {
        "" => String::new(),
        _ => format!("<ds:Transforms>{transform}</ds:Transforms>"),
    };
    for (id, uri, octets) in objects {
        let attributes = format!("Id=\"{id}\" URI=\"{uri}\"");
        let transforms = std::mem::take(&mut transforms);
        references += &entry(&attributes, &transforms, &sha256(octets.as_bytes()));
    }
    references += &entry(
        "Type=\"http://uri.etsi.org/01903#SignedProperties\" URI=\"#p\"",
        "",
        &sha256(properties.as_bytes()),
    );
    let info = format!(
        "<ds:CanonicalizationMethod Algorithm=\"{C14N}\"></ds:CanonicalizationMethod>\
         <ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\">\
         </ds:SignatureMethod>{references}</ds:SignedInfo>"
    );
    let canonical = format!("<ds:SignedInfo xmlns:ds=\"{DSIG}\" xmlns:x=\"urn:x\">{info}");
    let value = common::sign_rsa_sha256_with(signer, canonical.as_bytes());
    format!(
        "<doc xmlns:x=\"urn:x\"><a Id=\"a1\">Hello</a><b Id=\"b1\">World</b>\
         <ds:Signature xmlns:ds=\"{DSIG}\" Id=\"sig\"><ds:SignedInfo>{info}\
         <ds:SignatureValue>{}</ds:SignatureValue><ds:KeyInfo>{}</ds:KeyInfo><ds:Object>\
         <xades:QualifyingProperties xmlns:xades=\"{XADES_132}\" Target=\"#sig\">\
         <xades:SignedProperties Id=\"p\">{body}</xades:SignedProperties>\
         </xades:QualifyingProperties></ds:Object></ds:Signature></doc>",
        Base64::encode_string(&value),
        x509_data(&[signer]),
    )
}

