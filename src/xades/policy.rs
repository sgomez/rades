//! The `SignaturePolicyIdentifier` signed property (EN 319 132-1, section 5.2.9).

use std::fmt::Write as _;

use base64ct::{Base64, Encoding};

use super::signature::escape;
use crate::{
    DisplayText, DocSpecification, Error, ExplicitPolicy, PolicyHashAlgorithm, PolicyIdentifier,
    PolicyQualifier, UserNotice,
};

const SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";

fn text(display: &DisplayText) -> String {
    let (DisplayText::Visible(text) | DisplayText::Bmp(text) | DisplayText::Utf8(text)) = display;
    escape(text, false)
}

fn notice(notice: &UserNotice) -> String {
    let mut out = String::from("<xades:SPUserNotice>");
    if let Some(reference) = &notice.notice_ref {
        let _ = write!(
            out,
            "<xades:NoticeRef><xades:Organization>{}</xades:Organization><xades:NoticeNumbers>",
            text(&reference.organization)
        );
        for number in &reference.notice_numbers {
            let _ = write!(out, "<xades:int>{number}</xades:int>");
        }
        out.push_str("</xades:NoticeNumbers></xades:NoticeRef>");
    }
    if let Some(explicit) = &notice.explicit_text {
        let _ = write!(
            out,
            "<xades:ExplicitText>{}</xades:ExplicitText>",
            text(explicit)
        );
    }
    out.push_str("</xades:SPUserNotice>");
    out
}

fn qualifier(qualifier: &PolicyQualifier) -> String {
    let inner = match qualifier {
        PolicyQualifier::Spuri(uri) => format!("<xades:SPURI>{}</xades:SPURI>", escape(uri, false)),
        PolicyQualifier::UserNotice(user) => notice(user),
        PolicyQualifier::DocSpecification(specification) => {
            let identifier = match specification {
                DocSpecification::Oid(oid) => format!("urn:oid:{oid}"),
                DocSpecification::Uri(uri) => escape(uri, false),
            };
            format!(
                "<xades:SPDocSpecification><xades:Identifier>{identifier}</xades:Identifier>\
                 </xades:SPDocSpecification>"
            )
        }
    };
    format!("<xades:SigPolicyQualifier>{inner}</xades:SigPolicyQualifier>")
}

/// `<xades:SignaturePolicyIdentifier>` for an explicit policy.
///
/// An OID is written as a URN; a URI alone as the URI. With both, the identifier is the OID and
/// the URI is an `SPURI` qualifier, unless the policy already has one for it.
pub(super) fn property(policy: &ExplicitPolicy) -> Result<String, Error> {
    let expected = policy.hash_algorithm().output_len();
    if policy.hash().len() != expected {
        return Err(Error::PolicyHashLength {
            algorithm: policy.hash_algorithm(),
            expected,
            actual: policy.hash().len(),
        });
    }
    let (identifier, extra_uri) = match policy.identifier() {
        PolicyIdentifier::Oid(oid) => (format!("urn:oid:{oid}"), None),
        PolicyIdentifier::Uri(uri) => (escape(uri, false), None),
        PolicyIdentifier::Both { oid, uri } => (format!("urn:oid:{oid}"), Some(uri.as_str())),
    };
    let method = match policy.hash_algorithm() {
        PolicyHashAlgorithm::Sha1 => SHA1,
        PolicyHashAlgorithm::Digest(digest) => super::uri::digest(digest),
    };
    let mut qualifiers: Vec<String> = Vec::new();
    if let Some(uri) = extra_uri {
        if !policy
            .qualifiers()
            .iter()
            .any(|q| matches!(q, PolicyQualifier::Spuri(given) if given == uri))
        {
            qualifiers.push(qualifier(&PolicyQualifier::Spuri(uri.to_owned())));
        }
    }
    qualifiers.extend(policy.qualifiers().iter().map(qualifier));
    let qualifiers = if qualifiers.is_empty() {
        String::new()
    } else {
        format!(
            "<xades:SigPolicyQualifiers>{}</xades:SigPolicyQualifiers>",
            qualifiers.concat()
        )
    };
    Ok(format!(
        "<xades:SignaturePolicyIdentifier><xades:SignaturePolicyId><xades:SigPolicyId>\
         <xades:Identifier>{identifier}</xades:Identifier></xades:SigPolicyId>\
         <xades:SigPolicyHash><ds:DigestMethod Algorithm=\"{method}\"></ds:DigestMethod>\
         <ds:DigestValue>{}</ds:DigestValue></xades:SigPolicyHash>{qualifiers}\
         </xades:SignaturePolicyId></xades:SignaturePolicyIdentifier>",
        Base64::encode_string(policy.hash())
    ))
}
