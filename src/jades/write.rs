//! The JSON of the header members rades writes, from the shared types (TS 119 182-1, 5.2).

use base64ct::{Base64, Encoding as _};

use crate::json::insert::string;
use crate::json::to_base64url;
use crate::{
    CommitmentTypeIndication, DigestAlgorithm, DisplayText, DocSpecification, Error,
    ExplicitPolicy, PolicyDocument, PolicyHashAlgorithm, PolicyIdentifier, PolicyQualifier,
    SignaturePolicyStore, SignerAttributesV2, SignerLocation,
};

pub(super) const SIG_D_BY_URI: &str = "http://uri.etsi.org/19182/ObjectIdByURI";
pub(super) const SIG_D_BY_URI_HASH: &str = "http://uri.etsi.org/19182/ObjectIdByURIHash";

/// A JSON object of members whose values are JSON already written.
pub(super) fn object<'a>(members: impl IntoIterator<Item = (&'a str, String)>) -> String {
    let members: Vec<String> = members
        .into_iter()
        .map(|(name, value)| format!("{}:{value}", string(name)))
        .collect();
    format!("{{{}}}", members.join(","))
}

/// A JSON array of values already written.
pub(super) fn array(values: impl IntoIterator<Item = String>) -> String {
    format!("[{}]", values.into_iter().collect::<Vec<_>>().join(","))
}

pub(super) fn strings<S: AsRef<str>>(values: impl IntoIterator<Item = S>) -> String {
    array(values.into_iter().map(|v| string(v.as_ref())))
}

/// The digest names JAdES writes: `S256`, `S3-256`, ….
pub(super) fn digest_name(algorithm: DigestAlgorithm) -> &'static str {
    match algorithm {
        DigestAlgorithm::Sha256 => "S256",
        DigestAlgorithm::Sha384 => "S384",
        DigestAlgorithm::Sha512 => "S512",
        DigestAlgorithm::Sha3_256 => "S3-256",
        DigestAlgorithm::Sha3_384 => "S3-384",
        DigestAlgorithm::Sha3_512 => "S3-512",
    }
}

pub(super) fn digest_from_name(name: &str) -> Option<DigestAlgorithm> {
    DigestAlgorithm::ALL
        .into_iter()
        .find(|algorithm| digest_name(*algorithm) == name)
}

/// A media type as `cty` and `ctys` write it: without `application/` when no other `/` follows
/// (RFC 7515, section 4.1.10).
pub(super) fn short_media_type(media_type: &str) -> &str {
    match media_type.strip_prefix("application/") {
        Some(rest) if !rest.contains('/') => rest,
        _ => media_type,
    }
}

/// `x5t#o`: a digest of the certificate.
pub(super) fn certificate_digest(algorithm: DigestAlgorithm, der: &[u8]) -> String {
    object([
        ("digAlg", string(digest_name(algorithm))),
        ("digVal", string(&to_base64url(&algorithm.digest(der)))),
    ])
}

fn urn(oid: crate::ObjectIdentifier) -> String {
    format!("urn:oid:{oid}")
}

/// `sigPId`.
pub(super) fn policy(policy: &ExplicitPolicy) -> Result<String, Error> {
    let id = match policy.identifier() {
        PolicyIdentifier::Oid(oid) | PolicyIdentifier::Both { oid, .. } => urn(*oid),
        PolicyIdentifier::Uri(uri) => uri.clone(),
    };
    let PolicyHashAlgorithm::Digest(algorithm) = policy.hash_algorithm() else {
        return Err(Error::JadesPolicyHash(policy.hash_algorithm()));
    };
    if policy.hash().len() != algorithm.output_len() {
        return Err(Error::PolicyHashLength {
            algorithm: policy.hash_algorithm(),
            expected: algorithm.output_len(),
            actual: policy.hash().len(),
        });
    }
    let mut members = vec![
        ("id", object([("id", string(&id))])),
        ("digAlg", string(digest_name(algorithm))),
        ("digVal", string(&to_base64url(policy.hash()))),
    ];
    if !policy.qualifiers().is_empty() {
        members.push((
            "sigPQuals",
            array(policy.qualifiers().iter().map(qualifier)),
        ));
    }
    Ok(object(members))
}

fn text(text: &DisplayText) -> &str {
    match text {
        DisplayText::Visible(text) | DisplayText::Bmp(text) | DisplayText::Utf8(text) => text,
    }
}

fn specification(specification: &DocSpecification) -> String {
    let id = match specification {
        DocSpecification::Oid(oid) => urn(*oid),
        DocSpecification::Uri(uri) => uri.clone(),
    };
    object([("id", string(&id))])
}

fn qualifier(qualifier: &PolicyQualifier) -> String {
    match qualifier {
        PolicyQualifier::Spuri(uri) => object([("spURI", string(uri))]),
        PolicyQualifier::UserNotice(notice) => {
            let mut members = Vec::new();
            if let Some(reference) = &notice.notice_ref {
                let numbers = reference.notice_numbers.iter().map(u32::to_string);
                members.push((
                    "noticeRef",
                    object([
                        ("organization", string(text(&reference.organization))),
                        ("noticeNumbers", array(numbers)),
                    ]),
                ));
            }
            if let Some(explicit) = &notice.explicit_text {
                members.push(("explText", string(text(explicit))));
            }
            object([("spUserNotice", object(members))])
        }
        PolicyQualifier::DocSpecification(spec) => object([("spDSpec", specification(spec))]),
    }
}

/// `srCms`; a type is named by its URI, or by its OID as a URN.
pub(super) fn commitments(indications: &[CommitmentTypeIndication]) -> Result<String, Error> {
    let entries = indications
        .iter()
        .map(|indication| {
            if !indication.qualifiers().is_empty() {
                return Err(Error::CommitmentQualifierInJades);
            }
            let kind = indication.commitment_type();
            let id = kind
                .uri()
                .map(str::to_owned)
                .or_else(|| kind.oid().map(urn))
                .ok_or(Error::CommitmentTypeWithoutUri)?;
            Ok(object([("commId", object([("id", string(&id))]))]))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(array(entries))
}

/// `sigPl`: the postal address lines as `streetAddress`, `addressRegion` and `postalCode`.
pub(super) fn place(location: &SignerLocation) -> Result<String, Error> {
    location.to_der()?;
    let lines = location.postal_address_lines().unwrap_or_default();
    if lines.len() > 3 {
        return Err(Error::JadesPostalAddressLines {
            actual: lines.len(),
        });
    }
    let line = |i: usize| lines.get(i).map(String::as_str);
    let members = [
        ("addressCountry", location.country_name()),
        ("addressLocality", location.locality_name()),
        ("addressRegion", line(1)),
        ("postalCode", line(2)),
        ("streetAddress", line(0)),
    ];
    Ok(object(
        members
            .into_iter()
            .filter_map(|(name, value)| Some((name, string(value?)))),
    ))
}

/// `srAts` with the claimed roles as text, which is not encoded (`binary`, RFC 2045).
pub(super) fn attributes(attributes: &SignerAttributesV2) -> Result<String, Error> {
    attributes.to_der()?;
    let claimed = object([
        ("mediaType", string("text/plain")),
        ("encoding", string("binary")),
        ("qVals", strings(attributes.roles())),
    ]);
    Ok(object([("claimed", array([claimed]))]))
}

/// A time stamp container, `adoTst` or `sigTst`, of one DER token.
pub(super) fn time_stamp(token: &[u8]) -> String {
    let token = object([("val", string(&Base64::encode_string(token)))]);
    object([("tstTokens", array([token]))])
}

/// `sigPSt`.
pub(super) fn policy_store(store: &SignaturePolicyStore) -> String {
    let document = match store.document() {
        PolicyDocument::Encoded(document) => ("sigPolDoc", Base64::encode_string(document)),
        PolicyDocument::LocalUri(uri) => ("sigPolLocalURI", uri.clone()),
    };
    object([
        (document.0, string(&document.1)),
        ("spDSpec", specification(store.specification())),
    ])
}

/// An `etsiU` element: `{name: value}`, in clear or as a base64url string.
pub(super) fn component(name: &str, value: &str, clear: bool) -> String {
    let json = format!("{}:{value}", string(name));
    let json = format!("{{{json}}}");
    if clear {
        json
    } else {
        string(&to_base64url(json.as_bytes()))
    }
}
