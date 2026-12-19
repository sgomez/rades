//! Countersigning (O-10): a `cSig` over the raw octets of a signature value, appended to that
//! signature's `etsiU` in its mode; a compact JWS becomes flattened to carry it.

use super::open::base64url as decode;
use super::{Encoding, Jws, Options, Payload, PendingSignature, Serialization, rewrite};
use crate::cades::SignerPath;
use crate::json::{self, Kind, Value, array, base64url, object, string};
use crate::{Certificate, Error, SignatureAlgorithm, SigningTime};

impl Jws {
    /// Phase 1 of B-B countersignatures: one data to sign for each of `targets`, in that order,
    /// over the signature value of the signature it names.
    ///
    /// Targets are paths in the tree of [`Jws::signatures`] and
    /// [`Signature::countersignatures`](super::Signature::countersignatures). Each `cSig` is flattened JSON with a detached payload,
    /// the raw octets of that value, with its own `etsiU` for `sigPSt`, and is appended to its
    /// target's `etsiU`, base64url-encoded
    /// unless the components there are clear; a compact JWS becomes flattened. Nothing else
    /// changes but the `etsiU` component that holds a countersigned countersignature, written
    /// again around it.
    ///
    /// # Errors
    /// - [`Error::NotInCountersignature`] if `options` ask for `cty`, an unencoded payload or a
    ///   content time stamp, which describe a content a countersignature does not sign.
    /// - [`Error::NoCountersignatureTarget`] if `targets` is empty, and
    ///   [`Error::RepeatedCountersignatureTarget`] if it names a signature twice.
    /// - [`Error::SignerNotFound`] if the tree has no signature at a path.
    /// - [`Error::DefectiveSignature`] or [`Error::HttpHeadersSigD`] if a target, or a signature
    ///   on its path, has a defect or an `HttpHeaders` `sigD`; `signature` is the position of the
    ///   signature at the top of the path.
    /// - The errors of [`sign`](super::sign) about the certificate, the algorithm and the options.
    pub fn countersign(
        &self,
        targets: &[SignerPath],
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        for (attribute, is_set) in [
            ("cty", options.media_type().is_some()),
            ("b64", options.is_unencoded_payload()),
            ("adoTst", !options.content_time_stamps().is_empty()),
        ] {
            if is_set {
                return Err(Error::NotInCountersignature { attribute });
            }
        }
        let mut pending = Vec::with_capacity(targets.len());
        for (position, target) in targets.iter().enumerate() {
            if targets[..position].contains(target) {
                return Err(Error::RepeatedCountersignatureTarget);
            }
            let signature = self.sound_target(target)?;
            pending.push(super::sign(
                Payload::Detached(signature.signature_value()),
                Serialization::Flattened,
                certificate,
                algorithm,
                signing_time,
                options,
            )?);
        }
        let mut pending = pending.into_iter();
        let first = pending.next().ok_or(Error::NoCountersignatureTarget)?;
        Ok(first.countersigning(
            pending.collect(),
            Countersigned {
                jws: self.source.clone(),
                targets: targets.to_vec(),
            },
        ))
    }
}

/// The JWS countersignatures go into, and where each goes.
#[derive(Debug, Clone)]
pub(super) struct Countersigned {
    jws: Vec<u8>,
    targets: Vec<SignerPath>,
}

impl Countersigned {
    /// The JWS with a `cSig` of `protected`, the `etsiU` of `components` and each of
    /// `signatures` appended to its target.
    pub(super) fn complete(
        self,
        protected: &str,
        components: &[String],
        signatures: &[String],
    ) -> Result<Vec<u8>, Error> {
        let mut jws = self.jws;
        let header = (!components.is_empty()).then(|| {
            let elements = array(components.iter().map(|c| string(c)));
            ("header", object([("etsiU", elements)]))
        });
        for (target, signature) in self.targets.iter().zip(signatures) {
            let members = [
                Some(("protected", string(protected))),
                header.clone(),
                Some(("signature", string(signature))),
            ];
            let csig = object(members.into_iter().flatten());
            let component = object([("cSig", csig)]);
            jws = insert(&jws, target, &component)?;
        }
        Ok(jws)
    }
}

pub(super) fn insert(jws: &[u8], target: &SignerPath, component: &str) -> Result<Vec<u8>, Error> {
    if jws
        .first()
        .is_some_and(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b))
    {
        return rewrite::flattened(jws, &new_header(component));
    }
    let root = json::parse(jws)?;
    let signature = match root.get("signatures").and_then(Value::as_array) {
        Some(entries) => entries.get(target.signer).ok_or(Error::SignerNotFound {
            signer: target.signer,
            signers: entries.len(),
        })?,
        None => &root,
    };
    append(jws, signature, &target.countersignatures, component)
}

/// `{"etsiU":[…]}` with `component` as its one base64url element.
fn new_header(component: &str) -> String {
    object([("etsiU", array([element(component, Encoding::Base64Url)]))])
}

fn element(component: &str, encoding: Encoding) -> String {
    match encoding {
        Encoding::Base64Url => string(&base64url(component.as_bytes())),
        Encoding::Clear => component.to_owned(),
    }
}

fn splice(text: &[u8], at: usize, inserted: &str) -> Vec<u8> {
    [&text[..at], inserted.as_bytes(), &text[at..]].concat()
}

/// `text` with `component` appended to the `etsiU` of the signature whose members are `signature`,
/// or of its countersignature at `path`.
fn append(
    text: &[u8],
    signature: &Value,
    path: &[usize],
    component: &str,
) -> Result<Vec<u8>, Error> {
    let header = signature.get("header");
    let elements = header.and_then(|header| header.get("etsiU"));
    let Some((&position, rest)) = path.split_first() else {
        return Ok(match (header, elements.and_then(Value::as_array)) {
            (None, _) => {
                let member = format!(",\"header\":{}", new_header(component));
                splice(text, signature.span.end - 1, &member)
            }
            (Some(header), None) => {
                let comma = if header.as_object().unwrap_or_default().is_empty() {
                    ""
                } else {
                    ","
                };
                let member = format!(
                    "{comma}\"etsiU\":{}",
                    array([element(component, Encoding::Base64Url)])
                );
                splice(text, header.span.end - 1, &member)
            }
            (Some(_), Some(found)) => {
                let encoding = match found.first().map(|first| &first.kind) {
                    Some(Kind::Object(_)) => Encoding::Clear,
                    _ => Encoding::Base64Url,
                };
                let comma = if found.is_empty() { "" } else { "," };
                let end = elements.map_or(0, |elements| elements.span.end - 1);
                splice(
                    text,
                    end,
                    &format!("{comma}{}", element(component, encoding)),
                )
            }
        });
    };
    let mut seen = 0;
    for entry in elements.and_then(Value::as_array).unwrap_or_default() {
        let (encoding, json) = match &entry.kind {
            Kind::String(encoded) => (Encoding::Base64Url, decode(encoded, "etsiU component")?),
            _ => (Encoding::Clear, text[entry.span.clone()].to_vec()),
        };
        let value = json::parse(&json)?;
        let Some([(name, csig)]) = value.as_object() else {
            continue;
        };
        if name != "cSig" {
            continue;
        }
        if seen != position {
            seen += 1;
            continue;
        }
        let json = match &csig.kind {
            Kind::String(compact) => {
                let flattened = rewrite::flattened(compact.as_bytes(), &new_header(component))?;
                [&json[..csig.span.start], &flattened, &json[csig.span.end..]].concat()
            }
            _ => append(&json, csig, rest, component)?,
        };
        let written = match encoding {
            Encoding::Base64Url => string(&base64url(&json)).into_bytes(),
            Encoding::Clear => json,
        };
        return Ok([&text[..entry.span.start], &written, &text[entry.span.end..]].concat());
    }
    Err(Error::SignerNotFound {
        signer: position,
        signers: seen,
    })
}
