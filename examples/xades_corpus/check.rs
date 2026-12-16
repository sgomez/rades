//! Recomputes a signature's same-document references and verifies its value.

use crate::crypto::{self, Hash, Key};
use crate::xml::{DSIG, Document, NodeId, NodeSet, Transform, XmlError, reference_octets};

pub enum Outcome {
    Match,
    ReferenceFails(String),
    ValueFails,
    NoKey,
    UnsupportedTransform(String),
    UnsupportedAlgorithm(String),
}

pub struct Checked {
    pub outcome: Outcome,
    pub external: usize,
}

/// The reason of an engine error, without identifiers or offsets.
pub fn reason(error: &XmlError) -> String {
    match error {
        XmlError::Malformed { reason, .. } => format!("malformed xml: {reason}"),
        XmlError::MissingId(_) => "no element has the identifier".into(),
        XmlError::RepeatedId(_) => "repeated identifier".into(),
        XmlError::UnknownTransform(t) => {
            format!("transform {}", t.split(' ').next().unwrap_or_default())
        }
        XmlError::UnsupportedReference(u) => {
            format!("reference uri {}", u.split('(').next().unwrap_or_default())
        }
        other => other.to_string(),
    }
}

fn child(doc: &Document, parent: NodeId, local: &'static str) -> Option<NodeId> {
    doc.child_elements(parent, DSIG, local).next()
}

fn algorithm(doc: &Document, id: Option<NodeId>) -> String {
    id.and_then(|id| doc.element(id))
        .and_then(|e| e.attribute(None, "Algorithm"))
        .unwrap_or_default()
        .to_owned()
}

fn keys(doc: &Document, signature: NodeId) -> Vec<Key> {
    let Some(info) = child(doc, signature, "KeyInfo") else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    for node in doc.descendants(info) {
        if doc.is(node, DSIG, "X509Certificate") {
            keys.extend(crypto::base64(&doc.text(node)).and_then(|d| crypto::certificate_key(&d)));
        } else if doc.is(node, DSIG, "RSAKeyValue") {
            let part = |local| child(doc, node, local).and_then(|n| crypto::base64(&doc.text(n)));
            if let (Some(m), Some(e)) = (part("Modulus"), part("Exponent")) {
                keys.extend(crypto::rsa_key(&m, &e));
            }
        }
    }
    keys
}

pub fn check(doc: &Document, signature: NodeId) -> Checked {
    let mut external = 0;
    let outcome = outcome(doc, signature, &mut external);
    Checked { outcome, external }
}

fn outcome(doc: &Document, signature: NodeId, external: &mut usize) -> Outcome {
    let Some(info) = child(doc, signature, "SignedInfo") else {
        return Outcome::UnsupportedAlgorithm("no SignedInfo".into());
    };
    let method = child(doc, info, "CanonicalizationMethod");
    let Some(Ok(Transform::Canonicalize(c14n))) = method.map(|m| Transform::read(doc, m)) else {
        return Outcome::UnsupportedAlgorithm(algorithm(doc, method));
    };
    let signature_method = algorithm(doc, child(doc, info, "SignatureMethod"));
    let Some((scheme, hash)) = crypto::signature_method(&signature_method) else {
        return Outcome::UnsupportedAlgorithm(signature_method);
    };
    let keys = keys(doc, signature);
    if keys.is_empty() {
        return Outcome::NoKey;
    }
    let signed = doc.canonicalize(&NodeSet::subtree(info), &c14n);
    let value = child(doc, signature, "SignatureValue")
        .and_then(|v| crypto::base64(&doc.text(v)))
        .unwrap_or_default();
    if !keys
        .iter()
        .any(|k| crypto::verify(k, scheme, hash, &signed, &value))
    {
        if let [Key::Unsupported(what), ..] = keys.as_slice() {
            if keys.iter().all(|k| matches!(k, Key::Unsupported(_))) {
                return Outcome::UnsupportedAlgorithm(what.clone());
            }
        }
        return Outcome::ValueFails;
    }
    let mut failure = None;
    for reference in doc.child_elements(info, DSIG, "Reference") {
        let uri = doc
            .element(reference)
            .and_then(|e| e.attribute(None, "URI"));
        if !uri.is_some_and(|u| u.is_empty() || u.starts_with('#')) {
            *external += 1;
            continue;
        }
        let digest_method = algorithm(doc, child(doc, reference, "DigestMethod"));
        let Some(hash) = Hash::from_uri(&digest_method) else {
            return Outcome::UnsupportedAlgorithm(digest_method);
        };
        let expected =
            child(doc, reference, "DigestValue").and_then(|v| crypto::base64(&doc.text(v)));
        match reference_octets(doc, reference) {
            Err(XmlError::UnknownTransform(t)) => {
                return Outcome::UnsupportedTransform(
                    t.split(' ').next().unwrap_or_default().to_owned(),
                );
            }
            Err(error) => failure = failure.or(Some(reason(&error))),
            Ok(octets) if Some(hash.digest(&octets)) != expected => {
                failure = failure.or(Some("digest mismatch".into()));
            }
            Ok(_) => {}
        }
    }
    failure.map_or(Outcome::Match, Outcome::ReferenceFails)
}
