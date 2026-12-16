//! Opens every distinct XML file under a directory and checks its signatures with the engine:
//! `cargo run --release --example xades_corpus <directory>`.

mod check;
mod crypto;

// The engine is private: `src/xml.rs` mirrored, so its files compile here too.
#[path = "../../src/xml"]
#[allow(dead_code, unused_imports)]
mod xml {
    mod base;
    mod c14n;
    mod encoding;
    mod error;
    mod insert;
    mod reader;
    mod transform;
    mod tree;

    pub(crate) use c14n::{Canonicalization, Method, NodeSet};
    pub(crate) use encoding::Encoding;
    pub(crate) use error::XmlError;
    pub(crate) use insert::Position;
    pub(crate) use transform::{Data, Transform, apply, reference_octets};
    pub(crate) use tree::{Attribute, Document, Element, Kind, Node, NodeId};

    pub(crate) const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
    pub(crate) const XML: &str = "http://www.w3.org/XML/1998/namespace";
    pub(crate) const XMLNS: &str = "http://www.w3.org/2000/xmlns/";
    pub(crate) const MAX_DEPTH: usize = 256;
    pub(crate) const MAX_ATTRIBUTES: usize = 200;
    pub(crate) const MAX_SIZE: usize = 64 << 20;
}

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use sha2::Digest as _;

use check::Outcome;
use xml::{DSIG, Document, NodeId};

fn files(dir: &Path, found: &mut BTreeSet<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, found);
        } else {
            found.insert(path);
        }
    }
}

fn is_markup(bytes: &[u8]) -> bool {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    bytes.first() == Some(&b'<')
}

/// The signature's own elements, those of nested signatures left out.
fn own(doc: &Document, signature: NodeId) -> impl Iterator<Item = NodeId> + '_ {
    doc.descendants(signature)
        .filter(move |&n| doc.ancestors(n).find(|&a| doc.is_signature(a)) == Some(signature))
}

fn generation(doc: &Document, signature: NodeId) -> String {
    let Some(qualifying) = own(doc, signature).find(|&n| {
        doc.element(n)
            .is_some_and(|e| e.local == "QualifyingProperties")
    }) else {
        return "plain XMLDSig".into();
    };
    let namespace = doc
        .element(qualifying)
        .and_then(|e| e.namespace.clone())
        .unwrap_or_default();
    let version = match namespace.as_str() {
        "http://uri.etsi.org/01903/v1.3.2#" => "1.3.2",
        "http://uri.etsi.org/01903/v1.2.2#" => "1.2.2",
        "http://uri.etsi.org/01903/v1.1.1#" => "1.1.1",
        DSIG => "XMLDSig namespace",
        _ => "other namespace",
    };
    let named = |names: [&str; 3]| {
        own(doc, signature).any(|n| {
            doc.element(n)
                .is_some_and(|e| names.contains(&e.local.as_str()))
        })
    };
    let kind = if named([
        "SigningCertificateV2",
        "SignerRoleV2",
        "SignatureProductionPlaceV2",
    ]) {
        "V2"
    } else if named([
        "SigningCertificate",
        "SignerRole",
        "SignatureProductionPlace",
    ]) {
        "v1"
    } else {
        "no versioned property"
    };
    format!("{version} {kind}")
}

fn main() {
    let dir = std::env::args().nth(1).expect("a directory");
    let mut paths = BTreeSet::new();
    files(Path::new(&dir), &mut paths);
    let mut seen = BTreeSet::new();
    let mut totals: BTreeMap<String, usize> = BTreeMap::new();
    let mut count = |what: String| *totals.entry(what).or_default() += 1;
    for path in paths {
        let bytes = std::fs::read(&path).unwrap();
        if !is_markup(&bytes) || !seen.insert(sha2::Sha256::digest(&bytes)) {
            continue;
        }
        count("1 files distinct".into());
        let doc = match Document::parse(&bytes) {
            Ok(doc) => doc,
            Err(error) => {
                count(format!("1 files refused: {}", check::reason(&error)));
                continue;
            }
        };
        count("1 files opened".into());
        let signatures: Vec<NodeId> = doc
            .descendants(Document::document_node())
            .filter(|&n| doc.is_signature(n))
            .collect();
        if !signatures.is_empty() {
            count("1 files signed".into());
        }
        for signature in signatures {
            count("2 signatures".into());
            if doc.ancestors(signature).any(|a| doc.is_signature(a)) {
                count("2 signatures countersigning".into());
            }
            count(format!("2 signatures {}", generation(&doc, signature)));
            let checked = check::check(&doc, signature);
            if checked.external > 0 {
                count("3 with external references (not resolved)".into());
            }
            count(match checked.outcome {
                Outcome::Match => "3 value and all same-document references match".into(),
                Outcome::ReferenceFails(why) => {
                    format!("3 value matches, a reference fails: {why}")
                }
                Outcome::ValueFails => "3 value fails".into(),
                Outcome::NoKey => "3 no key".into(),
                Outcome::UnsupportedTransform(t) => format!("3 unsupported transform: {t}"),
                Outcome::UnsupportedAlgorithm(a) => format!("3 unsupported algorithm: {a}"),
            });
        }
    }
    for (what, n) in totals {
        println!("{n:>5}  {what}");
    }
}
