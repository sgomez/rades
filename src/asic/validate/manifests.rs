//! The `ASiCManifest`s of an ASiC-E, by the signature file each names.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use super::super::asic_manifest::{AsicManifest, ObjectReference};
use super::super::{Container, SignatureFile, SignatureKind, names};
use crate::validation::{
    Context, DigestCheck, Digested, Finding, FindingKind, ManifestCoverage, Material, Reached,
    ReferenceCoverage, SignedObject, ValidationReport, judge_hash,
};
use crate::xades;

/// The octets that the findings of all the manifests of a container may take in its report, as
/// each signer has a copy of those of its manifest.
const FINDINGS_LIMIT: usize = 1 << 22;

/// What is left of [`FINDINGS_LIMIT`].
pub(super) struct FindingsLeft(usize);

impl Default for FindingsLeft {
    fn default() -> Self {
        Self(FINDINGS_LIMIT)
    }
}

impl FindingsLeft {
    /// Gives each signer of `report` the findings of its manifest, or says that they do not fit.
    pub(super) fn add(
        &mut self,
        report: &mut ValidationReport,
        kinds: impl Iterator<Item = FindingKind>,
        context: &Context<'_>,
    ) {
        let findings: Vec<Finding> = kinds.map(|kind| context.finding(kind)).collect();
        let octets = findings.iter().map(|f| octets(f.kind())).sum();
        let object = SignedObject::Content;
        let past = context.finding(FindingKind::WorkLimitReached { object });
        report.add_to_signatures_within(&findings, octets, &mut self.0, &past);
    }
}

/// What a finding of a manifest takes, its text included.
fn octets(kind: &FindingKind) -> usize {
    let text = match kind {
        FindingKind::HashFailure {
            object: SignedObject::Reference { uri },
        }
        | FindingKind::SignedDataNotFound {
            object: SignedObject::Reference { uri },
        } => uri.len(),
        FindingKind::WeakAlgorithm { algorithm, .. }
        | FindingKind::UnsupportedAlgorithm { algorithm, .. } => algorithm.len(),
        _ => 0,
    };
    size_of::<Finding>() + text
}

/// Every file a manifest can list, by name.
pub(super) struct Files<'a>(HashMap<&'a str, Digested<'a>>);

impl<'a> Files<'a> {
    pub(super) fn of(container: &'a Container) -> Self {
        let files = container.files();
        Self(
            files
                .map(|e| (e.name.as_str(), Digested::new(&e.content)))
                .collect(),
        )
    }

    /// The name and content of the file a reference points at (A.6).
    fn referenced(&self, uri: &str) -> Option<(&'a str, &Digested<'a>)> {
        let (name, content) = self.0.get_key_value(names::from_uri(uri)?.as_str())?;
        Some((name, content))
    }

    fn check(&self, reference: &ObjectReference) -> DigestCheck {
        let Some((_, content)) = self.referenced(&reference.uri) else {
            return DigestCheck::NotFound;
        };
        let algorithm = reference.algorithm.as_deref();
        let hash = algorithm.and_then(|uri| xades::hash_function(uri).ok());
        match (hash, &reference.digest) {
            (Some(hash), Some(digest)) if content.digest(hash) == digest => DigestCheck::Matches,
            (Some(_), Some(_)) => DigestCheck::Differs,
            _ => DigestCheck::NotChecked,
        }
    }
}

/// A manifest that names a signature file.
pub(super) struct Naming<'f, 'a> {
    name: &'a str,
    objects: Vec<ObjectReference>,
    /// Its bytes, which the signature is over.
    pub(super) content: &'f Digested<'a>,
}

impl Naming<'_, '_> {
    /// What is weak at `now` or unsupported in its digest algorithms, each once.
    pub(super) fn algorithm_faults(&self, now: Duration) -> impl Iterator<Item = FindingKind> {
        let mut seen = HashSet::new();
        let algorithms = self.objects.iter().filter_map(|o| o.algorithm.as_deref());
        algorithms
            .filter(move |&uri| seen.insert(uri))
            .filter_map(move |uri| {
                judge_hash(xades::hash_function(uri), Material::MessageDigest, now)
            })
    }

    /// What it lists, each file against its digest.
    pub(super) fn coverage(&self, files: &Files<'_>) -> ManifestCoverage {
        let references = self.objects.iter().map(|reference| ReferenceCoverage {
            uri: Some(reference.uri.clone()),
            reached: Reached::ExternalDocument,
            digest: files.check(reference),
        });
        ManifestCoverage {
            name: self.name.to_owned(),
            references: references.collect(),
        }
    }
}

/// What is wrong with the files a manifest lists.
pub(super) fn faults(coverage: &ManifestCoverage) -> impl Iterator<Item = FindingKind> {
    coverage.references.iter().filter_map(|reference| {
        let object = || SignedObject::Reference {
            uri: reference.uri.clone().unwrap_or_default(),
        };
        match reference.digest {
            DigestCheck::Differs => Some(FindingKind::HashFailure { object: object() }),
            DigestCheck::NotFound => Some(FindingKind::SignedDataNotFound { object: object() }),
            DigestCheck::Matches | DigestCheck::NotChecked => None,
        }
    })
}

/// The manifests that name each file, in archive order.
pub(super) fn naming<'f, 'a>(
    files: &'f Files<'a>,
    signature_files: &[SignatureFile<'a>],
) -> HashMap<&'a str, Vec<Naming<'f, 'a>>> {
    let mut naming: HashMap<_, Vec<_>> = HashMap::new();
    for file in signature_files {
        if file.kind() != SignatureKind::AsicManifest {
            continue;
        }
        let manifest = AsicManifest::read(file.bytes());
        let signature = manifest.signature.and_then(|uri| files.referenced(&uri));
        if let (Some((signature, _)), Some(content)) = (signature, files.0.get(file.name())) {
            naming.entry(signature).or_default().push(Naming {
                name: file.name(),
                objects: manifest.objects,
                content,
            });
        }
    }
    naming
}
