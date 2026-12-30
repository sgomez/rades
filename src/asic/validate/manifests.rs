//! The `ASiCManifest`s of an ASiC-E, by the signature file each names.

use std::collections::HashMap;

use super::super::asic_manifest::{AsicManifest, ObjectReference};
use super::super::{Container, SignatureFile, SignatureKind, names};
use crate::cades::{DecodedSignature, Signer};
use crate::validation::{
    Context, DigestCheck, Digested, Finding, FindingKind, FormatFault, ManifestCoverage, Reached,
    ReferenceCoverage, SignedObject, ValidationReport,
};
use crate::xades;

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
    conforms: bool,
    objects: Vec<ObjectReference>,
    /// Its bytes, which the signature is over.
    pub(super) content: &'f Digested<'a>,
}

impl Naming<'_, '_> {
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

    /// What is wrong with it and with the files it lists, of which `coverage` has the digests.
    fn faults(&self, coverage: &ManifestCoverage) -> Vec<FindingKind> {
        let nonconformant = (!self.conforms).then(|| FindingKind::FormatFailure {
            fault: FormatFault::NonconformantAsicManifest {
                name: self.name.to_owned(),
            },
        });
        nonconformant.into_iter().chain(faults(coverage)).collect()
    }
}

/// Validates each signer over the manifest of `naming` whose digest it carries, or over the first if
/// it matches none; `coverages` has what each lists.
pub(super) fn validate_cades(
    decoded: &DecodedSignature,
    naming: &[Naming<'_, '_>],
    coverages: &[ManifestCoverage],
    context: &Context<'_>,
) -> ValidationReport {
    let of = |signer: &Signer| {
        let carried = |m: &Naming<'_, '_>| signer.carries_digest_of(m.content) == Some(true);
        naming.iter().position(carried).unwrap_or(0)
    };
    let signed = |signer: &Signer| naming.get(of(signer)).map(|m| m.content);
    let mut report = decoded.validate_over(signed, context);
    if naming.len() > 1 {
        let fault = FormatFault::SeveralAsicManifests;
        report.add_to_signatures(&context.finding(FindingKind::FormatFailure { fault }));
    }
    let faults = naming.iter().zip(coverages).map(|(manifest, coverage)| {
        let kinds = manifest.faults(coverage).into_iter();
        kinds.map(|kind| context.finding(kind)).collect()
    });
    let faults: Vec<Vec<Finding>> = faults.collect();
    let each = decoded
        .signers()
        .iter()
        .map(|signer| faults.get(of(signer)));
    report.add_to_each(each.map(|faults| faults.map_or(&[][..], Vec::as_slice)));
    report
}

/// What is wrong with the files a manifest lists.
fn faults(coverage: &ManifestCoverage) -> impl Iterator<Item = FindingKind> {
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
                conforms: manifest.conforms,
                objects: manifest.objects,
                content,
            });
        }
    }
    naming
}
