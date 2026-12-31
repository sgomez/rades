//! The `ASiCManifest`s of an ASiC-E, by the signature file each names.

#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};

use super::super::asic_manifest::{AsicManifest, ObjectReference};
use super::super::{Container, SignatureFile, SignatureKind, names};
use crate::cades::{DecodedSignature, Signer};
use crate::time_stamp::TimeStampToken;
use crate::validation::{
    Context, DigestCheck, Digested, Finding, FindingKind, FormatFault, HashFunction, InputContext,
    ManifestCoverage, Material, Reached, ReferenceCoverage, SignedObject, Terms, TimeStampReport,
    ValidationReport, extend_within, judge_hash, judge_other, judge_token,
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
    /// Gives each signer of `report` the findings of its manifest, those at its place in `each`, or
    /// says that they do not fit.
    fn add<'f>(
        &mut self,
        report: &mut ValidationReport,
        each: impl Iterator<Item = &'f Faults>,
        context: &Context<'_>,
    ) {
        let past = past_the_limit(context);
        let each = each.map(|faults| (&faults.findings[..], faults.octets));
        report.add_to_each_within(each, &mut self.0, &past);
    }
}

fn past_the_limit(context: &Context<'_>) -> Finding {
    let object = SignedObject::Content;
    context.finding(FindingKind::WorkLimitReached { object })
}

/// The findings of a manifest and what they take.
struct Faults {
    findings: Vec<Finding>,
    octets: usize,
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
        FindingKind::FormatFailure {
            fault: FormatFault::NonconformantAsicManifest { name },
        } => name.len(),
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
    conforms: bool,
    objects: Vec<ObjectReference>,
    /// Its bytes, which the signature is over.
    pub(super) content: &'f Digested<'a>,
}

impl Naming<'_, '_> {
    /// What is weak by `terms` or unsupported in its digest algorithms, each once.
    fn algorithm_faults(&self, terms: Terms) -> impl Iterator<Item = FindingKind> {
        let mut seen = HashSet::new();
        let algorithms = self.objects.iter().filter_map(|o| o.algorithm.as_deref());
        algorithms
            .filter(move |&uri| seen.insert(uri))
            .filter_map(move |uri| {
                judge_hash(xades::hash_function(uri), Material::MessageDigest, terms)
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

    /// What is wrong with it and with the files it lists, of which `coverage` has the digests.
    fn faults(&self, coverage: &ManifestCoverage, context: &Context<'_>) -> Faults {
        let nonconformant = (!self.conforms).then(|| FindingKind::FormatFailure {
            fault: FormatFault::NonconformantAsicManifest {
                name: self.name.to_owned(),
            },
        });
        let kinds = nonconformant.into_iter().chain(faults(coverage));
        let kinds = kinds.chain(self.algorithm_faults(context.terms()));
        let findings: Vec<_> = kinds.map(|kind| context.finding(kind)).collect();
        Faults {
            octets: findings.iter().map(|f| octets(f.kind())).sum(),
            findings,
        }
    }
}

/// The place in `naming` of the manifest of each signer: the first whose digest it carries, or else
/// the first of all.
fn chosen(signers: &[Signer], naming: &[Naming<'_, '_>]) -> Vec<usize> {
    let mut places: HashMap<HashFunction, HashMap<&[u8], usize>> = HashMap::new();
    let of = |signer: &Signer| {
        let (hash, digest) = signer.carried_digest()?;
        let places = places.entry(hash).or_insert_with(|| {
            let digests = naming.iter().map(|m| m.content.digest(hash));
            // Reversed, so that the first of those with the same digest stays.
            digests
                .enumerate()
                .rev()
                .map(|(at, digest)| (digest, at))
                .collect()
        });
        places.get(digest).copied()
    };
    let places = signers.iter().map(of);
    places.map(Option::unwrap_or_default).collect()
}

/// Validates each signer over the manifest of `naming` whose digest it carries, or over the first if
/// it matches none; `coverages` has what each lists.
pub(super) fn validate_cades(
    decoded: &DecodedSignature,
    naming: &[Naming<'_, '_>],
    coverages: &[ManifestCoverage],
    left: &mut FindingsLeft,
    context: &InputContext<'_>,
) -> ValidationReport {
    let chosen = chosen(decoded.signers(), naming);
    let signed = chosen.iter().map(|&of| naming.get(of).map(|m| m.content));
    let mut report = decoded.validate_over(signed, context);
    if let Some(finding) = ambiguity(naming, context) {
        report.add_to_signatures(&finding);
    }
    let faults = naming.iter().zip(coverages);
    let faults: Vec<_> = faults.map(|(m, c)| m.faults(c, context)).collect();
    let each = chosen.iter().filter_map(|&of| faults.get(of));
    left.add(&mut report, each, context);
    report
}

/// The finding of a file that several manifests name.
fn ambiguity(naming: &[Naming<'_, '_>], context: &Context<'_>) -> Option<Finding> {
    let fault = FormatFault::SeveralAsicManifests;
    (naming.len() > 1).then(|| context.finding(FindingKind::FormatFailure { fault }))
}

/// Whether the imprint of `token` is the digest of `octets`.
fn stamps(token: &TimeStampToken, octets: &Digested<'_>) -> bool {
    let imprint = token.imprint();
    HashFunction::from_oid(imprint.algorithm())
        .is_some_and(|hash| octets.digest(hash) == imprint.digest())
}

/// The report of a time-stamp file over the manifest of `naming` whose digest its imprint is, or
/// over the first if it matches none; `coverages` has what each lists.
pub(super) fn validate_time_stamp(
    token: Option<&TimeStampToken>,
    bytes: &[u8],
    naming: &[Naming<'_, '_>],
    coverages: &[ManifestCoverage],
    left: &mut FindingsLeft,
    context: &InputContext<'_>,
) -> TimeStampReport {
    let stamped = token.and_then(|t| naming.iter().position(|m| stamps(t, m.content)));
    let of = stamped.unwrap_or(0);
    let manifest = naming.get(of);
    let signed = manifest.map(|m| m.content);
    let mut report = match token {
        Some(token) => judge_token(token, &SignedObject::Content, signed, context),
        None => judge_other(bytes, context),
    };
    if let Some(finding) = ambiguity(naming, context) {
        report.amend(|findings| findings.push(finding));
    }
    if let Some((manifest, coverage)) = manifest.zip(coverages.get(of)) {
        let faults = manifest.faults(coverage, context);
        let past = past_the_limit(context);
        report.amend(|findings| {
            extend_within(
                findings,
                &faults.findings,
                faults.octets,
                &mut left.0,
                &past,
            );
        });
    }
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

/// The files that an `ASiCArchiveManifest` names, of which only its `SigReference` is read.
pub(super) fn named_by_archive<'a>(files: &Files<'a>) -> HashSet<&'a str> {
    let manifests = files.0.iter();
    let manifests = manifests.filter(|(name, _)| names::is_archive_manifest(name));
    manifests
        .filter_map(|(_, content)| AsicManifest::read(content.octets()).signature)
        .filter_map(|uri| files.referenced(&uri).map(|(name, _)| name))
        .collect()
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
