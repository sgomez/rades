//! The report of an ASiC container: one entry per signature file.

use super::{ManifestCoverage, TimeStampReport, ValidationReport};

/// What validation found of each signature file of a container, which has no verdict of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerReport {
    files: Vec<SignatureFileReport>,
}

impl ContainerReport {
    pub(crate) fn new(files: Vec<SignatureFileReport>) -> Self {
        Self { files }
    }

    /// The signature and time stamp files, in archive order; an `ASiCManifest` is neither.
    #[must_use]
    pub fn files(&self) -> &[SignatureFileReport] {
        &self.files
    }
}

/// The entry of one signature file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureFileReport {
    name: String,
    manifests: Vec<ManifestCoverage>,
    report: FileReport,
}

impl SignatureFileReport {
    pub(crate) fn new(name: &str, manifests: Vec<ManifestCoverage>, report: FileReport) -> Self {
        Self {
            name: name.to_owned(),
            manifests,
            report,
        }
    }

    /// Its name in the container.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The `ASiCManifest`s that name it, in archive order, normally one: what a CAdES signature or a
    /// time stamp of an ASiC-E covers. Empty for XAdES and in an ASiC-S.
    #[must_use]
    pub fn manifests(&self) -> &[ManifestCoverage] {
        &self.manifests
    }

    /// What was found in it.
    #[must_use]
    pub fn report(&self) -> &FileReport {
        &self.report
    }
}

/// What was found in a signature file, by its format.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[expect(clippy::large_enum_variant, reason = "one per signature file")]
pub enum FileReport {
    /// The signer tree of a CAdES signature.
    Cades(ValidationReport),
    /// A time-stamp token.
    TimeStamp(TimeStampReport),
    /// The signatures and countersignatures of a XAdES signature file.
    Xades(ValidationReport),
}
