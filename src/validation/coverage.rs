//! What an XML signature covers of its document.

use crate::xades::LocatedElement;

/// What each reference of an XML signature reaches, and what the signature leaves out of the
/// document.
///
/// It is a fact and never a finding: signing only a part is legitimate, and only the consumer knows
/// which part it shows. Before showing something as signed, compare it with this: a reference that
/// [matches](DigestCheck::Matches) has to reach it, and no uncovered element may be in it. That the
/// signature itself verifies is for its findings to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coverage {
    pub(crate) references: Vec<ReferenceCoverage>,
    pub(crate) manifests: Vec<Vec<ReferenceCoverage>>,
    pub(crate) uncovered: Vec<LocatedElement>,
}

impl Coverage {
    /// The references of the signature, in order; that to its own signed properties is one of them.
    #[must_use]
    pub fn references(&self) -> &[ReferenceCoverage] {
        &self.references
    }

    /// The members of each signed `ds:Manifest`, in order; one with no members is left out, and so
    /// is a manifest inside a manifest.
    #[must_use]
    pub fn manifests(&self) -> &[Vec<ReferenceCoverage>] {
        &self.manifests
    }

    /// The largest elements that this signature leaves out after its transforms, in document order,
    /// even if another signature covers them.
    ///
    /// Covered is what a reference or a manifest member that rades could evaluate reaches, whether
    /// or not its digest matches: a finding says if it does not. Of what it decodes from Base64,
    /// only the text is covered, not the elements in it.
    ///
    /// No `ds:Signature` is here, nor its `ds:SignedInfo`, value, `ds:KeyInfo` or qualifying
    /// properties, but anything else in one is. An element with a covered part or this signature
    /// inside is here only if it has text of its own; nothing says that its attributes are not
    /// covered, nor comments. What a transform leaves out of an external document is not here
    /// either.
    ///
    /// In a hostile document or container with more signatures and elements than a fixed limit
    /// allows, it is the root alone.
    #[must_use]
    pub fn uncovered_elements(&self) -> &[LocatedElement] {
        &self.uncovered
    }
}

/// An `ASiCManifest` that names a signature file of an ASiC-E, and the files it lists.
///
/// It is a fact and never a finding: what the manifest does not list is not signed by that file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestCoverage {
    pub(crate) name: String,
    pub(crate) references: Vec<ReferenceCoverage>,
}

impl ManifestCoverage {
    /// The name of the manifest in the container.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Each file it lists, in order: an [external document](Reached::ExternalDocument), in the
    /// container or not.
    #[must_use]
    pub fn references(&self) -> &[ReferenceCoverage] {
        &self.references
    }
}

/// What a `ds:Reference` of a signature or of a manifest, or a `DataObjectReference` of an
/// `ASiCManifest`, reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceCoverage {
    pub(crate) uri: Option<String>,
    pub(crate) reached: Reached,
    pub(crate) digest: DigestCheck,
}

impl ReferenceCoverage {
    /// Its URI, as written.
    #[must_use]
    pub fn uri(&self) -> Option<&str> {
        self.uri.as_deref()
    }

    /// What it reaches.
    #[must_use]
    pub fn reached(&self) -> &Reached {
        &self.reached
    }

    /// Whether what it reaches is what was signed.
    #[must_use]
    pub fn digest(&self) -> DigestCheck {
        self.digest
    }
}

/// What a reference points at. Its transforms may leave out a part of it, which
/// [`Coverage::uncovered_elements`] has.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reached {
    /// The document that holds the signature.
    WholeDocument,
    /// An element of that document.
    Element(LocatedElement),
    /// A document outside it, given or not; also that of a reference with no URI.
    ExternalDocument,
    /// Nothing: no element or several have the identifier, the element is not where its type says,
    /// or the transforms leave nothing of it.
    Nothing,
}

/// The digest of a reference against what it reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DigestCheck {
    /// What it reaches is what was signed.
    Matches,
    /// What it reaches was altered.
    Differs,
    /// There is no such element or no such file in the container, or the external document was not
    /// given.
    NotFound,
    /// rades cannot tell; a finding says why.
    NotChecked,
}
