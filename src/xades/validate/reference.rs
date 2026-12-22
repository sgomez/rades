//! The references of a signature, and the members of its manifests, against their digests.

use std::collections::HashMap;

use super::algorithm::hash_function;
use super::coverage::{Covered, Elements};
use super::documents::Documents;
use crate::validation::{
    Coverage, DigestCheck, FindingKind, FormatFault, Material, Reached, ReferenceCoverage,
    SignedObject,
};
use crate::xades::{Reference, Signature, Transform, read, uri};
use crate::xml::{self, Canonicalization, DSIG, NodeId, Output, Unevaluable};

/// The references of a signature, each by its position.
pub(super) struct References<'a> {
    xml: &'a xml::Document,
    signature: &'a Signature,
    node: NodeId,
    nodes: Vec<NodeId>,
    members: Vec<(NodeId, Reference)>,
    key_info: Option<NodeId>,
    documents: &'a Documents<'a>,
    budget: &'a xml::Budget,
    /// Whether only one is to something outside the document.
    single: bool,
    /// Whether only one, members included, is to something outside the document.
    single_member: bool,
}

impl<'a> References<'a> {
    /// Those of `signature`, which is the element `node`.
    pub(super) fn new(
        xml: &'a xml::Document,
        signature: &'a Signature,
        node: NodeId,
        documents: &'a Documents<'a>,
        budget: &'a xml::Budget,
    ) -> Self {
        let members: Vec<_> = read::manifest_members(xml, node)
            .into_iter()
            .map(|member| (member, read::reference(xml, member)))
            .collect();
        let external = |r: &&Reference| is_external(r.uri());
        let references = signature.references().iter().filter(external).count();
        let listed = members.iter().map(|(_, member)| member).filter(external);
        Self {
            xml,
            signature,
            node,
            nodes: read::references(xml, node).collect(),
            single: references == 1,
            single_member: references + listed.count() == 1,
            members,
            key_info: xml.child(node, DSIG, "KeyInfo"),
            documents,
            budget,
        }
    }

    /// The members of the manifests the signature signs.
    pub(super) fn members(&self) -> impl Iterator<Item = &Reference> {
        self.members.iter().map(|(_, member)| member)
    }

    /// What each reference and member reaches, against its digest, and whether any reference
    /// reaches content; and what the signature covers. Of a digest rades does not compute,
    /// [`judge`](super::algorithm::judge) says so.
    pub(super) fn check(&self, elements: &Elements<'_>) -> (Vec<FindingKind>, Coverage) {
        let mut covered = Covered::new(elements);
        let mut kinds = Vec::new();
        let mut reaches_content = false;
        let mut references = Vec::new();
        for (position, reference) in self.signature.references().iter().enumerate() {
            let node = self.nodes[position];
            let output = self.evaluate(node, reference, self.single, &Canonicalization::default());
            let octets = output.as_ref().ok().map(|output| &output.octets[..]);
            reaches_content |= self.is_to_content(position, octets);
            let (kind, told) = self.tell(node, reference, output, &mut covered, elements);
            kinds.extend(kind);
            references.push(told);
        }
        let mut manifests = Vec::new();
        let in_one =
            |a: &(NodeId, _), b: &(NodeId, _)| self.xml.parent(a.0) == self.xml.parent(b.0);
        for members in self.members.chunk_by(in_one) {
            let mut manifest = Vec::new();
            for (node, member) in members {
                let c14n = Canonicalization::default();
                let output = self.evaluate(*node, member, self.single_member, &c14n);
                let (kind, told) = self.tell(*node, member, output, &mut covered, elements);
                kinds.extend(kind.map(|kind| match kind {
                    FindingKind::SignedDataNotFound { object } => {
                        FindingKind::ManifestMemberNotGiven { object }
                    }
                    kind => kind,
                }));
                manifest.push(told);
            }
            manifests.push(manifest);
        }
        if !reaches_content {
            let object = SignedObject::Content;
            kinds.push(FindingKind::SignedDataNotFound { object });
        }
        let coverage = Coverage {
            references,
            manifests,
            uncovered: covered.uncovered(self.node),
        };
        (kinds, coverage)
    }

    /// The finding of `reference`, which is the element `node` and yields `output`, if any, and
    /// what it reaches, which is added to `covered`.
    fn tell(
        &self,
        node: NodeId,
        reference: &Reference,
        output: Result<Output, Failure>,
        covered: &mut Covered<'_>,
        elements: &Elements<'_>,
    ) -> (Option<FindingKind>, ReferenceCoverage) {
        let target = match &output {
            Ok(Output { extent, .. }) => {
                let extent = extent.as_ref();
                extent.inspect(|extent| covered.add(extent));
                extent.and_then(|extent| extent.target(self.xml))
            }
            // Its transforms leave nothing, or it does not point at anything of its type.
            Err(Failure::Elsewhere | Failure::Fault(Unevaluable::EnvelopedInOwnSignature)) => None,
            Err(Failure::Fault(_)) => self.xml.reference_target(node),
        };
        let reached = match target {
            _ if is_external(reference.uri()) && !matches!(output, Err(Failure::Elsewhere)) => {
                Reached::ExternalDocument
            }
            Some(xml::Document::NODE) => Reached::WholeDocument,
            Some(target) => Reached::Element(elements.located(target)),
            None => Reached::Nothing,
        };
        let octets = output.map(|output| output.octets);
        let kind = compare(reference, octets.map_err(|failure| failure.kind(reference)));
        let digest = match kind {
            None if hash_function(reference.digest_method()).is_ok() => DigestCheck::Matches,
            Some(FindingKind::HashFailure { .. }) => DigestCheck::Differs,
            Some(FindingKind::SignedDataNotFound { .. }) => DigestCheck::NotFound,
            _ => DigestCheck::NotChecked,
        };
        let told = ReferenceCoverage {
            uri: reference.uri().map(str::to_owned),
            reached,
            digest,
        };
        (kind, told)
    }

    /// Whether one that yields `output` is to more than the signature itself. Without any, it has a
    /// finding of its own.
    fn is_to_content(&self, position: usize, output: Option<&[u8]>) -> bool {
        let reference = &self.signature.references()[position];
        if is_typed_as_properties(reference) {
            return false;
        }
        let target = self.xml.reference_target(self.nodes[position]);
        let (Some(target), Some(output)) = (target, output) else {
            return true;
        };
        // An empty file is content; what a filter leaves empty is not.
        let is_filtered_out =
            output.is_empty() && !reference.transforms().contains(&Transform::Base64);
        !is_filtered_out && read::is_content(self.xml, self.node, target)
    }

    /// The octets one yields, a node set being written with `c14n`, or why they are not known.
    pub(super) fn output(
        &self,
        position: usize,
        c14n: &Canonicalization,
    ) -> Result<Vec<u8>, FindingKind> {
        let reference = &self.signature.references()[position];
        self.evaluate(self.nodes[position], reference, self.single, c14n)
            .map(|output| output.octets)
            .map_err(|failure| failure.kind(reference))
    }

    /// What `reference` yields, which is the element `node`; `single` is whether the detached
    /// content stands for it.
    fn evaluate(
        &self,
        node: NodeId,
        reference: &Reference,
        single: bool,
        c14n: &Canonicalization,
    ) -> Result<Output, Failure> {
        let is_external = is_external(reference.uri());
        let is_foreign = match self.xml.reference_target(node) {
            Some(target) => {
                Some(target) != self.key_info && !read::is_in_object(self.xml, self.node, target)
            }
            None => is_external,
        };
        if is_foreign && is_typed_as_object(reference) {
            return Err(Failure::Elsewhere);
        }
        let document = is_external
            .then(|| self.documents.get(reference.uri(), single))
            .flatten();
        let output = match document {
            Some(content) => self
                .xml
                .external_output_as(node, content, c14n, self.budget),
            None => self.xml.reference_output_as(node, c14n, self.budget),
        };
        output.map_err(Failure::Fault)
    }

    /// The position of each `Id` that no other element of the document has.
    pub(super) fn positions(&self) -> HashMap<&str, usize> {
        let identifiers = self.xml.identifiers();
        let nodes = self.nodes.iter().enumerate();
        nodes
            .filter_map(|(position, &node)| {
                let id = self.xml.attribute(node, "Id")?;
                (identifiers.get(id) == Some(&Some(node))).then_some((id, position))
            })
            .collect()
    }

    /// Those that do not point at the signed properties of the signature, whatever type they say.
    pub(super) fn but_signed_properties(&self) -> impl Iterator<Item = usize> + '_ {
        let qualifying = read::qualifying_properties(self.xml, self.node);
        let is_signed_properties = move |target| {
            self.xml.is(target, uri::XADES, "SignedProperties")
                && self.xml.parent(target) == qualifying
        };
        (0..self.nodes.len()).filter(move |&position| {
            let target = self.xml.reference_target(self.nodes[position]);
            !target.is_some_and(is_signed_properties)
        })
    }
}

/// Why a reference has no octets.
enum Failure {
    /// What it points at is not in its own signature, as its type says.
    Elsewhere,
    Fault(Unevaluable),
}

impl Failure {
    /// The finding of `reference`, which has no octets because of this.
    fn kind(&self, reference: &Reference) -> FindingKind {
        match self {
            Self::Elsewhere => FindingKind::SignedDataNotFound {
                object: object(reference),
            },
            Self::Fault(reason) => fault(reference, reason),
        }
    }
}

/// The finding of `reference`, whose transforms yield `output`, if any.
fn compare(reference: &Reference, output: Result<Vec<u8>, FindingKind>) -> Option<FindingKind> {
    let hash = hash_function(reference.digest_method()).ok();
    match output {
        Ok(octets) => hash.and_then(|hash| {
            let is_intact = reference.digest_value() == Some(&hash.digest(&octets)[..]);
            let object = object(reference);
            (!is_intact).then_some(FindingKind::HashFailure { object })
        }),
        Err(FindingKind::HashFailure { .. }) if hash.is_none() => None,
        Err(kind) => Some(kind),
    }
}

/// The finding of `reference`, which has no octets because of `reason`.
fn fault(reference: &Reference, reason: &Unevaluable) -> FindingKind {
    let object = object(reference);
    if let Some(algorithm) = reason.unsupported_transform() {
        return FindingKind::UnsupportedAlgorithm {
            material: Material::Transform,
            algorithm: algorithm.to_owned(),
        };
    }
    match reason {
        // Octets that no longer decode are not those that were signed.
        Unevaluable::EnvelopedInOwnSignature | Unevaluable::Base64 | Unevaluable::Malformed => {
            FindingKind::HashFailure { object }
        }
        Unevaluable::RepeatedId(_) => {
            let uri = reference.uri().unwrap_or_default().to_owned();
            let fault = FormatFault::RepeatedIdentifier { uri };
            FindingKind::FormatFailure { fault }
        }
        Unevaluable::WorkLimit => FindingKind::WorkLimitReached { object },
        _ => FindingKind::SignedDataNotFound { object },
    }
}

/// What `reference` points at.
fn object(reference: &Reference) -> SignedObject {
    match reference.uri() {
        Some(uri) => SignedObject::Reference {
            uri: uri.to_owned(),
        },
        None => SignedObject::Content,
    }
}

/// Whether `uri` names something outside the document; without one, the signer and the verifier
/// agree on what it is.
fn is_external(uri: Option<&str>) -> bool {
    uri.is_none_or(|uri| !uri.is_empty() && !uri.starts_with('#'))
}

/// What such a reference points at has to be in its own signature.
fn is_typed_as_object(reference: &Reference) -> bool {
    matches!(
        reference.reference_type(),
        Some(uri::OBJECT | uri::MANIFEST)
    )
}

/// The type of the signed properties in every XAdES generation.
fn is_typed_as_properties(reference: &Reference) -> bool {
    reference
        .reference_type()
        .and_then(|kind| kind.strip_prefix("http://uri.etsi.org/01903"))
        .is_some_and(|rest| rest.ends_with("#SignedProperties"))
}
