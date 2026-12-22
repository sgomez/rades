//! The references of a signature, and the members of its manifests, against their digests.

use std::collections::HashMap;

use super::algorithm::hash_function;
use crate::validation::{Context, FindingKind, FormatFault, Material, SignedObject};
use crate::xades::{Reference, Signature, Transform, read, uri};
use crate::xml::{self, Canonicalization, DSIG, NodeId, Unevaluable};

/// The references of a signature, each by its position.
pub(super) struct References<'a> {
    xml: &'a xml::Document,
    signature: &'a Signature,
    node: NodeId,
    nodes: Vec<NodeId>,
    members: Vec<(NodeId, Reference)>,
    context: &'a Context<'a>,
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
        context: &'a Context<'a>,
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
            context,
            budget,
        }
    }

    /// The members of the manifests the signature signs.
    pub(super) fn members(&self) -> impl Iterator<Item = &Reference> {
        self.members.iter().map(|(_, member)| member)
    }

    /// What each reference and member reaches, against its digest, and whether any reference
    /// reaches content. Of a digest rades does not compute,
    /// [`judge`](super::algorithm::judge) says so.
    pub(super) fn check(&self) -> Vec<FindingKind> {
        let mut kinds = Vec::new();
        let mut reaches_content = false;
        for (position, reference) in self.signature.references().iter().enumerate() {
            let output = self.output(position, &Canonicalization::default());
            reaches_content |= self.is_to_content(position, output.as_deref().ok());
            kinds.extend(compare(reference, output));
        }
        for (node, member) in &self.members {
            let c14n = Canonicalization::default();
            let output = self.evaluate(*node, member, self.single_member, &c14n);
            kinds.extend(compare(member, output).map(|kind| match kind {
                FindingKind::SignedDataNotFound { object } => {
                    FindingKind::ManifestMemberNotGiven { object }
                }
                kind => kind,
            }));
        }
        if !reaches_content {
            let object = SignedObject::Content;
            kinds.push(FindingKind::SignedDataNotFound { object });
        }
        kinds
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
    }

    /// The same for `reference`, which is the element `node`; `single` is whether the detached
    /// content stands for it.
    fn evaluate(
        &self,
        node: NodeId,
        reference: &Reference,
        single: bool,
        c14n: &Canonicalization,
    ) -> Result<Vec<u8>, FindingKind> {
        let is_external = is_external(reference.uri());
        let key_info = self.xml.child(self.node, DSIG, "KeyInfo");
        let is_foreign = match self.xml.reference_target(node) {
            Some(target) => {
                Some(target) != key_info && !read::is_in_object(self.xml, self.node, target)
            }
            None => is_external,
        };
        if is_foreign && is_typed_as_object(reference) {
            let object = object(reference);
            return Err(FindingKind::SignedDataNotFound { object });
        }
        let document = is_external
            .then(|| self.context.document(reference.uri(), single))
            .flatten();
        let output = match document {
            Some(content) => self
                .xml
                .external_output_as(node, content, c14n, self.budget),
            None => self.xml.reference_output_as(node, c14n, self.budget),
        };
        output.map_err(|reason| fault(reference, &reason))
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
