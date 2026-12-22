//! The signatures of a document as written, decoded without running a transform or verifying.

mod coverage;
mod dsig;
mod place;
mod properties;
mod time;
mod time_stamp;

pub(crate) use time::signing_time;

pub use coverage::{LocatedElement, UncoveredElement};
pub use dsig::{Canonicalization, Reference, Transform, XPathFilter};
pub use properties::{
    CertificateReference, CommitmentScope, IssuerSerial, Property, SigningCertificate,
};

pub(super) use coverage::uncovered;
pub(super) use dsig::reference;
pub(super) use place::{is_content, is_in_object, manifest_members};
pub(super) use time_stamp::{Covered, Include, TimeStampProperty};

use base64ct::{Base64, Encoding};

use self::properties::Properties;
use crate::xml::{self, NodeId};
use crate::{
    Certificate, CommitmentTypeIndication, SignatureAlgorithm, SignaturePolicy,
    SignaturePolicyStore, SignerAttributesV2, SignerLocation, SigningTime,
};

const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const XADES_111: &str = "http://uri.etsi.org/01903/v1.1.1#";
const XADES_122: &str = "http://uri.etsi.org/01903/v1.2.2#";
pub(super) const XADES_132: &str = "http://uri.etsi.org/01903/v1.3.2#";
pub(super) const XADES_141: &str = "http://uri.etsi.org/01903/v1.4.1#";
/// Levels of countersignatures under a signature, which keeps hostile chains off the stack.
const MAX_NESTING: usize = 100;

/// Which standard a signature's properties follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Generation {
    /// Plain XMLDSig: no `QualifyingProperties`.
    XmlDsig,
    /// XAdES 1.1.1, of which the signing time and certificate are decoded.
    Xades111,
    /// XAdES 1.2.2, of which the signing time and certificate are decoded.
    Xades122,
    /// XAdES 1.3.2, the namespace of EN 319 132-1, whose properties are decoded.
    Xades132,
}

impl Generation {
    fn from_namespace(namespace: &str) -> Option<Self> {
        Some(match namespace {
            XADES_111 => Self::Xades111,
            XADES_122 => Self::Xades122,
            XADES_132 => Self::Xades132,
            _ => return None,
        })
    }
}

/// A `ds:Signature` of a document as written; nothing in it is verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    id: Option<String>,
    generation: Generation,
    canonicalization_method: String,
    method: String,
    references: Vec<Reference>,
    value: Option<Vec<u8>>,
    value_id: Option<String>,
    certificates: Vec<Certificate>,
    properties: Properties,
    /// Whether a reference of the signature reaches its signed properties; if not, its signer may
    /// not have written them.
    are_properties_signed: bool,
    countersignatures: Vec<Signature>,
}

impl Signature {
    /// The `Id` attribute.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    /// Which standard its properties follow.
    #[must_use]
    pub fn generation(&self) -> Generation {
        self.generation
    }

    /// The `CanonicalizationMethod` of `SignedInfo`, when it is one of the six.
    #[must_use]
    pub fn canonicalization(&self) -> Option<Canonicalization> {
        Canonicalization::from_uri(&self.canonicalization_method)
    }

    /// The `CanonicalizationMethod` algorithm URI.
    #[must_use]
    pub fn canonicalization_method(&self) -> &str {
        &self.canonicalization_method
    }

    /// The signature algorithm, when rades knows the URI.
    #[must_use]
    pub fn signature_algorithm(&self) -> Option<SignatureAlgorithm> {
        dsig::signature_algorithm(&self.method)
    }

    /// The `SignatureMethod` algorithm URI.
    #[must_use]
    pub fn signature_method(&self) -> &str {
        &self.method
    }

    /// The references of `SignedInfo`, in order.
    #[must_use]
    pub fn references(&self) -> &[Reference] {
        &self.references
    }

    /// The `SignatureValue`, unverified; `None` when it is not Base64.
    #[must_use]
    pub fn signature_value(&self) -> Option<&[u8]> {
        self.value.as_deref()
    }

    /// The `Id` attribute of `SignatureValue`.
    #[must_use]
    pub fn signature_value_id(&self) -> Option<&str> {
        self.value_id.as_deref()
    }

    /// The certificates of `KeyInfo/X509Data`, in order; one that does not decode is left out.
    #[must_use]
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// The first certificate of `KeyInfo/X509Data`, which signers write as theirs.
    #[must_use]
    pub fn certificate(&self) -> Option<&Certificate> {
        self.certificates.first()
    }

    /// The certificates of the unsigned `CertificateValues`.
    pub(super) fn certificate_values(&self) -> &[Certificate] {
        &self.properties.certificate_values
    }

    /// How many signed properties reference the signing certificate.
    pub(super) fn signing_certificate_count(&self) -> usize {
        self.properties.signing_certificates
    }

    /// The time stamps of XAdES 1.3.2 over signed objects, in document order.
    pub(super) fn content_time_stamps(&self) -> &[TimeStampProperty] {
        &self.properties.content_time_stamps
    }

    /// The time stamps of XAdES 1.3.2 over the signature value, in document order.
    pub(super) fn signature_time_stamps(&self) -> &[TimeStampProperty] {
        &self.properties.signature_time_stamps
    }

    /// Every signed and unsigned property, raw, in document order.
    #[must_use]
    pub fn properties(&self) -> &[Property] {
        &self.properties.raw
    }

    /// The `SigningTime` property, to the second.
    #[must_use]
    pub fn signing_time(&self) -> Option<SigningTime> {
        self.properties.signing_time
    }

    /// The properties the signer vouches for, `None` if no reference reaches them.
    pub(super) fn claims(&self) -> Option<&Self> {
        self.are_properties_signed.then_some(self)
    }

    /// The `SigningCertificateV2` or `SigningCertificate` property.
    #[must_use]
    pub fn signing_certificate(&self) -> Option<&SigningCertificate> {
        self.properties.signing_certificate.as_ref()
    }

    /// The `SignaturePolicyIdentifier` property under XAdES 1.3.2.
    ///
    /// `None` too when its hash algorithm is unknown; [`properties`](Self::properties) has it.
    #[must_use]
    pub fn signature_policy(&self) -> Option<&SignaturePolicy> {
        self.properties.signature_policy.as_ref()
    }

    /// The `SignaturePolicyStore` unsigned property of XAdES 1.4.1.
    ///
    /// `None` too when it is malformed; [`properties`](Self::properties) has it.
    #[must_use]
    pub fn signature_policy_store(&self) -> Option<&SignaturePolicyStore> {
        self.properties.signature_policy_store.as_ref()
    }

    /// The commitment types of the `CommitmentTypeIndication` properties under XAdES 1.3.2,
    /// without their qualifiers; [`commitment_scopes`](Self::commitment_scopes) has the objects.
    #[must_use]
    pub fn commitment_types(&self) -> &[CommitmentTypeIndication] {
        &self.properties.commitment_types
    }

    /// What each of [`commitment_types`](Self::commitment_types) applies to, in the same order.
    #[must_use]
    pub fn commitment_scopes(&self) -> &[CommitmentScope] {
        &self.properties.commitment_scopes
    }

    /// The `ObjectReference`s of the commitment types that are neither the `URI` nor the `#` and
    /// `Id` of a reference of this signature, as written, in document order.
    #[must_use]
    pub fn unmatched_object_references(&self) -> Vec<&str> {
        self.properties
            .commitment_scopes
            .iter()
            .filter_map(|scope| match scope {
                CommitmentScope::Objects(uris) => Some(uris),
                CommitmentScope::AllSignedObjects => None,
            })
            .flatten()
            .map(String::as_str)
            .filter(|uri| {
                self.references.iter().all(|r| {
                    r.uri() != Some(uri)
                        && r.id().map(|id| format!("#{id}")).as_deref() != Some(uri)
                })
            })
            .collect()
    }

    /// The `SignatureProductionPlaceV2` or `SignatureProductionPlace` property under XAdES 1.3.2:
    /// `CountryName` as the country, `City` as the locality, and `StreetAddress`,
    /// `StateOrProvince` and `PostalCode` as the postal address lines.
    #[must_use]
    pub fn signer_location(&self) -> Option<&SignerLocation> {
        self.properties.signer_location.as_ref()
    }

    /// The claimed roles of the `SignerRoleV2` or `SignerRole` property under XAdES 1.3.2; a
    /// role that is not text alone is left out.
    #[must_use]
    pub fn signer_attributes(&self) -> Option<&SignerAttributesV2> {
        self.properties.signer_attributes.as_ref()
    }

    /// Each `CertifiedRole` of the signer role property under XAdES 1.3.2, raw.
    #[must_use]
    pub fn certified_roles(&self) -> &[String] {
        &self.properties.certified_roles
    }

    /// Each `SignedAssertion` of the `SignerRoleV2` property under XAdES 1.3.2, raw.
    #[must_use]
    pub fn signed_assertions(&self) -> &[String] {
        &self.properties.signed_assertions
    }

    /// The signatures that countersign this one, enveloped in its unsigned properties or
    /// detached and referencing its `SignatureValue`, in document order.
    #[must_use]
    pub fn countersignatures(&self) -> &[Signature] {
        &self.countersignatures
    }
}

/// The element of a signature of the signer tree, and those of its countersignatures.
#[derive(Debug, Clone)]
pub(super) struct Located {
    pub(super) node: NodeId,
    pub(super) countersignatures: Vec<Located>,
}

impl Located {
    pub(super) fn countersignatures(&self) -> &[Located] {
        &self.countersignatures
    }
}

/// A node of the signer tree.
trait Nested: Sized {
    fn nest(&mut self, countersignatures: Vec<Self>);
}

impl Nested for Signature {
    fn nest(&mut self, countersignatures: Vec<Self>) {
        self.countersignatures = countersignatures;
    }
}

impl Nested for Located {
    fn nest(&mut self, countersignatures: Vec<Self>) {
        self.countersignatures = countersignatures;
    }
}

/// Base64 with any white space in it.
fn base64(text: &str) -> Option<Vec<u8>> {
    let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    Base64::decode_vec(&compact).ok()
}

/// The signatures of `xml`, countersignatures under the signature they countersign, and where
/// each one is.
pub(super) fn signatures(xml: &xml::Document) -> (Vec<Signature>, Vec<Located>) {
    let nodes: Vec<NodeId> = xml
        .elements()
        .filter(|&id| xml.is(id, DSIG, "Signature"))
        .collect();
    let mut parents: Vec<Option<usize>> = nodes
        .iter()
        .map(|&node| enveloping_signature(xml, node).and_then(|p| nodes.binary_search(&p).ok()))
        .collect();
    let identifiers = xml.identifiers();
    let mut roots: Vec<usize> = (0..nodes.len())
        .map(|index| parents[index].unwrap_or(index))
        .collect();
    for (index, &node) in nodes.iter().enumerate() {
        if parents[index].is_some() {
            continue;
        }
        let target = references(xml, node)
            .filter_map(|r| xml.attribute(r, "URI")?.strip_prefix('#'))
            .filter_map(|id| identifiers.get(id).copied().flatten())
            .filter(|&value| xml.is(value, DSIG, "SignatureValue"))
            .find_map(|value| nodes.binary_search(&xml.parent(value)?).ok());
        if let Some(target) = target.filter(|&t| root(&mut roots, t) != index) {
            parents[index] = Some(target);
            roots[index] = target;
        }
    }
    let located = nodes
        .iter()
        .map(|&node| Located {
            node,
            countersignatures: Vec::new(),
        })
        .collect();
    (
        tree(
            nodes.iter().map(|&node| signature(xml, node)).collect(),
            parents.clone(),
        ),
        tree(located, parents),
    )
}

/// Nests each signature under its parent, keeping document order, in no more than
/// [`MAX_NESTING`] levels: a countersignature deeper than that is listed as a root.
fn tree<T: Nested>(signatures: Vec<T>, mut parents: Vec<Option<usize>>) -> Vec<T> {
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); signatures.len()];
    for (index, parent) in parents.iter().enumerate() {
        if let Some(parent) = parent {
            children[*parent].push(index);
        }
    }
    let mut pending: Vec<(usize, usize)> = (0..signatures.len())
        .rev()
        .filter(|&index| parents[index].is_none())
        .map(|index| (index, 0))
        .collect();
    let mut order = Vec::with_capacity(signatures.len());
    while let Some((index, depth)) = pending.pop() {
        let depth = if depth > MAX_NESTING {
            parents[index] = None;
            0
        } else {
            depth
        };
        order.push(index);
        pending.extend(
            children[index]
                .iter()
                .rev()
                .map(|&child| (child, depth + 1)),
        );
    }
    let mut built: Vec<Option<T>> = signatures.into_iter().map(Some).collect();
    for &index in order.iter().rev() {
        let nested = children[index]
            .iter()
            .filter(|&&child| parents[child] == Some(index))
            .filter_map(|&child| built[child].take())
            .collect();
        if let Some(signature) = built[index].as_mut() {
            signature.nest(nested);
        }
    }
    built.into_iter().flatten().collect()
}

/// The root of the tree `node` is in, as far as `roots` links it; it shortens the path it walks.
fn root(roots: &mut [usize], node: usize) -> usize {
    let mut top = node;
    while roots[top] != top {
        top = roots[top];
    }
    let mut current = node;
    while roots[current] != top {
        let next = roots[current];
        roots[current] = top;
        current = next;
    }
    top
}

/// Whether `id` is an element named `local` in the namespace of a XAdES generation.
pub(super) fn is_xades(xml: &xml::Document, id: NodeId, local: &str) -> bool {
    xml.element(id).is_some_and(|e| {
        e.local == local
            && e.namespace
                .as_deref()
                .is_some_and(|ns| Generation::from_namespace(ns).is_some())
    })
}

/// The signature whose `CounterSignature` property holds `node`.
fn enveloping_signature(xml: &xml::Document, node: NodeId) -> Option<NodeId> {
    let holder = xml.parent(node)?;
    if !is_xades(xml, holder, "CounterSignature") {
        return None;
    }
    let mut ancestor = xml.parent(holder);
    while let Some(current) = ancestor {
        if xml.is(current, DSIG, "Signature") {
            return Some(current);
        }
        ancestor = xml.parent(current);
    }
    None
}

pub(super) fn references(
    xml: &xml::Document,
    signature: NodeId,
) -> impl Iterator<Item = NodeId> + '_ {
    xml.child(signature, DSIG, "SignedInfo")
        .into_iter()
        .flat_map(move |info| xml.children_named(info, DSIG, "Reference"))
}

fn signature(xml: &xml::Document, node: NodeId) -> Signature {
    let info = xml.child(node, DSIG, "SignedInfo");
    let method = |local| dsig::algorithm(xml, info.and_then(|info| xml.child(info, DSIG, local)));
    let value = xml.child(node, DSIG, "SignatureValue");
    let certificates = xml
        .child(node, DSIG, "KeyInfo")
        .into_iter()
        .flat_map(|info| xml.children_named(info, DSIG, "X509Data"))
        .flat_map(|data| xml.children_named(data, DSIG, "X509Certificate"))
        .filter_map(|cert| Certificate::from_der(&base64(&xml.text_content(cert))?).ok())
        .collect();
    let qualifying = qualifying_properties(xml, node);
    let generation = qualifying
        .and_then(|qp| Generation::from_namespace(xml.element(qp)?.namespace.as_deref()?))
        .unwrap_or(Generation::XmlDsig);
    Signature {
        id: xml.attribute(node, "Id").map(str::to_owned),
        generation,
        canonicalization_method: method("CanonicalizationMethod"),
        method: method("SignatureMethod"),
        references: references(xml, node)
            .map(|r| dsig::reference(xml, r))
            .collect(),
        value: value.and_then(|v| base64(&xml.text_content(v))),
        value_id: value
            .and_then(|v| xml.attribute(v, "Id"))
            .map(str::to_owned),
        certificates,
        properties: qualifying
            .map(|qp| Properties::read(xml, qp, generation))
            .unwrap_or_default(),
        are_properties_signed: qualifying
            .is_some_and(|qp| place::are_properties_signed(xml, node, qp)),
        countersignatures: Vec::new(),
    }
}

/// The `QualifyingProperties` in a `ds:Object` of the signature, the one that targets it first.
pub(super) fn qualifying_properties(xml: &xml::Document, signature: NodeId) -> Option<NodeId> {
    let target = xml.attribute(signature, "Id").map(|id| format!("#{id}"));
    let candidates: Vec<NodeId> = xml
        .children_named(signature, DSIG, "Object")
        .flat_map(|object| xml.child_elements(object))
        .filter(|&qp| is_xades(xml, qp, "QualifyingProperties"))
        .collect();
    candidates
        .iter()
        .copied()
        .find(|&qp| target.is_some() && xml.attribute(qp, "Target") == target.as_deref())
        .or_else(|| candidates.first().copied())
}
