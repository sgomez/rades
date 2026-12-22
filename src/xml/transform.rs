//! What a same-document reference covers: its target and the transforms rades knows, with no
//! `XPath` engine, no style sheet and no fetching.

use std::borrow::Cow;

use base64ct::{Base64, Encoding as _};

use super::budget::Budget;
use super::c14n::{Canonicalization, Method, NodeSet};
use super::extent::{Extent, Output};
use super::tree::{Document, Kind, NodeId};
use super::unevaluable::Unevaluable;
use super::{DSIG, XmlError};

const BASE64: &str = "http://www.w3.org/2000/09/xmldsig#base64";
pub(super) const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const XPATH: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
const FILTER2: &str = "http://www.w3.org/2002/06/xmldsig-filter2";
const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

/// Octets of the budget that evaluating a reference takes, and each transform, whatever they read.
const STEP: usize = 1024;
/// Octets of the budget that a prefix of an `InclusiveNamespaces` takes besides its own.
const LISTED: usize = 16;

impl Document {
    /// The octets the `ds:Reference` element `reference` digests.
    pub(crate) fn reference_output(&self, reference: NodeId) -> Result<Vec<u8>, Unevaluable> {
        self.reference_output_as(
            reference,
            &Canonicalization::default(),
            &Budget::unlimited(),
        )
        .map(|output| output.octets)
    }

    /// The same for no more work than `budget` has left, a node set the transforms leave being
    /// written with `c14n`.
    pub(crate) fn reference_output_as(
        &self,
        reference: NodeId,
        c14n: &Canonicalization,
        budget: &Budget,
    ) -> Result<Output, Unevaluable> {
        self.charge(reference, budget)?;
        let uri = self
            .attribute(reference, "URI")
            .ok_or_else(|| Unevaluable::External(String::new()))?;
        let set = self.dereference(uri)?;
        let apex = set.apex;
        let data = Data::Nodes(Cow::Borrowed(self), set);
        self.transformed(reference, apex, data, c14n, budget)
    }

    /// The octets `reference` digests, `content` being the document its URI names outside this one;
    /// a node set the transforms leave is written with `c14n`.
    pub(crate) fn external_output_as(
        &self,
        reference: NodeId,
        content: &[u8],
        c14n: &Canonicalization,
        budget: &Budget,
    ) -> Result<Output, Unevaluable> {
        self.charge(reference, budget)?;
        budget.spend(content.len())?;
        let data = Data::Octets(content.to_vec());
        self.transformed(reference, Self::NODE, data, c14n, budget)
    }

    /// Takes from `budget` what reading `reference` and its transforms takes, even over nothing.
    fn charge(&self, reference: NodeId, budget: &Budget) -> Result<(), Unevaluable> {
        budget.spend(self.source(reference).len())?;
        let steps = 1 + self.transforms(reference).count();
        budget.spend(steps.saturating_mul(STEP))
    }

    /// The `ds:Transform` elements of `reference`.
    fn transforms(&self, reference: NodeId) -> impl Iterator<Item = NodeId> + '_ {
        self.child(reference, DSIG, "Transforms")
            .into_iter()
            .flat_map(|list| self.children_named(list, DSIG, "Transform"))
    }

    /// `data` after the transforms of `reference`, whose target is `apex`.
    fn transformed(
        &self,
        reference: NodeId,
        apex: NodeId,
        mut data: Data<'_>,
        c14n: &Canonicalization,
        budget: &Budget,
    ) -> Result<Output, Unevaluable> {
        let mut extent = match &data {
            Data::Nodes(_, set) => Some(Extent::new(set.clone())),
            Data::Octets(_) => None,
        };
        let (transforms, errors): (Vec<_>, Vec<_>) = self
            .transforms(reference)
            .map(|t| {
                let algorithm = self.attribute(t, "Algorithm").unwrap_or_default();
                Ok((algorithm, self.transform(t, apex, budget)?))
            })
            .partition(Result::is_ok);
        // An unknown transform might make something even of the nothing that one inside its own
        // signature leaves.
        if let Some(error) = errors
            .into_iter()
            .filter_map(Result::err)
            .min_by_key(|e| *e == Unevaluable::EnvelopedInOwnSignature)
        {
            return Err(error);
        }
        let transforms: Vec<_> = transforms.into_iter().flatten().collect();
        let last_omission = transforms.iter().rposition(
            |(_, t)| matches!(t, Transform::Omit(omits) if omits.contains(&Omit::Signatures)),
        );
        for (i, (algorithm, transform)) in transforms.iter().enumerate() {
            if let Some(extent) = &mut extent {
                match transform {
                    Transform::Canonicalize(_) => self.settle(extent, &data),
                    Transform::Base64 => {
                        self.settle(extent, &data);
                        extent.decode();
                    }
                    Transform::Enveloped(_) | Transform::Omit(_) => {}
                }
            }
            // Whatever `enveloped-signature` means over reparsed octets, a later step that leaves
            // out every signature makes it moot: AutoFirma's spelling.
            let moot = matches!(transform, Transform::Enveloped(_))
                && matches!(data, Data::Octets(_))
                && last_omission.is_some_and(|last| last > i);
            data = if moot {
                data.apply(&Transform::Omit(Vec::new()), algorithm, budget)?
            } else {
                data.apply(transform, algorithm, budget)?
            };
        }
        if let Some(extent) = &mut extent {
            self.settle(extent, &data);
        }
        let octets = match data {
            Data::Octets(octets) => octets,
            Data::Nodes(doc, set) => doc.canonicalize_within(&set, c14n, budget)?,
        };
        Ok(Output { octets, extent })
    }

    /// Takes from `extent` what the transforms left out of the nodes of `data`.
    fn settle(&self, extent: &mut Extent, data: &Data<'_>) {
        match data {
            Data::Octets(_) => {}
            Data::Nodes(Cow::Borrowed(_), set) => extent.replace(set),
            Data::Nodes(Cow::Owned(parsed), set) => extent.narrow(self, parsed, set),
        }
    }

    /// The canonical form of `set` for no more work than `budget` has left.
    pub(crate) fn canonicalize_within(
        &self,
        set: &NodeSet,
        c14n: &Canonicalization,
        budget: &Budget,
    ) -> Result<Vec<u8>, Unevaluable> {
        // An apex also takes the namespaces and `xml:` attributes of its ancestors.
        let inherited = self.ancestors(set.apex).filter_map(|a| self.element(a));
        let inherited: usize = inherited.map(|e| e.start_tag.len()).sum();
        let prefixes = c14n.inclusive_prefixes.iter();
        let prefixes: usize = prefixes.map(|prefix| prefix.len() + LISTED).sum();
        budget.spend(self.node(set.apex).span.len() + inherited + prefixes)?;
        Ok(self.canonicalize(set, c14n))
    }

    /// The element the same-document URI of the `ds:Reference` element `reference` names.
    pub(crate) fn reference_target(&self, reference: NodeId) -> Option<NodeId> {
        let set = self.dereference(self.attribute(reference, "URI")?).ok()?;
        Some(set.apex)
    }

    /// The `ds:SignedInfo` element `signed_info` canonicalized as its `CanonicalizationMethod`
    /// says, or the method's URI when it is not one of the six.
    pub(crate) fn canonical_signed_info(&self, signed_info: NodeId) -> Result<Vec<u8>, String> {
        let method = self.signed_info_method(signed_info)?;
        Ok(self.canonicalize(&NodeSet::subtree(signed_info), &method))
    }

    /// [`canonical_signed_info`](Self::canonical_signed_info) for no more work than `budget` has
    /// left.
    pub(crate) fn canonical_signed_info_within(
        &self,
        signed_info: NodeId,
        budget: &Budget,
    ) -> Result<Vec<u8>, Unevaluable> {
        let method = self
            .signed_info_method(signed_info)
            .map_err(Unevaluable::UnknownTransform)?;
        self.canonicalize_within(&NodeSet::subtree(signed_info), &method, budget)
    }

    fn signed_info_method(&self, signed_info: NodeId) -> Result<Canonicalization, String> {
        let method = self.child(signed_info, DSIG, "CanonicalizationMethod");
        self.canonicalization(method.ok_or_else(String::new)?)
    }

    /// What the `ds:CanonicalizationMethod` or `ds:Transform` element `method` names, or its URI
    /// when it is not one of the six.
    pub(crate) fn canonicalization(&self, method: NodeId) -> Result<Canonicalization, String> {
        let algorithm = self.attribute(method, "Algorithm").unwrap_or_default();
        let mut c14n = Canonicalization::from_uri(algorithm).ok_or_else(|| algorithm.to_owned())?;
        if c14n.method == Method::Exclusive {
            c14n.inclusive_prefixes = self
                .child(method, EXCLUSIVE, "InclusiveNamespaces")
                .and_then(|list| self.attribute(list, "PrefixList"))
                .map(|list| list.split_ascii_whitespace().map(str::to_owned).collect())
                .unwrap_or_default();
        }
        Ok(c14n)
    }

    /// The node set of a same-document URI: `""`, `#id`, `#xpointer(/)` or `#xpointer(id('id'))`.
    fn dereference(&self, uri: &str) -> Result<NodeSet, Unevaluable> {
        if uri.is_empty() {
            return Ok(NodeSet {
                comments: false,
                ..NodeSet::document()
            });
        }
        let Some(fragment) = uri.strip_prefix('#') else {
            return Err(Unevaluable::External(uri.to_owned()));
        };
        if fragment == "xpointer(/)" {
            return Ok(NodeSet::document());
        }
        let (id, comments) = match fragment.strip_prefix("xpointer(") {
            None => (fragment, false),
            Some(_) => (
                xpointer_id(fragment).ok_or_else(|| Unevaluable::UnsupportedUri(uri.to_owned()))?,
                true,
            ),
        };
        let apex = match self.identifiers().get(id) {
            Some(Some(apex)) => *apex,
            Some(None) => return Err(Unevaluable::RepeatedId(id.to_owned())),
            None => return Err(Unevaluable::MissingId(id.to_owned())),
        };
        Ok(NodeSet {
            comments,
            ..NodeSet::subtree(apex)
        })
    }

    /// Reads the `ds:Transform` element `node` of a reference whose target is `apex`.
    fn transform(
        &self,
        node: NodeId,
        apex: NodeId,
        budget: &Budget,
    ) -> Result<Transform, Unevaluable> {
        let algorithm = self.attribute(node, "Algorithm").unwrap_or_default();
        if let Ok(c14n) = self.canonicalization(node) {
            return Ok(Transform::Canonicalize(c14n));
        }
        match algorithm {
            BASE64 => Ok(Transform::Base64),
            ENVELOPED => {
                let signature = std::iter::once(node)
                    .chain(self.ancestors(node))
                    .find(|&a| self.is(a, DSIG, "Signature"))
                    .ok_or_else(|| Unevaluable::UnknownTransform(algorithm.to_owned()))?;
                if std::iter::once(apex)
                    .chain(self.ancestors(apex))
                    .any(|a| a == signature)
                {
                    return Err(Unevaluable::EnvelopedInOwnSignature);
                }
                Ok(Transform::Enveloped(signature))
            }
            XPATH => {
                let mut paths = self.children_named(node, DSIG, "XPath");
                match (paths.next(), paths.next()) {
                    (Some(path), None) => {
                        budget.spend(self.text.len())?;
                        self.xpath(path)
                    }
                    _ => Err(unknown_xpath(XPATH, String::new())),
                }
            }
            FILTER2 => self.filter2(node, budget),
            _ => Err(Unevaluable::UnknownTransform(algorithm.to_owned())),
        }
    }

    /// AutoFirma's spelling, `not(ancestor-or-self::ds:Signature)`.
    fn xpath(&self, path: NodeId) -> Result<Transform, Unevaluable> {
        let expression = compact(&self.text_content(path));
        expression
            .strip_prefix("not(ancestor-or-self::")
            .and_then(|rest| rest.strip_suffix(')'))
            .filter(|name| self.names_signature(path, name))
            .map(|_| Transform::Omit(vec![Omit::Signatures]))
            .ok_or_else(|| unknown_xpath(XPATH, expression.clone()))
    }

    /// DSS's spellings, each step a `subtract` of `/descendant::ds:Signature`, `/*/ds:Signature`
    /// or `/descendant::*[name()='ds:Signature']`.
    fn filter2(&self, node: NodeId, budget: &Budget) -> Result<Transform, Unevaluable> {
        let mut omitted = Vec::new();
        for path in self.children_named(node, FILTER2, "XPath") {
            budget.spend(self.text.len())?;
            let expression = compact(&self.text_content(path));
            let omit = (self.attribute(path, "Filter") == Some("subtract"))
                .then(|| self.subtraction(path, &expression))
                .flatten();
            omitted.push(omit.ok_or_else(|| unknown_xpath(FILTER2, expression))?);
        }
        if omitted.is_empty() {
            return Err(unknown_xpath(FILTER2, String::new()));
        }
        Ok(Transform::Omit(omitted))
    }

    fn subtraction(&self, path: NodeId, expression: &str) -> Option<Omit> {
        if let Some(quoted) = expression
            .strip_prefix("/descendant::*[name()=")
            .and_then(|rest| rest.strip_suffix(']'))
        {
            let name = ['\'', '"']
                .iter()
                .find_map(|&q| quoted.strip_prefix(q)?.strip_suffix(q))?;
            let local = name.rsplit_once(':').map_or(name, |(_, local)| local);
            return (local == "Signature").then(|| Omit::Named(name.to_owned()));
        }
        if let Some(name) = expression.strip_prefix("/descendant::") {
            return self.names_signature(path, name).then_some(Omit::Signatures);
        }
        let name = expression.strip_prefix("/*/")?;
        self.names_signature(path, name)
            .then_some(Omit::RootSignatures)
    }

    /// Whether `name` is `prefix:Signature` with `prefix` bound to XMLDSig where `path` is.
    fn names_signature(&self, path: NodeId, name: &str) -> bool {
        name.strip_suffix(":Signature").is_some_and(|prefix| {
            self.namespaces(path).get(prefix).map(String::as_str) == Some(DSIG)
        })
    }

    /// The elements `omit` leaves out, each with its subtree.
    fn omitted(&self, omit: &Omit) -> Vec<NodeId> {
        match omit {
            Omit::Signatures => self
                .elements()
                .filter(|&e| self.is(e, DSIG, "Signature"))
                .collect(),
            Omit::RootSignatures => self
                .children_named(self.root(), DSIG, "Signature")
                .collect(),
            Omit::Named(name) => self
                .elements()
                .filter(|&e| self.element(e).is_some_and(|e| e.qname() == *name))
                .collect(),
        }
    }

    /// The character data in `set`, in document order.
    fn text_in(&self, set: &NodeSet) -> String {
        let mut text = String::new();
        let mut pending = vec![set.apex];
        while let Some(node) = pending.pop() {
            if set.excluded.contains(&node) {
                continue;
            }
            if let Kind::Text(chars) = &self.node(node).kind {
                text.push_str(chars);
            }
            pending.extend(self.children(node).iter().rev());
        }
        text
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Transform {
    Canonicalize(Canonicalization),
    Base64,
    /// `enveloped-signature`: leaves out the `ds:Signature` given.
    Enveloped(NodeId),
    /// Leaves out what each step does.
    Omit(Vec<Omit>),
}

/// A known spelling of "leave out the signatures".
#[derive(Debug, Clone, PartialEq, Eq)]
enum Omit {
    Signatures,
    /// The signatures that are children of the root.
    RootSignatures,
    /// The elements with this qualified name.
    Named(String),
}

/// What flows from one transform to the next.
enum Data<'a> {
    Octets(Vec<u8>),
    Nodes(Cow<'a, Document>, NodeSet),
}

impl Data<'_> {
    /// The outcome of `transform`, whose URI is `algorithm`.
    fn apply(
        self,
        transform: &Transform,
        algorithm: &str,
        budget: &Budget,
    ) -> Result<Self, Unevaluable> {
        let (doc, set) = match (self, transform) {
            (Self::Nodes(doc, set), Transform::Canonicalize(c14n)) => {
                return Ok(Self::Octets(doc.canonicalize_within(&set, c14n, budget)?));
            }
            (Self::Nodes(doc, set), Transform::Base64) => {
                budget.spend(doc.node(set.apex).span.len())?;
                return decode(&doc.text_in(&set)).map(Self::Octets);
            }
            (Self::Octets(octets), Transform::Base64) => {
                budget.spend(octets.len())?;
                return decode(&String::from_utf8_lossy(&octets)).map(Self::Octets);
            }
            (Self::Octets(_), Transform::Enveloped(_)) => {
                return Err(Unevaluable::EnvelopedAfterOctets);
            }
            (Self::Octets(octets), _) => {
                budget.spend(octets.len())?;
                let doc = Document::parse(&octets).map_err(|error| match error {
                    XmlError::Malformed { .. } => Unevaluable::Malformed,
                    _ => Unevaluable::Refused(algorithm.to_owned()),
                })?;
                (Cow::Owned(doc), NodeSet::document())
            }
            (Self::Nodes(doc, set), _) => (doc, set),
        };
        let mut set = set;
        match transform {
            Transform::Canonicalize(c14n) => {
                return Ok(Self::Octets(doc.canonicalize_within(&set, c14n, budget)?));
            }
            Transform::Base64 => unreachable!("base64 takes nodes and octets alike"),
            Transform::Enveloped(signature) => set = set.without([*signature]),
            Transform::Omit(omits) => {
                for omit in omits {
                    budget.spend(doc.text.len())?;
                    set = set.without(doc.omitted(omit));
                }
            }
        }
        Ok(Self::Nodes(doc, set))
    }
}

fn unknown_xpath(algorithm: &'static str, expression: String) -> Unevaluable {
    Unevaluable::UnknownXPath {
        algorithm,
        expression,
    }
}

/// `X` of `xpointer(id('X'))` or `xpointer(id("X"))`.
fn xpointer_id(fragment: &str) -> Option<&str> {
    let quoted = fragment.strip_prefix("xpointer(id(")?.strip_suffix("))")?;
    ['\'', '"']
        .iter()
        .find_map(|&q| quoted.strip_prefix(q)?.strip_suffix(q))
}

fn compact(expression: &str) -> String {
    expression
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect()
}

fn decode(text: &str) -> Result<Vec<u8>, Unevaluable> {
    Base64::decode_vec(&compact(text)).map_err(|_| Unevaluable::Base64)
}
