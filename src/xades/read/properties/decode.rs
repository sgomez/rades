//! The properties rades decodes, V2 and v1, into the values every format shares.

use der::asn1::ObjectIdentifier;

use super::super::{DSIG, XADES_132, XADES_141, base64, dsig, time};
use super::{CommitmentScope, Properties, SigningCertificate, certificate_references, text};
use crate::xml::{self, NodeId};
use crate::{
    Certificate, CommitmentType, CommitmentTypeIndication, DisplayText, DocSpecification,
    ExplicitPolicy, NoticeReference, OtherCommitmentType, PolicyDocument, PolicyHashAlgorithm,
    PolicyIdentifier, PolicyQualifier, SignaturePolicy, SignaturePolicyStore, SignerAttributesV2,
    SignerLocation, UserNotice,
};

const SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";

impl Properties {
    pub(super) fn decode(&mut self, xml: &xml::Document, node: NodeId, name: &str) {
        match name {
            "SigningTime" => self.signing_time = time::signing_time(&xml.text_content(node)),
            "SigningCertificateV2" => {
                self.signing_certificates += 1;
                self.signing_certificate = Some(SigningCertificate::V2(certificate_references(
                    xml, node, true,
                )));
            }
            "SigningCertificate" => {
                self.signing_certificates += 1;
                self.signing_certificate = Some(SigningCertificate::V1(certificate_references(
                    xml, node, false,
                )));
            }
            "SignaturePolicyIdentifier" => self.signature_policy = signature_policy(xml, node),
            "SignatureProductionPlaceV2" | "SignatureProductionPlace" => {
                self.signer_location = Some(signer_location(xml, node));
            }
            "SignerRoleV2" | "SignerRole" => self.signer_role(xml, node),
            "CommitmentTypeIndication" => {
                if let Some(indication) = commitment_type(xml, node) {
                    self.commitment_types.push(indication);
                    self.commitment_scopes.push(commitment_scope(xml, node));
                }
            }
            _ => {}
        }
    }

    fn signer_role(&mut self, xml: &xml::Document, node: NodeId) {
        let ns = XADES_132;
        let roles: Vec<String> = xml
            .children_named(node, ns, "ClaimedRoles")
            .flat_map(|roles| xml.children_named(roles, ns, "ClaimedRole"))
            .filter(|&role| xml.child_elements(role).next().is_none())
            .map(|role| xml.text_content(role))
            .collect();
        self.signer_attributes = Some(SignerAttributesV2::claimed_roles(roles));
        let raw = |list: &str, item: &'static str| -> Vec<String> {
            xml.children_named(node, ns, list)
                .flat_map(|list| xml.children_named(list, ns, item))
                .map(|item| xml.source(item).to_owned())
                .collect()
        };
        self.certified_roles = raw("CertifiedRolesV2", "CertifiedRole");
        self.certified_roles
            .extend(raw("CertifiedRoles", "CertifiedRole"));
        self.signed_assertions = raw("SignedAssertions", "SignedAssertion");
    }
}

/// The `EncapsulatedX509Certificate`s of a `CertificateValues`; one that does not decode is left
/// out.
pub(super) fn certificate_values<'a>(
    xml: &'a xml::Document,
    node: NodeId,
    namespace: &'a str,
) -> impl Iterator<Item = Certificate> + 'a {
    xml.children_named(node, namespace, "EncapsulatedX509Certificate")
        .filter_map(|value| Certificate::from_der(&base64(&xml.text_content(value))?).ok())
}

/// An object identifier written as a URN (RFC 3061).
fn urn_oid(text: &str) -> Option<ObjectIdentifier> {
    let prefix = text.get(..8)?;
    if !prefix.eq_ignore_ascii_case("urn:oid:") {
        return None;
    }
    ObjectIdentifier::new(&text[8..]).ok()
}

fn signature_policy(xml: &xml::Document, node: NodeId) -> Option<SignaturePolicy> {
    let ns = XADES_132;
    if xml.child(node, ns, "SignaturePolicyImplied").is_some() {
        return Some(SignaturePolicy::Implied);
    }
    let policy = xml.child(node, ns, "SignaturePolicyId")?;
    let identifier = xml.child(xml.child(policy, ns, "SigPolicyId")?, ns, "Identifier")?;
    let value = xml.text_content(identifier).trim().to_owned();
    let identifier = match urn_oid(&value) {
        Some(oid) => PolicyIdentifier::Oid(oid),
        None if xml.attribute(identifier, "Qualifier").is_some() => {
            PolicyIdentifier::Oid(ObjectIdentifier::new(&value).ok()?)
        }
        None => PolicyIdentifier::Uri(value),
    };
    let hash = xml.child(policy, ns, "SigPolicyHash")?;
    let method = dsig::algorithm(xml, xml.child(hash, DSIG, "DigestMethod"));
    let hash_algorithm = if method == SHA1 {
        PolicyHashAlgorithm::Sha1
    } else {
        PolicyHashAlgorithm::Digest(dsig::digest_algorithm(&method)?)
    };
    let digest = base64(&xml.text_content(xml.child(hash, DSIG, "DigestValue")?))?;
    let mut explicit = ExplicitPolicy::new(identifier, hash_algorithm, digest);
    for qualifier in xml
        .children_named(policy, ns, "SigPolicyQualifiers")
        .flat_map(|list| xml.children_named(list, ns, "SigPolicyQualifier"))
        .flat_map(|qualifier| xml.child_elements(qualifier))
    {
        if xml.is(qualifier, ns, "SPURI") {
            let uri = xml.text_content(qualifier).trim().to_owned();
            explicit = explicit.qualifier(PolicyQualifier::Spuri(uri));
        } else if xml.is(qualifier, ns, "SPUserNotice") {
            explicit = explicit.qualifier(PolicyQualifier::UserNotice(user_notice(xml, qualifier)));
        }
    }
    Some(SignaturePolicy::Explicit(explicit))
}

fn user_notice(xml: &xml::Document, node: NodeId) -> UserNotice {
    let ns = XADES_132;
    UserNotice {
        notice_ref: xml
            .child(node, ns, "NoticeRef")
            .map(|reference| NoticeReference {
                organization: DisplayText::Utf8(text(
                    xml,
                    xml.child(reference, ns, "Organization"),
                )),
                notice_numbers: xml
                    .children_named(reference, ns, "NoticeNumbers")
                    .flat_map(|numbers| xml.children_named(numbers, ns, "int"))
                    .filter_map(|number| xml.text_content(number).trim().parse().ok())
                    .collect(),
            }),
        explicit_text: xml
            .child(node, ns, "ExplicitText")
            .map(|explicit| DisplayText::Utf8(xml.text_content(explicit))),
    }
}

fn signer_location(xml: &xml::Document, node: NodeId) -> SignerLocation {
    let field = |name| {
        xml.child(node, XADES_132, name)
            .map(|field| xml.text_content(field))
    };
    let mut location = SignerLocation::new();
    if let Some(country) = field("CountryName") {
        location = location.country(country);
    }
    if let Some(city) = field("City") {
        location = location.locality(city);
    }
    let lines: Vec<String> = ["StreetAddress", "StateOrProvince", "PostalCode"]
        .into_iter()
        .filter_map(field)
        .collect();
    if !lines.is_empty() {
        location = location.postal_address(lines);
    }
    location
}

fn commitment_scope(xml: &xml::Document, node: NodeId) -> CommitmentScope {
    let ns = XADES_132;
    if xml.child(node, ns, "AllSignedDataObjects").is_some() {
        return CommitmentScope::AllSignedObjects;
    }
    CommitmentScope::Objects(
        xml.children_named(node, ns, "ObjectReference")
            .map(|reference| xml.text_content(reference).trim().to_owned())
            .collect(),
    )
}

fn commitment_type(xml: &xml::Document, node: NodeId) -> Option<CommitmentTypeIndication> {
    let ns = XADES_132;
    let identifier = xml.child(xml.child(node, ns, "CommitmentTypeId")?, ns, "Identifier")?;
    let value = xml.text_content(identifier).trim().to_owned();
    let commitment = match urn_oid(&value) {
        Some(oid) => CommitmentType::from_oid(oid),
        None => [
            CommitmentType::ProofOfOrigin,
            CommitmentType::ProofOfReceipt,
            CommitmentType::ProofOfDelivery,
            CommitmentType::ProofOfSender,
            CommitmentType::ProofOfApproval,
            CommitmentType::ProofOfCreation,
        ]
        .into_iter()
        .find(|named| named.uri() == Some(value.as_str()))
        .unwrap_or_else(|| CommitmentType::Other(OtherCommitmentType::from_uri(value))),
    };
    Some(CommitmentTypeIndication::new(commitment))
}

/// A `SignaturePolicyStore`: the document specification and either the document or its local URI.
pub(super) fn policy_store(xml: &xml::Document, node: NodeId) -> Option<SignaturePolicyStore> {
    let identifier = xml.child(
        xml.child(node, XADES_141, "SPDocSpecification")?,
        XADES_132,
        "Identifier",
    )?;
    let value = xml.text_content(identifier).trim().to_owned();
    let specification = match urn_oid(&value) {
        Some(oid) => DocSpecification::Oid(oid),
        None if xml.attribute(identifier, "Qualifier").is_some() => {
            DocSpecification::Oid(ObjectIdentifier::new(&value).ok()?)
        }
        None => DocSpecification::Uri(value),
    };
    let document = xml.child(node, XADES_141, "SignaturePolicyDocument");
    let local = xml.child(node, XADES_141, "SigPolDocLocalURI");
    let document = match (document, local) {
        (Some(document), None) => PolicyDocument::Encoded(base64(&xml.text_content(document))?),
        (None, Some(local)) => PolicyDocument::LocalUri(xml.text_content(local).trim().to_owned()),
        _ => return None,
    };
    Some(SignaturePolicyStore::new(specification, document))
}
