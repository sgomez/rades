//! The policy document kept with a signature (EN 319 122-1, section 5.2.10).

use der::asn1::{Any, Ia5String, ObjectIdentifier, OctetString};
use der::{Decode, Encode, Sequence, Tag, Tagged};

use super::{DocSpecification, ExplicitPolicy, PolicyHashAlgorithm};
use crate::Error;
use crate::ber::Element;
use crate::cms::read::SEQUENCE;

pub(crate) const ID_SIGNATURE_POLICY_STORE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.19122.1.3");
/// Where the namespaces of the XML policies of TR 102 038 and TS 119 172-2 start.
const XML_POLICY_NAMESPACES: [&[u8]; 2] =
    [b"http://uri.etsi.org/2038/", b"http://uri.etsi.org/19172/"];
const UTF8_BOM: &[u8] = b"\xef\xbb\xbf";

#[derive(Sequence)]
struct SignaturePolicyStoreAsn {
    specification: Any,
    document: Any,
}

/// The policy document, or where a local copy of it is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyDocument {
    /// The document itself.
    Encoded(Vec<u8>),
    /// The URI of the document in a local store.
    LocalUri(String),
}

/// The `signature-policy-store` attribute: the document of the policy a signature names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignaturePolicyStore {
    specification: DocSpecification,
    document: PolicyDocument,
}

impl SignaturePolicyStore {
    /// The technical specification that defines the document's syntax, and the document.
    #[must_use]
    pub fn new(specification: DocSpecification, document: PolicyDocument) -> Self {
        Self {
            specification,
            document,
        }
    }

    /// The technical specification that defines the document's syntax.
    #[must_use]
    pub fn specification(&self) -> &DocSpecification {
        &self.specification
    }

    /// The document or its local URI.
    #[must_use]
    pub fn document(&self) -> &PolicyDocument {
        &self.document
    }

    /// Whether the document is the one `policy` hashes, as far as rades can tell.
    pub(crate) fn fits(&self, policy: &ExplicitPolicy) -> bool {
        match (&self.document, policy.hash_algorithm) {
            (PolicyDocument::Encoded(document), PolicyHashAlgorithm::Digest(algorithm)) => {
                algorithm.digest(document) == policy.hash || hashes_a_part(document)
            }
            _ => true,
        }
    }

    pub(crate) fn to_der(&self) -> Result<Vec<u8>, Error> {
        Ok(SignaturePolicyStoreAsn {
            specification: self.specification.to_any()?,
            document: match &self.document {
                PolicyDocument::Encoded(document) => {
                    Any::encode_from(&OctetString::new(document.as_slice())?)?
                }
                PolicyDocument::LocalUri(uri) => Any::encode_from(&Ia5String::new(uri)?)?,
            },
        }
        .to_der()?)
    }
}

/// Whether the document is a machine-readable policy, whose specification hashes a part of it:
/// ASN.1 (TR 102 272, TS 119 172-3) or XML (TR 102 038, TS 119 172-2).
fn hashes_a_part(document: &[u8]) -> bool {
    let text = document.strip_prefix(UTF8_BOM).unwrap_or(document);
    let xml = text.trim_ascii_start().starts_with(b"<")
        && XML_POLICY_NAMESPACES
            .iter()
            .any(|namespace| text.windows(namespace.len()).any(|w| w == *namespace));
    xml || Element::from_ber(document).is_ok_and(|element| element.tag() == SEQUENCE)
}

impl<'a> Decode<'a> for SignaturePolicyStore {
    type Error = der::Error;

    fn decode<R: der::Reader<'a>>(reader: &mut R) -> der::Result<Self> {
        let asn = SignaturePolicyStoreAsn::decode(reader)?;
        Ok(Self {
            specification: DocSpecification::from_any(&asn.specification)?,
            document: match asn.document.tag() {
                Tag::OctetString => PolicyDocument::Encoded(asn.document.value().to_vec()),
                Tag::Ia5String => {
                    let uri: Ia5String = asn.document.decode_as()?;
                    PolicyDocument::LocalUri(uri.as_str().to_owned())
                }
                tag => return Err(tag.value_error().into()),
            },
        })
    }
}
