//! The `commitment-type-indication` values shared by every format (EN 319 122-1, section 5.2.3).

use der::asn1::{Any, ObjectIdentifier};
use der::{Decode, Encode, Sequence};

use crate::Error;

/// What the signer commits to: a type of TS 119 172-1 Annex B, or any other identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CommitmentType {
    /// The signer proves the origin of the content.
    ProofOfOrigin,
    /// The signer proves the receipt of the content.
    ProofOfReceipt,
    /// The signer proves the delivery of the content.
    ProofOfDelivery,
    /// The signer proves having sent the content.
    ProofOfSender,
    /// The signer approves the content.
    ProofOfApproval,
    /// The signer proves having created the content.
    ProofOfCreation,
    /// Any other commitment type.
    Other(OtherCommitmentType),
}

impl CommitmentType {
    const NAMED: [Self; 6] = [
        Self::ProofOfOrigin,
        Self::ProofOfReceipt,
        Self::ProofOfDelivery,
        Self::ProofOfSender,
        Self::ProofOfApproval,
        Self::ProofOfCreation,
    ];

    /// The type's object identifier, which CAdES and PAdES write; `None` for a URI alone.
    #[must_use]
    pub fn oid(&self) -> Option<ObjectIdentifier> {
        let arc = match self {
            Self::ProofOfOrigin => "1.2.840.113549.1.9.16.6.1",
            Self::ProofOfReceipt => "1.2.840.113549.1.9.16.6.2",
            Self::ProofOfDelivery => "1.2.840.113549.1.9.16.6.3",
            Self::ProofOfSender => "1.2.840.113549.1.9.16.6.4",
            Self::ProofOfApproval => "1.2.840.113549.1.9.16.6.5",
            Self::ProofOfCreation => "1.2.840.113549.1.9.16.6.6",
            Self::Other(other) => return other.oid,
        };
        Some(ObjectIdentifier::new_unwrap(arc))
    }

    /// The type's URI, which XAdES writes; `None` for an OID alone.
    #[must_use]
    pub fn uri(&self) -> Option<&str> {
        Some(match self {
            Self::ProofOfOrigin => "http://uri.etsi.org/01903/v1.2.2#ProofOfOrigin",
            Self::ProofOfReceipt => "http://uri.etsi.org/01903/v1.2.2#ProofOfReceipt",
            Self::ProofOfDelivery => "http://uri.etsi.org/01903/v1.2.2#ProofOfDelivery",
            Self::ProofOfSender => "http://uri.etsi.org/01903/v1.2.2#ProofOfSender",
            Self::ProofOfApproval => "http://uri.etsi.org/01903/v1.2.2#ProofOfApproval",
            Self::ProofOfCreation => "http://uri.etsi.org/01903/v1.2.2#ProofOfCreation",
            Self::Other(other) => return other.uri(),
        })
    }

    /// The named type for `oid`, or [`Other`](Self::Other).
    #[must_use]
    pub fn from_oid(oid: ObjectIdentifier) -> Self {
        Self::NAMED
            .into_iter()
            .find(|named| named.oid() == Some(oid))
            .unwrap_or_else(|| Self::Other(OtherCommitmentType::from_oid(oid)))
    }

    /// The named type for `uri`, or [`Other`](Self::Other).
    #[must_use]
    pub fn from_uri(uri: &str) -> Self {
        Self::NAMED
            .into_iter()
            .find(|named| named.uri() == Some(uri))
            .unwrap_or_else(|| Self::Other(OtherCommitmentType::from_uri(uri)))
    }
}

/// A commitment type outside TS 119 172-1, named by an OID, a URI or both.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OtherCommitmentType {
    oid: Option<ObjectIdentifier>,
    uri: Option<String>,
}

impl OtherCommitmentType {
    /// A type named by its object identifier.
    #[must_use]
    pub fn from_oid(oid: ObjectIdentifier) -> Self {
        Self {
            oid: Some(oid),
            uri: None,
        }
    }

    /// A type named by its URI.
    #[must_use]
    pub fn from_uri(uri: impl Into<String>) -> Self {
        Self {
            oid: None,
            uri: Some(uri.into()),
        }
    }

    /// Sets the object identifier.
    #[must_use]
    pub fn with_oid(mut self, oid: ObjectIdentifier) -> Self {
        self.oid = Some(oid);
        self
    }

    /// Sets the URI.
    #[must_use]
    pub fn with_uri(mut self, uri: impl Into<String>) -> Self {
        self.uri = Some(uri.into());
        self
    }

    /// The object identifier, `None` when absent.
    #[must_use]
    pub fn oid(&self) -> Option<ObjectIdentifier> {
        self.oid
    }

    /// The URI, `None` when absent.
    #[must_use]
    pub fn uri(&self) -> Option<&str> {
        self.uri.as_deref()
    }
}

/// A qualifier of a commitment type: its identifier and, optionally, a DER value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitmentQualifier {
    identifier: ObjectIdentifier,
    value: Option<Vec<u8>>,
}

impl CommitmentQualifier {
    /// A qualifier with no value.
    #[must_use]
    pub fn new(identifier: ObjectIdentifier) -> Self {
        Self {
            identifier,
            value: None,
        }
    }

    /// Sets the qualifier's value, one DER-encoded element.
    #[must_use]
    pub fn value(mut self, der: Vec<u8>) -> Self {
        self.value = Some(der);
        self
    }

    /// The qualifier's identifier.
    #[must_use]
    pub fn identifier(&self) -> ObjectIdentifier {
        self.identifier
    }

    /// The DER value, `None` when absent.
    #[must_use]
    pub fn value_der(&self) -> Option<&[u8]> {
        self.value.as_deref()
    }
}

/// The `commitment-type-indication` attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitmentTypeIndication {
    commitment_type: CommitmentType,
    qualifiers: Vec<CommitmentQualifier>,
}

impl CommitmentTypeIndication {
    /// A commitment type with no qualifier.
    #[must_use]
    pub fn new(commitment_type: CommitmentType) -> Self {
        Self {
            commitment_type,
            qualifiers: Vec::new(),
        }
    }

    /// Adds a qualifier after the ones already given.
    #[must_use]
    pub fn qualifier(mut self, qualifier: CommitmentQualifier) -> Self {
        self.qualifiers.push(qualifier);
        self
    }

    /// The commitment type.
    #[must_use]
    pub fn commitment_type(&self) -> &CommitmentType {
        &self.commitment_type
    }

    /// The qualifiers, in the order they are encoded.
    #[must_use]
    pub fn qualifiers(&self) -> &[CommitmentQualifier] {
        &self.qualifiers
    }

    pub(crate) fn to_der(&self) -> Result<Vec<u8>, Error> {
        let id = self
            .commitment_type
            .oid()
            .ok_or(Error::CommitmentTypeWithoutOid)?;
        let qualifiers = self
            .qualifiers
            .iter()
            .map(|q| {
                Ok(DerQualifier {
                    id: q.identifier,
                    qualifier: q.value.as_deref().map(Any::from_der).transpose()?,
                })
            })
            .collect::<Result<Vec<_>, der::Error>>()?;
        Ok(DerIndication {
            id,
            qualifiers: (!qualifiers.is_empty()).then_some(qualifiers),
        }
        .to_der()?)
    }
}

impl<'a> Decode<'a> for CommitmentTypeIndication {
    type Error = der::Error;

    fn decode<R: der::Reader<'a>>(reader: &mut R) -> der::Result<Self> {
        let decoded = DerIndication::decode(reader)?;
        Ok(Self {
            commitment_type: CommitmentType::from_oid(decoded.id),
            qualifiers: decoded
                .qualifiers
                .into_iter()
                .flatten()
                .map(|q| {
                    Ok(CommitmentQualifier {
                        identifier: q.id,
                        value: q.qualifier.map(|any| any.to_der()).transpose()?,
                    })
                })
                .collect::<der::Result<_>>()?,
        })
    }
}

#[derive(Sequence)]
struct DerIndication {
    id: ObjectIdentifier,
    #[asn1(optional = "true")]
    qualifiers: Option<Vec<DerQualifier>>,
}

#[derive(Sequence)]
struct DerQualifier {
    id: ObjectIdentifier,
    #[asn1(optional = "true")]
    qualifier: Option<Any>,
}
