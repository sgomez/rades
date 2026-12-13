//! CMS structures as found in a signature to decode, where RFC 5652 allows more than rades writes.

use der::asn1::{Any, ObjectIdentifier, OctetString};
use der::{Choice, Sequence};
use x509_cert::attr::Attribute;
use x509_cert::spki::AlgorithmIdentifierOwned;

use super::{IssuerAndSerialNumber, IssuerSerial};
use crate::ber::{self, Element};

pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;
pub(crate) const CONTEXT_0: u8 = 0xa0;
pub(crate) const CONTEXT_1: u8 = 0xa1;

/// `ContentInfo`, its content not yet read.
pub(crate) struct ContentInfo<'a> {
    pub(crate) content_type: ObjectIdentifier,
    pub(crate) content: Element<'a>,
}

impl<'a> ContentInfo<'a> {
    pub(crate) fn from_ber(ber: &'a [u8]) -> ber::Result<Self> {
        Self::from_element(Element::from_ber(ber)?)
    }

    pub(crate) fn from_element(element: Element<'a>) -> ber::Result<Self> {
        let mut fields = element.children(SEQUENCE)?;
        let content_type = fields.read()?.decode()?;
        let content = only_child(fields.read()?, CONTEXT_0)?;
        fields.finish()?;
        Ok(Self {
            content_type,
            content,
        })
    }
}

/// `SignedData` without its CRLs, the certificates as received.
pub(crate) struct SignedData<'a> {
    pub(crate) digest_algorithms: Vec<AlgorithmIdentifierOwned>,
    pub(crate) content_type: ObjectIdentifier,
    pub(crate) content: Option<Vec<u8>>,
    pub(crate) certificates: Vec<Element<'a>>,
    pub(crate) signer_infos: Vec<SignerInfo<'a>>,
}

impl<'a> SignedData<'a> {
    pub(crate) fn from_element(element: Element<'a>) -> ber::Result<Self> {
        let mut fields = element.children(SEQUENCE)?;
        fields.read()?.decode::<u8>()?;
        let digest_algorithms = fields
            .read()?
            .children(SET)?
            .map(|algorithm| algorithm?.decode())
            .collect::<ber::Result<_>>()?;
        let mut encap_content_info = fields.read()?.children(SEQUENCE)?;
        let content_type = encap_content_info.read()?.decode()?;
        let content = encap_content_info
            .read_if(CONTEXT_0)?
            .map(|content| only_child(content, CONTEXT_0)?.octets())
            .transpose()?;
        encap_content_info.finish()?;
        let certificates = fields
            .read_if(CONTEXT_0)?
            .map_or_else(|| Ok(Vec::new()), |set| set.children(CONTEXT_0)?.collect())?;
        if let Some(crls) = fields.read_if(CONTEXT_1)? {
            crls.children(CONTEXT_1)?
                .try_for_each(|crl| crl.map(drop))?;
        }
        let signer_infos = fields
            .read()?
            .children(SET)?
            .map(|info| SignerInfo::from_element(info?))
            .collect::<ber::Result<_>>()?;
        fields.finish()?;
        Ok(Self {
            digest_algorithms,
            content_type,
            content,
            certificates,
            signer_infos,
        })
    }
}

/// `SignerInfo`, the signed attributes in DER and the unsigned ones as received.
pub(crate) struct SignerInfo<'a> {
    pub(crate) sid: SignerIdentifier,
    pub(crate) digest_algorithm: AlgorithmIdentifierOwned,
    pub(crate) signed_attrs: Vec<Attribute>,
    pub(crate) signature_algorithm: AlgorithmIdentifierOwned,
    pub(crate) signature: Vec<u8>,
    pub(crate) unsigned_attrs: Vec<UnsignedAttribute<'a>>,
}

impl<'a> SignerInfo<'a> {
    pub(crate) fn from_element(element: Element<'a>) -> ber::Result<Self> {
        let mut fields = element.children(SEQUENCE)?;
        fields.read()?.decode::<u8>()?;
        let info = Self {
            sid: fields.read()?.decode()?,
            digest_algorithm: fields.read()?.decode()?,
            signed_attrs: fields.read_if(CONTEXT_0)?.map_or_else(
                || Ok(Vec::new()),
                |set| {
                    set.children(CONTEXT_0)?
                        .map(|attribute| attribute?.decode())
                        .collect::<ber::Result<_>>()
                },
            )?,
            signature_algorithm: fields.read()?.decode()?,
            signature: fields.read()?.octets()?,
            unsigned_attrs: fields.read_if(CONTEXT_1)?.map_or_else(
                || Ok(Vec::new()),
                |set| {
                    set.children(CONTEXT_1)?
                        .map(|attribute| UnsignedAttribute::from_element(attribute?))
                        .collect::<ber::Result<_>>()
                },
            )?,
        };
        fields.finish()?;
        Ok(info)
    }
}

/// An attribute no signature covers; an archive time stamp hashes its values as received.
pub(crate) struct UnsignedAttribute<'a> {
    pub(crate) oid: ObjectIdentifier,
    pub(crate) values: Vec<Element<'a>>,
}

impl<'a> UnsignedAttribute<'a> {
    pub(crate) fn from_element(element: Element<'a>) -> ber::Result<Self> {
        let mut fields = element.children(SEQUENCE)?;
        let attribute = Self {
            oid: fields.read()?.decode()?,
            values: fields.read()?.children(SET)?.collect::<ber::Result<_>>()?,
        };
        fields.finish()?;
        Ok(attribute)
    }
}

/// The only element within one that must have this tag.
pub(crate) fn only_child(element: Element<'_>, tag: u8) -> ber::Result<Element<'_>> {
    let mut contents = element.children(tag)?;
    let inner = contents.read()?;
    contents.finish()?;
    Ok(inner)
}

#[derive(Choice)]
pub(crate) enum SignerIdentifier {
    IssuerAndSerialNumber(IssuerAndSerialNumber),
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT")]
    SubjectKeyIdentifier(OctetString),
}

/// `SigningCertificate` (RFC 2634).
#[derive(Sequence)]
pub(crate) struct SigningCertificate {
    pub(crate) certs: Vec<EssCertId>,
    #[asn1(optional = "true")]
    pub(crate) policies: Option<Any>,
}

/// `SigningCertificateV2` (RFC 5035).
#[derive(Sequence)]
pub(crate) struct SigningCertificateV2 {
    pub(crate) certs: Vec<EssCertIdV2>,
    #[asn1(optional = "true")]
    pub(crate) policies: Option<Any>,
}

#[derive(Sequence)]
pub(crate) struct EssCertId {
    pub(crate) cert_hash: OctetString,
    #[asn1(optional = "true")]
    pub(crate) issuer_serial: Option<IssuerSerial>,
}

/// `hash_algorithm` is `None` for SHA-256, its DER default.
#[derive(Sequence)]
pub(crate) struct EssCertIdV2 {
    #[asn1(optional = "true")]
    pub(crate) hash_algorithm: Option<AlgorithmIdentifierOwned>,
    pub(crate) cert_hash: OctetString,
    #[asn1(optional = "true")]
    pub(crate) issuer_serial: Option<IssuerSerial>,
}

pub(crate) const ID_SIGNING_CERTIFICATE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.12");
pub(crate) const ID_COUNTERSIGNATURE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.6");
