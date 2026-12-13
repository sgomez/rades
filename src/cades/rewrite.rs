//! A finished signature taken apart to add to it, then written in DER (RFC 5652, section 5.1).

use der::Encode;
use der::asn1::ObjectIdentifier;

use super::decode::malformed;
use crate::Error;
use crate::ber::{self, Element, tlv};
use crate::cms::read::{self, CONTEXT_0, CONTEXT_1, ID_COUNTERSIGNATURE, SEQUENCE, SET};
use crate::cms::{ID_DATA, ID_SIGNED_DATA};

/// `archive-time-stamp` of TS 101 733, versions 1 and 2, and `archive-time-stamp-v3`.
const ARCHIVE_TIME_STAMPS: [ObjectIdentifier; 3] = [
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.27"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.48"),
    ObjectIdentifier::new_unwrap("0.4.0.1733.2.4"),
];
const V1_ATTRIBUTE_CERTIFICATE: u8 = 0xa1;
const V2_ATTRIBUTE_CERTIFICATE: u8 = 0xa2;
const OTHER_CERTIFICATE: u8 = 0xa3;
const OTHER_REVOCATION_INFO: u8 = 0xa1;

/// The parts of a `SignedData`, each encoded.
///
/// Certificates, revocation values and unsigned attributes keep the encoding received, even in
/// BER, since other signatures may cover it. The rest is DER, with the signed attributes in the
/// order received.
pub(super) struct Rewrite<'a> {
    digest_algorithms: Vec<Vec<u8>>,
    content_type: ObjectIdentifier,
    encap_content_info: Vec<u8>,
    certificates: Vec<Element<'a>>,
    revocation_infos: Vec<Element<'a>>,
    signer_infos: Vec<SignerInfo>,
}

struct SignerInfo {
    version: u8,
    /// Every field before the unsigned attributes.
    signed: Vec<u8>,
    unsigned_attributes: Vec<Vec<u8>>,
}

impl<'a> Rewrite<'a> {
    /// Takes apart a signature [`decode`](super::decode()) accepts.
    ///
    /// # Errors
    /// [`Error::ArchiveTimeStamp`] if any signer or countersigner has one.
    pub(super) fn open(signature: &'a [u8]) -> Result<Self, Error> {
        let rewrite = Self::parse(signature).map_err(|e| malformed(&e))?;
        rewrite.ok_or(Error::ArchiveTimeStamp)
    }

    /// `None` if it has an archive time stamp.
    fn parse(signature: &'a [u8]) -> ber::Result<Option<Self>> {
        let content = read::ContentInfo::from_ber(signature)?.content;
        if read::SignedData::from_element(content)?
            .signer_infos
            .iter()
            .map(has_archive_time_stamp)
            .collect::<ber::Result<Vec<_>>>()?
            .contains(&true)
        {
            return Ok(None);
        }
        let mut fields = content.children(SEQUENCE)?;
        fields.read()?;
        let digest_algorithms = encoded(fields.read()?, SET)?;
        let encap_content_info = fields.read()?;
        let mut choices = |tag| -> ber::Result<Vec<_>> {
            match fields.read_if(tag)? {
                Some(set) => set.children(tag)?.collect(),
                None => Ok(Vec::new()),
            }
        };
        let certificates = choices(CONTEXT_0)?;
        let revocation_infos = choices(CONTEXT_1)?;
        Ok(Some(Self {
            digest_algorithms,
            content_type: encap_content_info.children(SEQUENCE)?.read()?.decode()?,
            encap_content_info: encap_content_info.to_der()?,
            certificates,
            revocation_infos,
            signer_infos: fields
                .read()?
                .children(SET)?
                .map(|info| SignerInfo::parse(info?))
                .collect::<ber::Result<_>>()?,
        }))
    }

    /// Adds an encoded `Attribute` to the unsigned ones of the signer at this position.
    pub(super) fn add_unsigned_attribute(&mut self, signer: usize, attribute: Vec<u8>) {
        self.signer_infos[signer]
            .unsigned_attributes
            .push(attribute);
    }

    /// The signature with what was added.
    pub(super) fn finish(self) -> Result<Vec<u8>, Error> {
        self.encode().map_err(|e| Error::Encoding(e.to_string()))
    }

    fn encode(self) -> ber::Result<Vec<u8>> {
        let mut signed_data = self.version().to_der()?;
        signed_data.extend(set_of(SET, self.digest_algorithms)?);
        signed_data.extend(&self.encap_content_info);
        for (tag, choices) in [
            (CONTEXT_0, self.certificates),
            (CONTEXT_1, self.revocation_infos),
        ] {
            if !choices.is_empty() {
                let choices = choices.iter().map(|c| c.raw().to_vec()).collect();
                signed_data.extend(set_of(tag, choices)?);
            }
        }
        let signer_infos = self
            .signer_infos
            .into_iter()
            .map(SignerInfo::encode)
            .collect::<ber::Result<_>>()?;
        signed_data.extend(set_of(SET, signer_infos)?);
        let mut content_info = ID_SIGNED_DATA.to_der()?;
        content_info.extend(tlv(&[CONTEXT_0], &tlv(&[SEQUENCE], &signed_data)?)?);
        tlv(&[SEQUENCE], &content_info)
    }

    /// The `CMSVersion` of the `SignedData` (RFC 5652, section 5.1).
    fn version(&self) -> u8 {
        let has_certificate = |tag| self.certificates.iter().any(|c| c.tag() == tag);
        let mut revocation_infos = self.revocation_infos.iter();
        if has_certificate(OTHER_CERTIFICATE)
            || revocation_infos.any(|info| info.tag() == OTHER_REVOCATION_INFO)
        {
            5
        } else if has_certificate(V2_ATTRIBUTE_CERTIFICATE) {
            4
        } else if has_certificate(V1_ATTRIBUTE_CERTIFICATE)
            || self.signer_infos.iter().any(|info| info.version == 3)
            || self.content_type != ID_DATA
        {
            3
        } else {
            1
        }
    }
}

impl SignerInfo {
    fn parse(info: Element<'_>) -> ber::Result<Self> {
        let mut version = None;
        let mut signed = Vec::new();
        let mut unsigned_attributes = Vec::new();
        for field in info.children(SEQUENCE)? {
            let field = field?;
            if field.tag() == CONTEXT_1 {
                unsigned_attributes = field
                    .children(CONTEXT_1)?
                    .map(|attribute| Ok(attribute?.raw().to_vec()))
                    .collect::<ber::Result<_>>()?;
            } else {
                if version.is_none() {
                    version = Some(field.decode()?);
                }
                signed.extend(field.to_der()?);
            }
        }
        Ok(Self {
            version: version.ok_or(ber::Error::MissingElement)?,
            signed,
            unsigned_attributes,
        })
    }

    fn encode(self) -> ber::Result<Vec<u8>> {
        let mut fields = self.signed;
        if !self.unsigned_attributes.is_empty() {
            fields.extend(set_of(CONTEXT_1, self.unsigned_attributes)?);
        }
        tlv(&[SEQUENCE], &fields)
    }
}

fn has_archive_time_stamp(info: &read::SignerInfo<'_>) -> ber::Result<bool> {
    for attribute in &info.unsigned_attrs {
        if ARCHIVE_TIME_STAMPS.contains(&attribute.oid) {
            return Ok(true);
        }
        if attribute.oid == ID_COUNTERSIGNATURE {
            for value in &attribute.values {
                if has_archive_time_stamp(&read::SignerInfo::from_element(*value)?)? {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// The DER of each element of a set.
fn encoded(set: Element<'_>, tag: u8) -> ber::Result<Vec<Vec<u8>>> {
    set.children(tag)?
        .map(|element| element?.to_der())
        .collect()
}

/// A `SET OF` in the order DER asks for.
fn set_of(tag: u8, mut elements: Vec<Vec<u8>>) -> ber::Result<Vec<u8>> {
    elements.sort_unstable();
    tlv(&[tag], &elements.concat())
}
