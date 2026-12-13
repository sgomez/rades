//! A `SignedData` to add to, new or taken from a finished signature, then written in DER
//! (RFC 5652, section 5.1).

use der::asn1::{ObjectIdentifier, OctetStringRef};
use der::{Decode, Encode};
use x509_cert::spki::AlgorithmIdentifierOwned;

use super::SignerPath;
use super::decode::malformed;
use crate::ber::{self, Element, tlv};
use crate::cms::read::{self, CONTEXT_0, CONTEXT_1, ID_COUNTERSIGNATURE, SEQUENCE, SET};
use crate::cms::{self, ID_DATA, ID_SIGNED_DATA};
use crate::{DigestAlgorithm, Error};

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
#[derive(Debug)]
pub(super) struct Rewrite {
    digest_algorithms: Vec<Vec<u8>>,
    content_type: ObjectIdentifier,
    encap_content_info: Vec<u8>,
    certificates: Vec<Vec<u8>>,
    revocation_infos: Vec<Vec<u8>>,
    signer_infos: Vec<SignerInfo>,
}

#[derive(Debug)]
struct SignerInfo {
    version: u8,
    /// Every field before the unsigned attributes.
    signed: Vec<u8>,
    unsigned_attributes: Vec<Vec<u8>>,
}

impl Rewrite {
    /// A `SignedData` over `id-data` with no signer, `content` being the one it embeds.
    pub(super) fn new(content: Option<&[u8]>) -> Result<Self, Error> {
        let mut encap_content_info = ID_DATA.to_der()?;
        if let Some(content) = content {
            let content = OctetStringRef::new(content)?.to_der()?;
            encap_content_info.extend(encoding(tlv(&[CONTEXT_0], &content))?);
        }
        Ok(Self {
            digest_algorithms: Vec::new(),
            content_type: ID_DATA,
            encap_content_info: encoding(tlv(&[SEQUENCE], &encap_content_info))?,
            certificates: Vec::new(),
            revocation_infos: Vec::new(),
            signer_infos: Vec::new(),
        })
    }

    /// Takes apart a signature [`decode`](super::decode()) accepts.
    ///
    /// # Errors
    /// [`Error::ArchiveTimeStamp`] if any signer or countersigner has one.
    pub(super) fn open(signature: &[u8]) -> Result<Self, Error> {
        let rewrite = Self::parse(signature).map_err(|e| malformed(&e))?;
        rewrite.ok_or(Error::ArchiveTimeStamp)
    }

    /// `None` if it has an archive time stamp.
    fn parse(signature: &[u8]) -> ber::Result<Option<Self>> {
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
                Some(set) => set.children(tag)?.map(|c| Ok(c?.raw().to_vec())).collect(),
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

    pub(super) fn content_type(&self) -> ObjectIdentifier {
        self.content_type
    }

    /// Adds a digest algorithm if the set lacks it, whatever its parameters.
    pub(super) fn add_digest_algorithm(&mut self, algorithm: DigestAlgorithm) -> Result<(), Error> {
        let identifier = algorithm.identifier();
        let listed = self.digest_algorithms.iter().any(|encoded| {
            AlgorithmIdentifierOwned::from_der(encoded).is_ok_and(|a| a.oid == identifier.oid)
        });
        if !listed {
            self.digest_algorithms.push(identifier.to_der()?);
        }
        Ok(())
    }

    /// Adds a certificate if the set lacks it.
    pub(super) fn add_certificate(&mut self, certificate: Vec<u8>) {
        if !self.certificates.contains(&certificate) {
            self.certificates.push(certificate);
        }
    }

    /// Adds a `SignerInfo` without unsigned attributes.
    pub(super) fn add_signer_info(&mut self, info: &cms::SignerInfo) -> Result<(), Error> {
        let info = Element::from_ber(&info.to_der()?).and_then(SignerInfo::parse);
        self.signer_infos.push(encoding(info)?);
        Ok(())
    }

    /// Adds each encoded `Attribute` to the unsigned ones of the signer at its path.
    pub(super) fn add_unsigned_attributes(
        &mut self,
        added: &[(&SignerPath, Vec<u8>)],
    ) -> Result<(), Error> {
        for (position, info) in self.signer_infos.iter_mut().enumerate() {
            let below: Vec<_> = added
                .iter()
                .filter(|(path, _)| path.signer == position)
                .map(|(path, attribute)| (path.countersignatures.as_slice(), attribute.as_slice()))
                .collect();
            encoding(info.add_unsigned_attributes(&below))?;
        }
        Ok(())
    }

    /// Adds each `SignerInfo` as a countersignature of the signer at its path.
    pub(super) fn add_countersignatures(
        &mut self,
        added: &[(SignerPath, cms::SignerInfo)],
    ) -> Result<(), Error> {
        let mut attributes = Vec::with_capacity(added.len());
        for (path, info) in added {
            attributes.push((path, encoding(countersignature(vec![info.to_der()?]))?));
        }
        self.add_unsigned_attributes(&attributes)
    }

    /// The signature with what was added.
    pub(super) fn finish(self) -> Result<Vec<u8>, Error> {
        encoding(self.encode())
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
        let has_certificate = |tag| self.certificates.iter().any(|c| c[0] == tag);
        let mut revocation_infos = self.revocation_infos.iter();
        if has_certificate(OTHER_CERTIFICATE)
            || revocation_infos.any(|info| info[0] == OTHER_REVOCATION_INFO)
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

    /// Adds encoded attributes, each with the path below this signer of the one that takes it.
    ///
    /// Those on the way to a path are written again; the rest keep the encoding received.
    fn add_unsigned_attributes(&mut self, added: &[(&[usize], &[u8])]) -> ber::Result<()> {
        let mut positions = 0..;
        for attribute in &mut self.unsigned_attributes {
            let received = read::UnsignedAttribute::from_element(Element::from_ber(attribute)?)?;
            if received.oid != ID_COUNTERSIGNATURE {
                continue;
            }
            let mut changed = false;
            let mut values = Vec::with_capacity(received.values.len());
            for (value, position) in received.values.iter().zip(&mut positions) {
                let below: Vec<_> = added
                    .iter()
                    .filter_map(|(path, new)| Some((path.strip_prefix(&[position])?, *new)))
                    .collect();
                values.push(if below.is_empty() {
                    value.raw().to_vec()
                } else {
                    changed = true;
                    let mut info = Self::parse(*value)?;
                    info.add_unsigned_attributes(&below)?;
                    info.encode()?
                });
            }
            if changed {
                *attribute = countersignature(values)?;
            }
        }
        for (path, new) in added {
            if path.is_empty() {
                self.unsigned_attributes.push(new.to_vec());
            }
        }
        Ok(())
    }

    fn encode(self) -> ber::Result<Vec<u8>> {
        let mut fields = self.signed;
        if !self.unsigned_attributes.is_empty() {
            fields.extend(set_of(CONTEXT_1, self.unsigned_attributes)?);
        }
        tlv(&[SEQUENCE], &fields)
    }
}

fn encoding<T>(result: ber::Result<T>) -> Result<T, Error> {
    result.map_err(|e| Error::Encoding(e.to_string()))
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

/// A `countersignature` attribute with these `SignerInfo`.
fn countersignature(infos: Vec<Vec<u8>>) -> ber::Result<Vec<u8>> {
    let mut attribute = ID_COUNTERSIGNATURE.to_der()?;
    attribute.extend(set_of(SET, infos)?);
    tlv(&[SEQUENCE], &attribute)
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
