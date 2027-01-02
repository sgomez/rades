//! The signed attributes of a signer.

use der::asn1::{Any, ObjectIdentifier, OctetString, SetOfVec};
use der::{Decode, Encode};
use x509_cert::attr::Attribute as DerAttribute;
use x509_cert::ext::pkix::name::GeneralName;

use super::{Options, Profile};
use crate::cms::{
    self, CmsAlgorithmProtection, EssCertIdV2, ID_CMS_ALGORITHM_PROTECTION,
    ID_COMMITMENT_TYPE_INDICATION, ID_CONTENT_HINTS, ID_CONTENT_IDENTIFIER, ID_CONTENT_REFERENCE,
    ID_CONTENT_TIME_STAMP, ID_CONTENT_TYPE, ID_MESSAGE_DIGEST, ID_MIME_TYPE,
    ID_SIGNING_CERTIFICATE_V2, ID_SIGNING_TIME, IssuerSerial, SigningCertificateV2,
};
use crate::signature_policy::ID_SIGNATURE_POLICY;
use crate::signer_attributes::{ID_SIGNER_ATTRIBUTES_V2, ID_SIGNER_LOCATION};
use crate::{Certificate, DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

/// The signed attributes; a countersignature has no `content_type` (RFC 5652, section 11.4).
pub(super) fn signed_attributes(
    profile: Profile,
    message_digest: Vec<u8>,
    content_type: Option<ObjectIdentifier>,
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: Option<&Options>,
) -> Result<SetOfVec<DerAttribute>, Error> {
    let digest_algorithm = algorithm.digest_in("CAdES")?;
    let legacy = options.map_or(&[][..], |options| &options.legacy_digests);
    digest_algorithm.check_creation(legacy)?;
    let mut attributes = vec![attribute(
        ID_MESSAGE_DIGEST,
        &OctetString::new(message_digest)?,
    )?];
    if profile == Profile::Cades {
        attributes.push(attribute(ID_SIGNING_TIME, &signing_time.to_time())?);
    }
    if let Some(content_type) = content_type {
        attributes.push(attribute(ID_CONTENT_TYPE, &content_type)?);
    }
    if let Some(options) = options {
        attributes.push(attribute(
            ID_SIGNING_CERTIFICATE_V2,
            &signing_certificate_v2(certificate, digest_algorithm)?,
        )?);
        if profile == Profile::Cades {
            attributes.push(attribute(
                ID_CMS_ALGORITHM_PROTECTION,
                &CmsAlgorithmProtection {
                    digest_algorithm: digest_algorithm.identifier(),
                    signature_algorithm: algorithm.identifier()?,
                },
            )?);
        }
        attributes.extend(optional_attributes(options)?);
    }
    Ok(SetOfVec::try_from(attributes)?)
}

fn optional_attributes(options: &Options) -> Result<Vec<DerAttribute>, Error> {
    let mut attributes = Vec::new();
    if let Some(mime_type) = &options.mime_type {
        attributes.push(attribute(ID_MIME_TYPE, mime_type)?);
    }
    if let Some(hints) = &options.content_hints {
        attributes.push(attribute(
            ID_CONTENT_HINTS,
            &cms::ContentHints {
                description: hints.description.clone(),
                content_type: hints.content_type,
            },
        )?);
    }
    if let Some(identifier) = &options.content_identifier {
        attributes.push(attribute(
            ID_CONTENT_IDENTIFIER,
            &OctetString::new(identifier.as_slice())?,
        )?);
    }
    if let Some(reference) = &options.content_reference {
        attributes.push(attribute(
            ID_CONTENT_REFERENCE,
            &cms::ContentReference {
                content_type: reference.content_type,
                signed_content_identifier: OctetString::new(
                    reference.signed_content_identifier.as_slice(),
                )?,
                originator_signature_value: OctetString::new(
                    reference.originator_signature_value.as_slice(),
                )?,
            },
        )?);
    }
    if let Some(policy) = &options.signature_policy {
        attributes.push(DerAttribute {
            oid: ID_SIGNATURE_POLICY,
            values: SetOfVec::try_from(vec![Any::from_der(&policy.to_der()?)?])?,
        });
    }
    match options.commitment_types.as_slice() {
        [] => {}
        [indication] => attributes.push(raw_attribute(
            ID_COMMITMENT_TYPE_INDICATION,
            &indication.to_der()?,
        )?),
        _ => return Err(Error::SeveralCommitmentTypes),
    }
    if let Some(location) = &options.signer_location {
        attributes.push(raw_attribute(ID_SIGNER_LOCATION, &location.to_der()?)?);
    }
    if let Some(signer_attributes) = &options.signer_attributes {
        attributes.push(raw_attribute(
            ID_SIGNER_ATTRIBUTES_V2,
            &signer_attributes.to_der()?,
        )?);
    }
    if let Some(token) = &options.content_time_stamp {
        attributes.push(raw_attribute(ID_CONTENT_TIME_STAMP, &token.to_der()?)?);
    }
    Ok(attributes)
}

pub(super) fn raw_attribute(oid: ObjectIdentifier, value: &[u8]) -> Result<DerAttribute, Error> {
    Ok(DerAttribute {
        oid,
        values: SetOfVec::try_from(vec![Any::from_der(value)?])?,
    })
}

pub(super) fn attribute(oid: ObjectIdentifier, value: &impl Encode) -> Result<DerAttribute, Error> {
    Ok(DerAttribute {
        oid,
        values: SetOfVec::try_from(vec![Any::from_der(&value.to_der()?)?])?,
    })
}

fn signing_certificate_v2(
    certificate: &Certificate,
    digest_algorithm: DigestAlgorithm,
) -> Result<SigningCertificateV2, Error> {
    // With SHA-1 it would take the v1 attribute (EN 319 122-1), which rades does not create.
    let digest_algorithm = match digest_algorithm {
        DigestAlgorithm::Sha1 => DigestAlgorithm::Sha256,
        other => other,
    };
    let tbs = certificate.inner().tbs_certificate();
    Ok(SigningCertificateV2 {
        certs: vec![EssCertIdV2 {
            hash_algorithm: (digest_algorithm != DigestAlgorithm::Sha256)
                .then(|| digest_algorithm.identifier()),
            cert_hash: OctetString::new(digest_algorithm.digest(certificate.der()))?,
            issuer_serial: IssuerSerial {
                issuer: vec![GeneralName::DirectoryName(tbs.issuer().clone())],
                serial_number: tbs.serial_number().clone(),
            },
        }],
    })
}
