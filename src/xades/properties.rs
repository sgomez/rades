//! The signed qualifying properties (EN 319 132-1 clause 5.2), V2 forms only.

use der::Encode;

use super::write::{digest, escape};
use super::{Options, Signer, XadesError};
use crate::signature_policy::PolicyHashAlgorithm;
use crate::{CommitmentType, DigestAlgorithm, Error, PolicyQualifier};

/// `SignedSignatureProperties`.
pub(super) fn signature_properties(
    signer: Signer<'_>,
    algorithm: DigestAlgorithm,
    options: &Options,
) -> Result<String, Error> {
    let certificate = signer.certificate.inner().to_der()?;
    let mut out = format!(
        "<xades:SignedSignatureProperties><xades:SigningTime>{}</xades:SigningTime>\
         <xades:SigningCertificateV2><xades:Cert><xades:CertDigest>{}</xades:CertDigest>\
         </xades:Cert></xades:SigningCertificateV2>",
        signer.time.to_xml(),
        digest(algorithm, &algorithm.digest(&certificate)),
    );
    if let Some(policy) = &options.policy {
        let PolicyHashAlgorithm::Digest(hash) = policy.hash_algorithm() else {
            return Err(XadesError::Unsupported("a sha-1 policy hash").into());
        };
        hash.check_length(policy.hash())?;
        let mut qualifiers = String::new();
        for qualifier in policy.qualifiers() {
            let PolicyQualifier::Spuri(uri) = qualifier else {
                return Err(XadesError::Unsupported("a policy qualifier other than spuri").into());
            };
            qualifiers.push_str(&format!(
                "<xades:SigPolicyQualifier><xades:SPURI>{}</xades:SPURI></xades:SigPolicyQualifier>",
                escape(uri)
            ));
        }
        if !qualifiers.is_empty() {
            qualifiers =
                format!("<xades:SigPolicyQualifiers>{qualifiers}</xades:SigPolicyQualifiers>");
        }
        out.push_str(&format!(
            "<xades:SignaturePolicyIdentifier><xades:SignaturePolicyId><xades:SigPolicyId>\
             <xades:Identifier Qualifier=\"OIDAsURN\">urn:oid:{}</xades:Identifier></xades:SigPolicyId>\
             <xades:SigPolicyHash>{}</xades:SigPolicyHash>{qualifiers}</xades:SignaturePolicyId>\
             </xades:SignaturePolicyIdentifier>",
            policy.identifier(),
            digest(hash, policy.hash()),
        ));
    }
    if let Some(location) = &options.location {
        if location.postal_address_lines().is_some() {
            return Err(XadesError::Unsupported("a postal address").into());
        }
        let mut place = String::new();
        if let Some(city) = location.locality_name() {
            place.push_str(&format!(
                "<xades:City>{}</xades:City>",
                text(city, "locality")?
            ));
        }
        if let Some(country) = location.country_name() {
            place.push_str(&format!(
                "<xades:CountryName>{}</xades:CountryName>",
                text(country, "country")?
            ));
        }
        if place.is_empty() {
            return Err(Error::EmptySignerLocation);
        }
        out.push_str(&format!(
            "<xades:SignatureProductionPlaceV2>{place}</xades:SignatureProductionPlaceV2>"
        ));
    }
    if let Some(attributes) = &options.signer_attributes {
        if attributes.certified_attributes().is_some()
            || attributes.signed_assertions().is_some()
            || !attributes.unreadable_roles().is_empty()
        {
            return Err(Error::UnsupportedSignerAttributes);
        }
        if attributes.roles().is_empty() {
            return Err(Error::NoClaimedRoles);
        }
        let mut roles = String::new();
        for role in attributes.roles() {
            roles.push_str(&format!(
                "<xades:ClaimedRole>{}</xades:ClaimedRole>",
                text(role, "role")?
            ));
        }
        out.push_str(&format!(
            "<xades:SignerRoleV2><xades:ClaimedRoles>{roles}</xades:ClaimedRoles></xades:SignerRoleV2>"
        ));
    }
    out.push_str("</xades:SignedSignatureProperties>");
    Ok(out)
}

fn text(value: &str, field: &'static str) -> Result<String, Error> {
    if value.trim().is_empty() {
        return Err(Error::EmptyText { field });
    }
    Ok(escape(value))
}

/// The URI XAdES names a commitment type by (TS 119 172-1 Annex B).
fn commitment_uri(commitment: CommitmentType) -> Result<&'static str, Error> {
    Ok(match commitment {
        CommitmentType::ProofOfOrigin => "http://uri.etsi.org/01903/v1.2.2#ProofOfOrigin",
        CommitmentType::ProofOfReceipt => "http://uri.etsi.org/01903/v1.2.2#ProofOfReceipt",
        CommitmentType::ProofOfDelivery => "http://uri.etsi.org/01903/v1.2.2#ProofOfDelivery",
        CommitmentType::ProofOfSender => "http://uri.etsi.org/01903/v1.2.2#ProofOfSender",
        CommitmentType::ProofOfApproval => "http://uri.etsi.org/01903/v1.2.2#ProofOfApproval",
        CommitmentType::ProofOfCreation => "http://uri.etsi.org/01903/v1.2.2#ProofOfCreation",
        CommitmentType::Other(_) => {
            return Err(XadesError::Unsupported("a commitment type named by an oid alone").into());
        }
    })
}

/// `SignedDataObjectProperties`, or nothing if it would be empty.
pub(super) fn data_object_properties(
    formats: &[(String, String)],
    commitment: Option<CommitmentType>,
    time_stamps: &[String],
) -> Result<String, Error> {
    let mut out = String::new();
    for (reference, mime) in formats {
        out.push_str(&format!(
            "<xades:DataObjectFormat ObjectReference=\"#{reference}\"><xades:MimeType>{}\
             </xades:MimeType></xades:DataObjectFormat>",
            escape(mime)
        ));
    }
    if let Some(commitment) = commitment {
        out.push_str(&format!(
            "<xades:CommitmentTypeIndication><xades:CommitmentTypeId><xades:Identifier>{}\
             </xades:Identifier></xades:CommitmentTypeId><xades:AllSignedDataObjects/>\
             </xades:CommitmentTypeIndication>",
            commitment_uri(commitment)?
        ));
    }
    for stamp in time_stamps {
        out.push_str(stamp);
    }
    Ok(if out.is_empty() {
        out
    } else {
        format!("<xades:SignedDataObjectProperties>{out}</xades:SignedDataObjectProperties>")
    })
}
