//! The signed qualifying properties (EN 319 132-1 clause 5.2), and their v1 forms for the trial.

use der::Encode;

use super::write::{base64, digest, escape};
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
    let cert_digest = digest(algorithm, &algorithm.digest(&certificate));
    let signing_certificate = signing_certificate(signer, &cert_digest, options);
    let mut out = format!(
        "<xades:SignedSignatureProperties><xades:SigningTime>{}</xades:SigningTime>{signing_certificate}",
        signer.time.to_xml(),
    );
    if let Some(policy) = &options.policy {
        let hash = match policy.hash_algorithm() {
            PolicyHashAlgorithm::Digest(hash) => {
                hash.check_length(policy.hash())?;
                digest(hash, policy.hash())
            }
            PolicyHashAlgorithm::Sha1 => format!(
                "<ds:DigestMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\"/>\
                 <ds:DigestValue>{}</ds:DigestValue>",
                base64(policy.hash())
            ),
        };
        let identifier = match &options.policy_uri {
            Some(uri) => format!("<xades:Identifier>{}</xades:Identifier>", escape(uri)),
            None => format!(
                "<xades:Identifier Qualifier=\"OIDAsURN\">urn:oid:{}</xades:Identifier>",
                policy.identifier()
            ),
        };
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
             {identifier}</xades:SigPolicyId>\
             <xades:SigPolicyHash>{hash}</xades:SigPolicyHash>{qualifiers}</xades:SignaturePolicyId>\
             </xades:SignaturePolicyIdentifier>"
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
        let name = versioned(options, "SignatureProductionPlace");
        out.push_str(&format!("<xades:{name}>{place}</xades:{name}>"));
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
        let name = versioned(options, "SignerRole");
        out.push_str(&format!(
            "<xades:{name}><xades:ClaimedRoles>{roles}</xades:ClaimedRoles></xades:{name}>"
        ));
    }
    out.push_str("</xades:SignedSignatureProperties>");
    Ok(out)
}

/// `SigningCertificateV2`, or `SigningCertificate` with `IssuerSerial` for the trial.
fn signing_certificate(signer: Signer<'_>, cert_digest: &str, options: &Options) -> String {
    if options.v1_properties {
        let tbs = &signer.certificate.inner().tbs_certificate();
        format!(
            "<xades:SigningCertificate><xades:Cert><xades:CertDigest>{cert_digest}</xades:CertDigest>\
             <xades:IssuerSerial><ds:X509IssuerName>{}</ds:X509IssuerName>\
             <ds:X509SerialNumber>{}</ds:X509SerialNumber></xades:IssuerSerial>\
             </xades:Cert></xades:SigningCertificate>",
            escape(&tbs.issuer().to_string()),
            decimal(tbs.serial_number().as_bytes()),
        )
    } else {
        format!(
            "<xades:SigningCertificateV2><xades:Cert><xades:CertDigest>{cert_digest}</xades:CertDigest>\
             </xades:Cert></xades:SigningCertificateV2>"
        )
    }
}

fn versioned(options: &Options, name: &str) -> String {
    if options.v1_properties {
        name.to_owned()
    } else {
        format!("{name}V2")
    }
}

/// A big-endian unsigned integer in decimal.
fn decimal(bytes: &[u8]) -> String {
    let mut digits = vec![0u8];
    for &byte in bytes {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            let value = u32::from(*digit) * 256 + carry;
            *digit = (value % 10) as u8;
            carry = value / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    while digits.len() > 1 && digits.last() == Some(&0) {
        digits.pop();
    }
    digits.iter().rev().map(|d| char::from(b'0' + d)).collect()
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
