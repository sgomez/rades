//! Whether a CRL covers a certificate, as its extensions say (RFC 5280, section 6.3.3 (b)).

use der::asn1::ObjectIdentifier;
use x509_cert::ext::pkix::crl::dp::DistributionPoint;
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::{CrlDistributionPoints, IssuingDistributionPoint};
use x509_cert::name::Name;

use super::name::NameKey;
use super::path::is_ca;
use super::revocation::ID_EXPIRED_CERTS_ON_CRL;
use crate::validation::RevocationDataFault;
use crate::{Certificate, Crl};

/// The extensions of a CRL that may be critical.
const PROCESSED: [ObjectIdentifier; 2] = [
    // issuingDistributionPoint.
    ObjectIdentifier::new_unwrap("2.5.29.28"),
    ID_EXPIRED_CERTS_ON_CRL,
];

/// What keeps `crl` from telling the status of `certificate`, whoever signed it.
pub(super) fn fault(crl: &Crl, certificate: &Certificate) -> Option<RevocationDataFault> {
    if crl.is_delta() {
        return Some(RevocationDataFault::Delta);
    }
    if crl.is_indirect() {
        return Some(RevocationDataFault::Indirect);
    }
    if crl.is_limited_to_some_reasons() {
        return Some(RevocationDataFault::SomeReasons);
    }
    let point = crl.issuing_distribution_point();
    if point.is_some_and(|point| !covers(point, certificate)) {
        return Some(RevocationDataFault::Scope);
    }
    let mut extensions = crl.extensions().iter();
    let unknown = extensions.find(|e| e.critical && !PROCESSED.contains(&e.extn_id));
    let unknown = unknown.map(|extension| extension.extn_id);
    unknown
        .or_else(|| crl.unknown_critical_entry_extension())
        .map(|extension| RevocationDataFault::CriticalExtension { extension })
}

/// Those that the distribution points of `certificate` name as the issuers of their CRLs.
pub(super) fn crl_issuers(certificate: &Certificate) -> Vec<NameKey> {
    let points = distribution_points(certificate).unwrap_or_default();
    let issuers = points.into_iter().filter_map(|point| point.crl_issuer);
    let directory = |name: GeneralName| match name {
        GeneralName::DirectoryName(name) => Some(NameKey::of(&name)),
        _ => None,
    };
    issuers.flatten().filter_map(directory).collect()
}

fn covers(point: &IssuingDistributionPoint, certificate: &Certificate) -> bool {
    let is_ca = is_ca(certificate);
    if point.only_contains_attribute_certs
        || point.only_contains_user_certs && is_ca
        || point.only_contains_ca_certs && !is_ca
    {
        return false;
    }
    let Some(name) = &point.distribution_point else {
        return true;
    };
    let issuer = certificate.inner().tbs_certificate().issuer();
    let own = points_of(certificate, issuer);
    full_names(name, issuer)
        .iter()
        .any(|name| own.contains(name))
}

/// The name of a distribution point.
#[derive(PartialEq)]
enum PointName {
    Directory(NameKey),
    Other(GeneralName),
}

impl From<&GeneralName> for PointName {
    fn from(name: &GeneralName) -> Self {
        match name {
            GeneralName::DirectoryName(name) => Self::Directory(NameKey::of(name)),
            other => Self::Other(other.clone()),
        }
    }
}

/// The names of the distribution points of `certificate`: without any, that of its issuer.
fn points_of(certificate: &Certificate, issuer: &Name) -> Vec<PointName> {
    let Some(points) = distribution_points(certificate) else {
        return vec![PointName::Directory(NameKey::of(issuer))];
    };
    let names = points.iter().map(|point| {
        let crl_issuer = point.crl_issuer.as_deref().unwrap_or_default();
        let Some(name) = &point.distribution_point else {
            return crl_issuer.iter().map(PointName::from).collect();
        };
        let directory = crl_issuer.iter().find_map(|name| match name {
            GeneralName::DirectoryName(name) => Some(name),
            _ => None,
        });
        full_names(name, directory.unwrap_or(issuer))
    });
    names.flatten().collect()
}

fn distribution_points(certificate: &Certificate) -> Option<Vec<DistributionPoint>> {
    let tbs = certificate.inner().tbs_certificate();
    let (_, points) = tbs.get_extension::<CrlDistributionPoints>().ok()??;
    Some(points.0)
}

/// The names of a distribution point, which may be relative to that of its CRL's `issuer`.
fn full_names(name: &DistributionPointName, issuer: &Name) -> Vec<PointName> {
    match name {
        DistributionPointName::FullName(names) => names.iter().map(PointName::from).collect(),
        DistributionPointName::NameRelativeToCRLIssuer(relative) => {
            let rdns = issuer.iter_rdn().chain([relative]);
            vec![PointName::Directory(NameKey::of_rdns(rdns))]
        }
    }
}
