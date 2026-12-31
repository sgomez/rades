//! Path validation (RFC 5280, section 6.1) in the shell model.

use der::asn1::ObjectIdentifier;
use x509_cert::ext::pkix::{AuthorityInfoAccessSyntax, BasicConstraints, KeyUsage};

use super::Candidate;
use super::status::Weaknesses;
use crate::Certificate;
use crate::validation::acceptance::valid_at;
use crate::validation::{FindingKind, Material, PathRule, Terms, judge_certificate};

const ID_CRL_DISTRIBUTION_POINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.31");
const ID_FRESHEST_CRL: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.46");
const ID_NO_REV_AVAIL: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.56");
const ID_VALASSURED_ST_CERTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.194121.2.1");
const ID_AD_OCSP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1");

/// The extensions that may be critical.
const PROCESSED: [ObjectIdentifier; 12] = [
    // keyUsage, subjectAltName, basicConstraints, nameConstraints and extKeyUsage.
    ObjectIdentifier::new_unwrap("2.5.29.15"),
    ObjectIdentifier::new_unwrap("2.5.29.17"),
    ObjectIdentifier::new_unwrap("2.5.29.19"),
    ObjectIdentifier::new_unwrap("2.5.29.30"),
    ObjectIdentifier::new_unwrap("2.5.29.37"),
    // certificatePolicies, policyMappings, policyConstraints and inhibitAnyPolicy.
    ObjectIdentifier::new_unwrap("2.5.29.32"),
    ObjectIdentifier::new_unwrap("2.5.29.33"),
    ObjectIdentifier::new_unwrap("2.5.29.36"),
    ObjectIdentifier::new_unwrap("2.5.29.54"),
    ID_CRL_DISTRIBUTION_POINTS,
    ID_NO_REV_AVAIL,
    // qcStatements, which declares and restricts nothing about the path.
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.3"),
];

/// What a certificate of a CA is worth in any chain.
pub(super) struct Authority {
    /// The faults that do not depend on what comes below it.
    faults: Vec<FindingKind>,
    /// What is weak in the signature of its issuer.
    pub(super) weaknesses: Weaknesses,
    path_length: Option<usize>,
    /// Whether it counts for the path length of those above it.
    counts: bool,
}

impl Authority {
    pub(super) fn of(candidate: &Candidate, terms: Terms) -> Self {
        let certificate = &*candidate.certificate;
        let tbs = certificate.inner().tbs_certificate();
        let constraints = tbs.get_extension::<BasicConstraints>().ok().flatten();
        let constraints = constraints.map(|(_, constraints)| constraints);
        let signs_certificates = match tbs.get_extension::<KeyUsage>() {
            Ok(usage) => usage.is_none_or(|(_, usage)| usage.key_cert_sign()),
            Err(_) => false,
        };
        let is_ca = constraints.as_ref().is_some_and(|c| c.ca);
        let broken = [
            (!valid_at(certificate, terms.at), PathRule::CaValidity),
            (!is_ca, PathRule::BasicConstraints),
            (!signs_certificates, PathRule::KeyCertSign),
            (has_no_rev_avail(certificate), PathRule::NoRevAvailInCa),
            (candidate.policies().maps_any, PathRule::AnyPolicyMapped),
        ];
        let broken = broken
            .into_iter()
            .filter_map(|(is_broken, rule)| is_broken.then_some(rule));
        let material = Material::CaCertificateSignature {
            certificate: candidate.id,
        };
        Self {
            faults: broken
                .chain(rules_of_any(candidate))
                .map(|rule| fault(candidate, rule))
                .collect(),
            weaknesses: Weaknesses {
                kinds: judge_certificate(certificate, material, terms),
                at: terms.at,
            },
            path_length: constraints.and_then(|c| c.path_len_constraint.map(usize::from)),
            counts: !candidate.is_self_issued,
        }
    }

    /// Whether it breaks no rule with `below` CAs that count between it and the end of the chain.
    pub(super) fn is_valid(&self, below: usize) -> bool {
        self.faults.is_empty() && self.allows(below)
    }

    fn allows(&self, below: usize) -> bool {
        self.path_length.is_none_or(|allowed| below <= allowed)
    }

    /// How many CAs count up to it, with `below` that do before it.
    pub(super) fn count(&self, below: usize) -> usize {
        below + usize::from(self.counts)
    }
}

/// What is wrong in `path`, which goes from the certificate of a signer or a TSA to a trust anchor,
/// of which nothing is asked.
pub(super) fn judge(path: &[&Candidate], terms: Terms) -> Vec<FindingKind> {
    let [first, cas @ .., _] = path else {
        return Vec::new();
    };
    let certificate = &*first.certificate;
    let contradicts = is_ca(certificate) && has_no_rev_avail(certificate);
    let rules = contradicts.then_some(PathRule::NoRevAvailInCa).into_iter();
    let rules = rules.chain(rules_of_any(first));
    let mut kinds: Vec<_> = rules.map(|rule| fault(first, rule)).collect();
    let mut below = 0;
    for ca in cas {
        let authority = ca.authority(terms);
        kinds.extend_from_slice(&authority.faults);
        if !authority.allows(below) {
            kinds.push(fault(ca, PathRule::PathLength));
        }
        kinds.extend_from_slice(&authority.weaknesses.kinds);
        below = authority.count(below);
    }
    kinds
}

pub(super) fn is_ca(certificate: &Certificate) -> bool {
    let tbs = certificate.inner().tbs_certificate();
    let constraints = tbs.get_extension::<BasicConstraints>();
    matches!(constraints, Ok(Some((_, constraints))) if constraints.ca)
}

pub(super) fn fault(candidate: &Candidate, rule: PathRule) -> FindingKind {
    let certificate = candidate.id;
    FindingKind::PathFault { certificate, rule }
}

/// The rules that `candidate` breaks among those for both CAs and signers.
pub(super) fn rules_of_any(candidate: &Candidate) -> impl Iterator<Item = PathRule> {
    let certificate = &*candidate.certificate;
    let extensions = certificate.inner().tbs_certificate().extensions();
    let unknown = extensions
        .into_iter()
        .flatten()
        .filter(|extension| extension.critical && !PROCESSED.contains(&extension.extn_id))
        .map(|extension| PathRule::CriticalExtension {
            extension: extension.extn_id,
        });
    let contradicts = has_no_rev_avail(certificate) && points_to_revocation_data(certificate);
    unknown
        .chain(contradicts.then_some(PathRule::NoRevAvailWithRevocationPointer))
        .chain(candidate.malformed())
}

fn has_no_rev_avail(certificate: &Certificate) -> bool {
    has(certificate, ID_NO_REV_AVAIL)
}

/// Whether it says that no revocation data is needed (RFC 9608, section 4; EN 319 412-1).
pub(super) fn is_exempt(certificate: &Certificate) -> bool {
    has_no_rev_avail(certificate) || has(certificate, ID_VALASSURED_ST_CERTS)
}

fn points_to_revocation_data(certificate: &Certificate) -> bool {
    let tbs = certificate.inner().tbs_certificate();
    let access = tbs.get_extension::<AuthorityInfoAccessSyntax>();
    let access = access.ok().flatten();
    has(certificate, ID_CRL_DISTRIBUTION_POINTS)
        || has(certificate, ID_FRESHEST_CRL)
        || access.is_some_and(|(_, access)| access.0.iter().any(|a| a.access_method == ID_AD_OCSP))
}

pub(super) fn has(certificate: &Certificate, id: ObjectIdentifier) -> bool {
    let mut extensions = certificate
        .inner()
        .tbs_certificate()
        .extensions()
        .into_iter()
        .flatten();
    extensions.any(|extension| extension.extn_id == id)
}
