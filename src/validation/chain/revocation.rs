//! The status of the certificates of a chain, from the CRLs of the material (RFC 5280, section 6.3)
//! and its OCSP responses (RFC 6960).
//!
//! Only the CA that issued a certificate, or an OCSP responder that it issued directly, signs data
//! that counts for it, so none needs one more chain.

use std::cell::{OnceCell, RefCell};
use std::cmp::Reverse;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use der::Decode;
use der::asn1::{GeneralizedTime, ObjectIdentifier};
use x509_cert::Version;
use x509_cert::ext::pkix::KeyUsage;
use x509_cert::spki::AlgorithmIdentifierOwned;

use super::freshness::fresh_until;
use super::issuer::Issuer;
use super::name::NameKey;
use super::ocsp::{Answer, Signer};
use super::path::is_exempt;
use super::result::Data;
use super::status::{Responder, Revocation, Status, Used, Weaknesses};
use super::{Candidate, Chains, Id, VERIFICATION, scope};
use crate::ocsp::{OcspEntry, OcspStatus};
use crate::validation::acceptance::valid_at;
use crate::validation::algorithm::scheme_of;
use crate::validation::end_dates::{judge_certificate, judge_signature_by};
use crate::validation::{
    Digested, FindingKind, Material, RevocationDataFault, Verification, verify,
};
use crate::{Certificate, Crl};

pub(super) const ID_EXPIRED_CERTS_ON_CRL: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.5.29.60");
/// The octets of revocation data that take as much of the work limit as comparing two certificates.
pub(super) const OCTETS: usize = 8192;

/// A CRL of the material.
struct Listed {
    crl: Crl,
    id: OnceCell<Id>,
    /// Whether the key of each certificate made its signature, or why that is not known.
    verified: RefCell<HashMap<Id, Result<(), RevocationDataFault>>>,
}

impl Listed {
    fn id(&self) -> Id {
        *self.id.get_or_init(|| self.crl.sha256())
    }

    /// What reading it whole takes of the work limit.
    fn cost(&self) -> usize {
        self.crl.as_bytes().len() / OCTETS
    }
}

/// The CRLs of the material by their issuer.
#[derive(Default)]
pub(super) struct Crls(HashMap<NameKey, Vec<Listed>>);

impl Crls {
    pub(super) fn of(crls: &[Crl]) -> Self {
        let mut by_issuer: HashMap<_, Vec<_>> = HashMap::new();
        for crl in crls {
            let listed = Listed {
                crl: crl.clone(),
                id: OnceCell::new(),
                verified: RefCell::default(),
            };
            let of_issuer = by_issuer.entry(NameKey::of(crl.issuer_name())).or_default();
            of_issuer.push(listed);
        }
        Self(by_issuer)
    }

    /// Those that may list `certificate`: of its issuer, or an indirect one of whom it names.
    fn about(&self, certificate: &Candidate) -> Vec<&Listed> {
        let own = self.0.get(&certificate.issuer).into_iter().flatten();
        let mut named = scope::crl_issuers(&certificate.certificate);
        named.retain(|issuer| *issuer != certificate.issuer);
        let others = named.iter().filter_map(|issuer| self.0.get(issuer));
        let indirect = others.flatten().filter(|listed| listed.crl.is_indirect());
        own.chain(indirect).collect()
    }
}

/// Data that counts for a certificate.
enum Acceptable<'c> {
    Crl(&'c Listed),
    Ocsp(&'c Answer, &'c OcspEntry, Signer<'c>),
}

impl Acceptable<'_> {
    fn this_update(&self) -> Duration {
        match self {
            Self::Crl(listed) => listed.crl.this_update(),
            Self::Ocsp(_, entry, _) => entry.this_update(),
        }
    }

    fn id(&self) -> Id {
        match self {
            Self::Crl(listed) => listed.id(),
            Self::Ocsp(answer, ..) => answer.id(),
        }
    }

    fn next_update(&self) -> Option<Duration> {
        match self {
            Self::Crl(listed) => listed.crl.next_update(),
            Self::Ocsp(_, entry, _) => entry.next_update(),
        }
    }

    /// What reading it whole takes of the work limit.
    fn cost(&self) -> usize {
        match self {
            Self::Crl(listed) => listed.cost(),
            Self::Ocsp(answer, ..) => answer.cost(),
        }
    }

    /// What it says of the revocation of `certificate`, whenever that was.
    fn revocation(&self, certificate: &Certificate) -> Option<Revocation> {
        match self {
            Self::Crl(listed) => {
                let entry = listed.crl.entry(certificate.serial_number());
                entry.map(Revocation::from)
            }
            Self::Ocsp(_, entry, _) => match entry.status() {
                OcspStatus::Revoked { time, reason } => Some(Revocation { time, reason }),
                OcspStatus::Good | OcspStatus::Unknown => None,
            },
        }
    }
}

impl Chains {
    /// The status of `certificate`, which `issuer` issued. That it was revoked counts whichever
    /// certificate of that CA shows it, unless there is later data by `issuer`.
    pub(super) fn status(
        &self,
        certificate: &Candidate,
        issuer: &Issuer<'_>,
    ) -> Result<Rc<Status>, FindingKind> {
        let key = (certificate.id, issuer.key());
        if let Some(status) = self.statuses.borrow().get(&key) {
            return Ok(Rc::clone(status));
        }
        self.proving.borrow_mut().start(certificate.id);
        let status = Rc::new(self.find_status(certificate, issuer)?);
        if self.proving.borrow_mut().finish() {
            let mut statuses = self.statuses.borrow_mut();
            statuses.insert(key, Rc::clone(&status));
        }
        Ok(status)
    }

    fn find_status(
        &self,
        certificate: &Candidate,
        issuer: &Issuer<'_>,
    ) -> Result<Status, FindingKind> {
        let mut status = self.status_by(certificate, issuer)?;
        if !status.is_exempt {
            // Each reads the certificate again, even if no data is about it.
            let work = 1 + certificate.certificate.der().len() / super::OCTETS;
            for other in issuer.others() {
                self.spend(work)?;
                status.count_revocation(self.status_by(certificate, &other)?);
            }
        }
        Ok(status)
    }

    /// The status by one certificate of the CA alone; nothing is asked of the validity of a trust
    /// anchor.
    fn status_by(
        &self,
        certificate: &Candidate,
        issuer: &Issuer<'_>,
    ) -> Result<Status, FindingKind> {
        let mut status = Status {
            is_exempt: is_exempt(&certificate.certificate),
            ..Status::default()
        };
        if status.is_exempt {
            return Ok(status);
        }
        let mut acceptable = self.acceptable(certificate, issuer, &mut status, false)?;
        let is_required = self.constraints.requires_revocation_data();
        let is_told = acceptable.is_empty() && !status.unproven.certificates.is_empty();
        if is_told && !is_required {
            // Not to require the status of a responder does not hide what it revoked.
            acceptable = self.acceptable(certificate, issuer, &mut status, true)?;
            let used: Vec<_> = acceptable.iter().map(Acceptable::id).collect();
            status.rejected.retain(|(id, _)| !used.contains(id));
        }
        let latest = acceptable.iter().map(Acceptable::this_update).max();
        acceptable.retain(|data| Some(data.this_update()) == latest);
        // Of those as late, the one that is fresh for longer goes first.
        acceptable
            .sort_by_key(|data| Reverse(fresh_until(data.this_update(), data.next_update(), None)));
        for data in acceptable {
            self.spend(1 + data.cost())?;
            let revocation = data.revocation(&certificate.certificate);
            let revoked = revocation.filter(|revocation| revocation.time <= self.now);
            if status.data.is_none() || revoked.is_some() {
                status.weaknesses = self.weaknesses(&data, &issuer.candidate.certificate);
                status.data = Some(self.used(data, issuer));
                status.revoked = revoked;
            }
            if revoked.is_some() {
                break;
            }
        }
        Ok(status)
    }

    /// The data that counts for `certificate`; that which does not is noted in `status`. With
    /// `any_revocation`, one told by an OCSP responder of unknown status does.
    fn acceptable<'c>(
        &'c self,
        certificate: &Candidate,
        issuer: &'c Issuer<'c>,
        status: &mut Status,
        any_revocation: bool,
    ) -> Result<Vec<Acceptable<'c>>, FindingKind> {
        let mut acceptable = Vec::new();
        let mut reject = |id, fault| {
            if !status.rejected.contains(&(id, fault)) {
                status.rejected.push((id, fault));
            }
        };
        for listed in self.crls.about(certificate) {
            self.spend(1)?;
            match self.fault(listed, certificate, issuer)? {
                None => acceptable.push(Acceptable::Crl(listed)),
                Some(fault) => reject(listed.id(), fault),
            }
        }
        for answer in self.answers.about(&certificate.certificate) {
            self.spend(1 + answer.cost())?;
            let entries = answer
                .response
                .entries(&certificate.certificate, &issuer.candidate.certificate);
            for entry in entries {
                let revokes = matches!(entry.status(), OcspStatus::Revoked { .. });
                let unproven = &mut status.unproven;
                unproven.counts = any_revocation && revokes;
                match self.signer(answer, entry, certificate, issuer, unproven)? {
                    Ok(signer) => acceptable.push(Acceptable::Ocsp(answer, entry, signer)),
                    Err(fault) => reject(answer.id(), fault),
                }
            }
        }
        Ok(acceptable)
    }

    /// `data` as what decides for a certificate of `issuer`.
    fn used(&self, data: Acceptable<'_>, issuer: &Issuer<'_>) -> Used {
        let (this_update, next_update) = (data.this_update(), data.next_update());
        let outside = |by: &Candidate| (!valid_at(&by.certificate, self.now)).then_some(by.id);
        let of_ca = if issuer.is_anchor {
            None
        } else {
            outside(issuer.candidate)
        };
        let (data, id, issuer_out_of_bounds, responder) = match data {
            Acceptable::Crl(listed) => (
                Data::Crl(Box::new(listed.crl.clone())),
                listed.id(),
                of_ca,
                None,
            ),
            Acceptable::Ocsp(answer, _, signer) => {
                let data = Data::Ocsp(Arc::clone(&answer.response));
                match signer {
                    Signer::Ca => (data, answer.id(), of_ca, None),
                    Signer::Responder { candidate, status } => {
                        let responder = status.map(|status| Responder {
                            id: candidate.id,
                            certificate: Arc::clone(&candidate.certificate),
                            status,
                        });
                        (data, answer.id(), outside(candidate), responder)
                    }
                }
            }
        };
        Used {
            data,
            id,
            this_update,
            next_update,
            issuer_out_of_bounds,
            responder,
        }
    }

    /// Why a CRL does not count for `certificate`, if so.
    fn fault(
        &self,
        listed: &Listed,
        certificate: &Candidate,
        issuer: &Issuer<'_>,
    ) -> Result<Option<RevocationDataFault>, FindingKind> {
        let crl = &listed.crl;
        let (issuer, is_anchor) = (issuer.candidate, issuer.is_anchor);
        let certificate = &*certificate.certificate;
        if let Some(fault) = scope::fault(crl, certificate) {
            return Ok(Some(fault));
        }
        let expired = crl.this_update() > certificate.not_after();
        if expired && !keeps_status(crl, certificate) {
            return Ok(Some(RevocationDataFault::CertificateExpired));
        }
        if !is_anchor && !valid_at(&issuer.certificate, crl.this_update()) {
            return Ok(Some(RevocationDataFault::IssuerValidity));
        }
        if !signs_crls(&issuer.certificate) {
            return Ok(Some(RevocationDataFault::CrlSign));
        }
        if let Some(verified) = listed.verified.borrow().get(&issuer.id) {
            return Ok(verified.err());
        }
        self.spend(VERIFICATION + listed.cost())?;
        let (algorithm, signed) = (crl.signature_algorithm(), crl.signed_part());
        let verified = verify_data(&issuer.certificate, algorithm, signed, crl.signature());
        listed.verified.borrow_mut().insert(issuer.id, verified);
        Ok(verified.err())
    }

    /// What is weak in the signature of `data` and in that of the certificate of its responder.
    fn weaknesses(&self, data: &Acceptable<'_>, issuer: &Certificate) -> Weaknesses {
        let terms = self.terms(self.now);
        let (id, algorithm, responder) = match data {
            Acceptable::Crl(listed) => (listed.id(), listed.crl.signature_algorithm(), None),
            Acceptable::Ocsp(answer, _, signer) => {
                let responder = match signer {
                    Signer::Ca => None,
                    Signer::Responder { candidate, .. } => Some(&*candidate.certificate),
                };
                let algorithm = answer.response.signature_algorithm();
                (answer.id(), algorithm, responder)
            }
        };
        let material = Material::RevocationDataSignature { data: id };
        // One rades does not compute was not verified.
        let mut weaknesses = scheme_of(algorithm).map_or_else(
            |_| Vec::new(),
            |scheme| judge_signature_by(responder.unwrap_or(issuer), scheme, material, terms),
        );
        let certified = responder.map(|r| judge_certificate(r, material, terms));
        for weakness in certified.into_iter().flatten() {
            if !weaknesses.contains(&weakness) {
                weaknesses.push(weakness);
            }
        }
        Weaknesses {
            kinds: weaknesses,
            at: self.now,
        }
    }
}

/// Whether `crl` has the status of a certificate that had already expired.
fn keeps_status(crl: &Crl, certificate: &Certificate) -> bool {
    let mut extensions = crl.extensions().iter();
    let since = extensions
        .find(|extension| extension.extn_id == ID_EXPIRED_CERTS_ON_CRL)
        .and_then(|extension| GeneralizedTime::from_der(extension.extn_value.as_bytes()).ok());
    since.is_some_and(|since| certificate.not_after() >= since.to_unix_duration())
}

fn signs_crls(issuer: &Certificate) -> bool {
    let tbs = issuer.inner().tbs_certificate();
    let usage = tbs.get_extension::<KeyUsage>();
    tbs.version() != Version::V3 || matches!(usage, Ok(Some((_, usage))) if usage.crl_sign())
}

/// Whether the key of `issuer` made `signature`, over the `signed` bytes of revocation data.
pub(super) fn verify_data(
    issuer: &Certificate,
    algorithm: &AlgorithmIdentifierOwned,
    signed: &[u8],
    signature: &[u8],
) -> Result<(), RevocationDataFault> {
    let unsupported = |algorithm| RevocationDataFault::UnsupportedAlgorithm { algorithm };
    let scheme = scheme_of(algorithm).map_err(unsupported)?;
    match verify(issuer, scheme, &Digested::new(signed), signature) {
        Verification::Verified => Ok(()),
        Verification::Failed => Err(RevocationDataFault::Signature),
        Verification::Unsupported(algorithm) => Err(unsupported(algorithm)),
    }
}
