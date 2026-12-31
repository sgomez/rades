//! The OCSP responses of the material and who may sign one (RFC 6960, section 4.2.2.2).

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use der::Decode;
use der::asn1::{Any, ObjectIdentifier};
use sha1::{Digest as _, Sha1};
use x509_cert::ext::pkix::ExtendedKeyUsage;

use super::issuer::Issuer;
use super::name::NameKey;
use super::path::{has, rules_of_any};
use super::revocation::{OCTETS, verify_data};
use super::status::{Status, Unproven};
use super::{Candidate, Chains, Id, VERIFICATION};
use crate::Certificate;
use crate::ocsp::{OcspEntry, OcspResponse, OcspStatus, ResponderId};
use crate::time_stamp::generalized_time;
use crate::validation::acceptance::valid_at;
use crate::validation::{Digested, FindingKind, PathRule, ResponderFault, RevocationDataFault};

const ID_OCSP_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9");
const ID_OCSP_NOCHECK: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.5");
const ID_ARCHIVE_CUTOFF: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.6");
/// The extensions of a response that may be critical.
const PROCESSED: [ObjectIdentifier; 4] = [
    // The nonce, which `OcspRequest::check` compares, the CRL references and the extended revoke.
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.2"),
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.3"),
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.9"),
    ID_ARCHIVE_CUTOFF,
];
/// How many responders in a row may each need the next to know that it is not revoked.
const RESPONDERS: usize = 8;

/// An OCSP response of the material.
pub(super) struct Answer {
    pub(super) response: Arc<OcspResponse>,
    id: OnceCell<Id>,
    /// Those it embeds.
    certificates: OnceCell<Vec<Candidate>>,
    /// Whether the key of each certificate made its signature, or why that is not known.
    verified: RefCell<HashMap<Id, Result<(), RevocationDataFault>>>,
}

impl Answer {
    fn new(response: &OcspResponse) -> Self {
        Self {
            response: Arc::new(response.clone()),
            id: OnceCell::new(),
            certificates: OnceCell::new(),
            verified: RefCell::default(),
        }
    }

    pub(super) fn id(&self) -> Id {
        *self.id.get_or_init(|| self.response.sha256())
    }

    fn certificates(&self) -> &[Candidate] {
        let embedded = || self.response.certificates().iter().map(Candidate::new);
        self.certificates.get_or_init(|| embedded().collect())
    }

    /// What reading it whole takes of the work limit.
    pub(super) fn cost(&self) -> usize {
        self.response.as_bytes().len() / OCTETS
    }
}

/// The OCSP responses of the material by the serial numbers they are about.
#[derive(Default)]
pub(super) struct Answers {
    all: Vec<Answer>,
    by_serial: HashMap<Vec<u8>, Vec<usize>>,
}

impl Answers {
    pub(super) fn of(responses: &[OcspResponse]) -> Self {
        let mut by_serial: HashMap<_, Vec<_>> = HashMap::new();
        for (position, response) in responses.iter().enumerate() {
            for serial in response.serial_numbers() {
                let positions = by_serial.entry(serial.to_vec()).or_default();
                if positions.last() != Some(&position) {
                    positions.push(position);
                }
            }
        }
        Self {
            all: responses.iter().map(Answer::new).collect(),
            by_serial,
        }
    }

    /// Those that may be about `certificate`, whose issuer may be another of the same serial number.
    pub(super) fn about(&self, certificate: &Certificate) -> impl Iterator<Item = &Answer> {
        let positions = self.by_serial.get(certificate.serial_number());
        let positions = positions.into_iter().flatten();
        positions.map(|&position| &self.all[position])
    }
}

/// Who signed a response that counts.
#[derive(Clone)]
pub(super) enum Signer<'c> {
    Ca,
    Responder {
        candidate: &'c Candidate,
        /// Its own, `None` if `ocsp-nocheck` waives it.
        status: Option<Rc<Status>>,
    },
}

/// What is being proved, so that nothing proves itself.
#[derive(Default)]
pub(super) struct Proving {
    /// The certificates whose status is being looked for, each needed by the one before it.
    certificates: Vec<Id>,
    /// The position of the first of them that ruled out a proof of a later one.
    cut_by: Option<usize>,
}

impl Proving {
    pub(super) fn start(&mut self, certificate: Id) {
        self.certificates.push(certificate);
    }

    fn cut(&mut self, position: usize) {
        let first = self.cut_by.map_or(position, |by| by.min(position));
        self.cut_by = Some(first);
    }

    /// Ends with the last certificate; whether its status is the same whatever it was needed for.
    pub(super) fn finish(&mut self) -> bool {
        self.certificates.pop();
        let position = self.certificates.len();
        let is_own = self.cut_by.is_none_or(|by| by >= position);
        if is_own {
            self.cut_by = None;
        }
        is_own
    }
}

impl Chains {
    /// Who signed what `answer` says in `entry` of `certificate`, which `issuer` issued, or why it
    /// does not count; if for want of the status of a responder, its certificate goes to `unproven`.
    pub(super) fn signer<'c>(
        &'c self,
        answer: &'c Answer,
        entry: &OcspEntry,
        certificate: &Candidate,
        issuer: &'c Issuer<'c>,
        unproven: &mut Unproven,
    ) -> Result<Result<Signer<'c>, RevocationDataFault>, FindingKind> {
        let response = &*answer.response;
        if let Some(fault) = entry_fault(response, entry, &certificate.certificate) {
            return Ok(Err(fault));
        }
        let mut fault = RevocationDataFault::NoResponder;
        let mut is_signed = false;
        let id = response.responder();
        let given = answer.certificates().iter().chain(self.responders(id)?);
        self.spend(answer.certificates().len())?;
        let given = given.filter(|other| other.id != issuer.candidate.id);
        for signer in std::iter::once(issuer.candidate).chain(given) {
            if !is_named(signer, id) {
                continue;
            }
            let authorized = match self.verify_answer(answer, signer)? {
                Ok(()) => {
                    let at = response.produced_at();
                    self.authorize(signer, issuer, at, unproven)?
                }
                Err(unverified) => {
                    if !is_signed {
                        fault = unverified;
                    }
                    continue;
                }
            };
            match authorized {
                Ok(signer) => return Ok(Ok(signer)),
                Err(unauthorized) if !is_signed => {
                    is_signed = true;
                    fault = unauthorized;
                }
                Err(_) => {}
            }
        }
        Ok(Err(fault))
    }

    /// The certificates of the material that may be of the responder `id`.
    fn responders(&self, id: &ResponderId) -> Result<Vec<&Candidate>, FindingKind> {
        match id {
            ResponderId::Name(name) => {
                let named = self.material.of_subject(&NameKey::of(name));
                self.spend(named.len())?;
                Ok(named.iter().collect())
            }
            ResponderId::KeyHash(_) => {
                self.spend(self.material.ids.len())?;
                let all = self.material.by_subject.values().flatten();
                let mut found: Vec<_> = all.filter(|c| is_named(c, id)).collect();
                found.sort_by_key(|candidate| candidate.id);
                Ok(found)
            }
        }
    }

    /// Whether the key of `signer` made the signature of `answer`.
    fn verify_answer(
        &self,
        answer: &Answer,
        signer: &Candidate,
    ) -> Result<Result<(), RevocationDataFault>, FindingKind> {
        if let Some(verified) = answer.verified.borrow().get(&signer.id) {
            return Ok(*verified);
        }
        self.spend(VERIFICATION + answer.cost())?;
        let response = &answer.response;
        let verified = verify_data(
            &signer.certificate,
            response.signature_algorithm(),
            response.signed_part(),
            response.signature(),
        );
        answer.verified.borrow_mut().insert(signer.id, verified);
        Ok(verified)
    }

    /// Whether `signer`, whose key signed a response at `at`, may answer for `issuer`.
    fn authorize<'c>(
        &self,
        signer: &'c Candidate,
        issuer: &Issuer<'_>,
        at: Duration,
        unproven: &mut Unproven,
    ) -> Result<Result<Signer<'c>, RevocationDataFault>, FindingKind> {
        if signer.id == issuer.candidate.id {
            let was_valid = issuer.is_anchor || valid_at(&issuer.candidate.certificate, at);
            let signer = was_valid.then_some(Signer::Ca);
            return Ok(signer.ok_or(RevocationDataFault::IssuerValidity));
        }
        let status = self.responder_status(signer, issuer, at, unproven)?;
        Ok(status
            .map(|status| Signer::Responder {
                candidate: signer,
                status,
            })
            .map_err(|fault| RevocationDataFault::Responder { fault }))
    }

    /// The status of `responder`, `None` if it needs none, or why it may not answer for `issuer`.
    fn responder_status(
        &self,
        responder: &Candidate,
        issuer: &Issuer<'_>,
        at: Duration,
        unproven: &mut Unproven,
    ) -> Result<Result<Option<Rc<Status>>, ResponderFault>, FindingKind> {
        let certificate = &*responder.certificate;
        let tbs = Digested::new(certificate.tbs().unwrap_or_default());
        if responder.issuer != issuer.candidate.subject
            || !self.is_issuer(issuer.candidate, responder, &tbs)?
        {
            return Ok(Err(ResponderFault::Issuer));
        }
        if !signs_responses(certificate) {
            return Ok(Err(ResponderFault::Purpose));
        }
        let nocheck = PathRule::CriticalExtension {
            extension: ID_OCSP_NOCHECK,
        };
        let own = rules_of_any(responder).find(|rule| *rule != nocheck);
        let names = self.broken_names(issuer.candidate, responder, true)?;
        if let Some(rule) = own.or(names.first().copied()) {
            return Ok(Err(ResponderFault::Path { rule }));
        }
        if !valid_at(certificate, at) {
            return Ok(Err(ResponderFault::Validity));
        }
        let mut proving = self.proving.borrow_mut();
        let mut needed = proving.certificates.iter();
        if let Some(position) = needed.position(|id| *id == responder.id) {
            proving.cut(position);
            return Ok(Err(ResponderFault::OwnStatus));
        }
        if has(certificate, ID_OCSP_NOCHECK) {
            return Ok(Ok(None));
        }
        if proving.certificates.len() > RESPONDERS {
            proving.cut(0);
            return Ok(Err(ResponderFault::StatusUnknown));
        }
        drop(proving);
        let status = self.status(responder, issuer)?;
        Ok(if status.is_revoked(self.now) {
            Err(ResponderFault::Revoked)
        } else if status.is_known() || unproven.counts {
            Ok(Some(status))
        } else {
            let own = (responder.id, Arc::clone(&responder.certificate));
            let unproven = &mut unproven.certificates;
            for needed in std::iter::once(&own).chain(&status.unproven.certificates) {
                if !unproven.iter().any(|(id, _)| *id == needed.0) {
                    unproven.push(needed.clone());
                }
            }
            Err(ResponderFault::StatusUnknown)
        })
    }
}

/// What keeps `entry` from telling the status of `certificate`, whoever signed it.
fn entry_fault(
    response: &OcspResponse,
    entry: &OcspEntry,
    certificate: &Certificate,
) -> Option<RevocationDataFault> {
    let mut extensions = response.extensions().iter().chain(entry.extensions());
    if let Some(unknown) = extensions.find(|e| e.critical && !PROCESSED.contains(&e.extn_id)) {
        let extension = unknown.extn_id;
        return Some(RevocationDataFault::CriticalExtension { extension });
    }
    if entry.status() == OcspStatus::Unknown {
        return Some(RevocationDataFault::UnknownStatus);
    }
    let expired = entry.this_update() > certificate.not_after();
    (expired && !keeps_status(entry, certificate))
        .then_some(RevocationDataFault::CertificateExpired)
}

/// Whether `entry` has the status of a certificate that had already expired.
fn keeps_status(entry: &OcspEntry, certificate: &Certificate) -> bool {
    let mut extensions = entry.extensions().iter();
    let cutoff = extensions
        .find(|extension| extension.extn_id == ID_ARCHIVE_CUTOFF)
        .and_then(|extension| Any::from_der(extension.extn_value.as_bytes()).ok())
        .and_then(|time| generalized_time(&time).ok());
    cutoff.is_some_and(|cutoff| certificate.not_after() >= cutoff)
}

fn is_named(certificate: &Candidate, id: &ResponderId) -> bool {
    match id {
        ResponderId::Name(name) => certificate.subject == NameKey::of(name),
        ResponderId::KeyHash(hash) => {
            let tbs = certificate.certificate.inner().tbs_certificate();
            let key = &tbs.subject_public_key_info().subject_public_key;
            Sha1::digest(key.raw_bytes())[..] == hash[..]
        }
    }
}

fn signs_responses(certificate: &Certificate) -> bool {
    let tbs = certificate.inner().tbs_certificate();
    let purposes = tbs.get_extension::<ExtendedKeyUsage>();
    matches!(purposes, Ok(Some((_, purposes))) if purposes.0.contains(&ID_OCSP_SIGNING))
}
