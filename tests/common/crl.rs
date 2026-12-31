//! CRLs that a CA of the test PKI signs, with whatever dates, entries and extensions.

use der::Encode as _;
use rades::{Certificate, Crl, ObjectIdentifier};
use sha2::Digest as _;

use super::cms::{children, tlv};
use super::issue::{SUBJECT, extension};

const GENERALIZED_TIME: u8 = 0x18;
const REASON_CODE: &str = "2.5.29.21";
const EXPIRED_CERTS_ON_CRL: &str = "2.5.29.60";

/// The CRL to sign, which revokes nothing at first.
#[derive(Clone)]
pub struct CrlBuilder<'a> {
    issuer: Vec<u8>,
    key: &'a str,
    issued: &'a str,
    next_update: Option<&'a str>,
    revoked: Vec<Vec<u8>>,
    extensions: Vec<Vec<u8>>,
}

impl<'a> CrlBuilder<'a> {
    /// One of the CA `name`, `root` or `intermediate`, issued on 2026-12-15.
    pub fn of(name: &'a str) -> Self {
        let subject = &children(&children(&super::certificate_der(name))[0])[SUBJECT];
        Self::named(subject, name)
    }

    /// One of the CA with the DER name `issuer`, signed with the key of `root` or `intermediate`.
    pub fn named(issuer: &[u8], key: &'a str) -> Self {
        Self {
            issuer: issuer.to_vec(),
            key,
            issued: "20261215000000Z",
            next_update: Some("20270601000000Z"),
            revoked: Vec::new(),
            extensions: Vec::new(),
        }
    }

    /// Sets its `thisUpdate`, a `GeneralizedTime`.
    pub fn issued(mut self, time: &'a str) -> Self {
        self.issued = time;
        self
    }

    /// Sets its `nextUpdate`, a `GeneralizedTime`, or leaves it out.
    pub fn next_update(mut self, time: Option<&'a str>) -> Self {
        self.next_update = time;
        self
    }

    /// Revokes `certificate` at `time`, with a reason code or none.
    pub fn revoking(self, certificate: &Certificate, time: &str, reason: Option<u8>) -> Self {
        let reason = reason.map(|code| extension(REASON_CODE, false, &[0x0a, 1, code]));
        self.with_entry(certificate, time, reason.as_slice())
    }

    pub fn with_entry(
        mut self,
        certificate: &Certificate,
        time: &str,
        extensions: &[Vec<u8>],
    ) -> Self {
        let mut entry = tlv(0x02, certificate.serial_number());
        entry.extend(tlv(GENERALIZED_TIME, time.as_bytes()));
        if !extensions.is_empty() {
            entry.extend(tlv(0x30, &extensions.concat()));
        }
        self.revoked.push(tlv(0x30, &entry));
        self
    }

    /// Adds an `Extension` in DER.
    pub fn with(mut self, extension: Vec<u8>) -> Self {
        self.extensions.push(extension);
        self
    }

    /// Says that it keeps the status of the certificates expired since `time`.
    pub fn keeping_expired_since(self, time: &str) -> Self {
        let value = tlv(GENERALIZED_TIME, time.as_bytes());
        self.with(extension(EXPIRED_CERTS_ON_CRL, false, &value))
    }

    pub fn sign(&self) -> Crl {
        self.sign_over("1.2.840.10045.4.3.3", |tbs| {
            sha2::Sha384::digest(tbs).to_vec()
        })
    }

    pub fn sign_with_sha1(&self) -> Crl {
        self.sign_over("1.2.840.10045.4.1", |tbs| sha1::Sha1::digest(tbs).to_vec())
    }

    /// The same, saying that the signature is of the algorithm `oid`.
    pub fn sign_over(&self, oid: &str, digest: impl FnOnce(&[u8]) -> Vec<u8>) -> Crl {
        let oid = ObjectIdentifier::new_unwrap(oid).to_der().unwrap();
        let algorithm = tlv(0x30, &oid);
        let mut tbs = [tlv(0x02, &[1]), algorithm.clone(), self.issuer.clone()].concat();
        tbs.extend(tlv(GENERALIZED_TIME, self.issued.as_bytes()));
        if let Some(time) = self.next_update {
            tbs.extend(tlv(GENERALIZED_TIME, time.as_bytes()));
        }
        if !self.revoked.is_empty() {
            tbs.extend(tlv(0x30, &self.revoked.concat()));
        }
        if !self.extensions.is_empty() {
            tbs.extend(tlv(0xa0, &tlv(0x30, &self.extensions.concat())));
        }
        let tbs = tlv(0x30, &tbs);
        let value = super::sign_ecdsa_prehash(self.key, &digest(&tbs));
        let value = tlv(0x03, &[&[0], &value[..]].concat());
        Crl::from_der(&tlv(0x30, &[tbs, algorithm, value].concat())).unwrap()
    }
}
