//! OCSP responses that a CA of the test PKI, or a responder with the key of one of its signers, signs.

use der::Encode as _;
use rades::ObjectIdentifier;
use rades::ocsp::OcspResponse;
use sha2::Digest as _;

use super::cms::{children, tlv};
use super::issue::{ISSUER, PUBLIC_KEY, SUBJECT, extension, set_extensions};

const GENERALIZED_TIME: u8 = 0x18;
const OCTET_STRING: u8 = 0x04;
const SHA1: &str = "1.3.14.3.2.26";
const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const ECDSA_WITH_SHA1: &str = "1.2.840.10045.4.1";
const ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
const SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
const ID_BASIC: &str = "1.3.6.1.5.5.7.48.1.1";
const ARCHIVE_CUTOFF: &str = "1.3.6.1.5.5.7.48.1.6";
const EXTENDED_KEY_USAGE: &str = "2.5.29.37";
const OCSP_SIGNING: &str = "1.3.6.1.5.5.7.3.9";
pub const NOCHECK: &str = "1.3.6.1.5.5.7.48.1.5";

/// The DER certificate `name` issued by `issuer` as that of an OCSP responder, with more extensions.
pub fn responder(name: &str, issuer: &str, extensions: &[Vec<u8>]) -> Vec<u8> {
    super::issue::issue_der(name, issuer, |tbs| answers_ocsp(tbs, extensions))
}

/// Gives a `TBSCertificate` the purpose of an OCSP responder and more extensions.
pub fn answers_ocsp(tbs: &mut [Vec<u8>], extensions: &[Vec<u8>]) {
    let purpose = extension(EXTENDED_KEY_USAGE, false, &tlv(0x30, &oid(OCSP_SIGNING)));
    set_extensions(tbs, &[&[purpose], extensions].concat());
}

pub fn nocheck() -> Vec<u8> {
    extension(NOCHECK, false, b"\x05\x00")
}

/// The response to sign, good at first.
#[derive(Clone)]
pub struct OcspBuilder {
    key: String,
    /// The subject of the signer and the contents of its key.
    signer: (Vec<u8>, Vec<u8>),
    by_key: bool,
    has_sha256_id: bool,
    /// The issuer name, the key of the issuer and the serial number of who it is about.
    about: (Vec<u8>, Vec<u8>, Vec<u8>),
    status: Vec<u8>,
    issued: String,
    produced: Option<String>,
    next_update: Option<String>,
    embedded: Vec<u8>,
    extensions: Vec<Vec<u8>>,
}

fn tbs(der: &[u8]) -> Vec<Vec<u8>> {
    children(&children(der)[0])
}

/// The key of a `TBSCertificate`, without its count of unused bits.
fn point(tbs: &[Vec<u8>]) -> Vec<u8> {
    super::split(&children(&tbs[PUBLIC_KEY])[1]).1[1..].to_vec()
}

fn oid(id: &str) -> Vec<u8> {
    ObjectIdentifier::new_unwrap(id).to_der().unwrap()
}

impl OcspBuilder {
    /// One about the DER `certificate`, of the CA `issuer`, signed by this and issued on 2026-12-15.
    pub fn of(issuer: &str, certificate: &[u8]) -> Self {
        let signer = super::certificate_der(issuer);
        Self::by(issuer, &signer, issuer, certificate)
    }

    /// The same, signed by `signer` with the key `key`.
    pub fn by(key: &str, signer: &[u8], issuer: &str, certificate: &[u8]) -> Self {
        let [signer, certificate] = [signer, certificate].map(tbs);
        let issuer = tbs(&super::certificate_der(issuer));
        let serial = certificate[super::issue::SERIAL].clone();
        Self {
            key: key.to_owned(),
            signer: (signer[SUBJECT].clone(), point(&signer)),
            by_key: false,
            has_sha256_id: false,
            about: (certificate[ISSUER].clone(), point(&issuer), serial),
            status: tlv(0x80, b""),
            issued: "20261215000000Z".to_owned(),
            produced: None,
            next_update: Some("20270601000000Z".to_owned()),
            embedded: Vec::new(),
            extensions: Vec::new(),
        }
    }

    /// Sets its `thisUpdate` and `producedAt`, a `GeneralizedTime`.
    pub fn issued(mut self, time: &str) -> Self {
        time.clone_into(&mut self.issued);
        self
    }

    /// Sets its `producedAt` apart.
    pub fn produced(mut self, time: &str) -> Self {
        self.produced = Some(time.to_owned());
        self
    }

    pub fn next_update(mut self, time: Option<&str>) -> Self {
        self.next_update = time.map(str::to_owned);
        self
    }

    /// Says that the certificate was revoked at `time`, with a reason code.
    pub fn revoking(mut self, time: &str, reason: u8) -> Self {
        let reason = tlv(0xa0, &[0x0a, 1, reason]);
        let time = tlv(GENERALIZED_TIME, time.as_bytes());
        self.status = tlv(0xa1, &[time, reason].concat());
        self
    }

    pub fn unknown(mut self) -> Self {
        self.status = tlv(0x82, b"");
        self
    }

    /// Embeds the DER `certificate`.
    pub fn embedding(mut self, certificate: &[u8]) -> Self {
        self.embedded.extend(certificate);
        self
    }

    /// Names its signer by the SHA-1 of its key.
    pub fn by_key(mut self) -> Self {
        self.by_key = true;
        self
    }

    pub fn with_sha256_id(mut self) -> Self {
        self.has_sha256_id = true;
        self
    }

    /// Adds an extension in DER to what it says of the certificate.
    pub fn with(mut self, extension: Vec<u8>) -> Self {
        self.extensions.push(extension);
        self
    }

    pub fn with_archive_cutoff(self, time: &str) -> Self {
        let value = tlv(GENERALIZED_TIME, time.as_bytes());
        self.with(extension(ARCHIVE_CUTOFF, false, &value))
    }

    pub fn sign(&self) -> OcspResponse {
        if self.key.starts_with("signer-rsa") {
            return self.sign_by(SHA256_WITH_RSA, |data| {
                super::sign_rsa_sha256_with(&self.key, data)
            });
        }
        self.sign_by(ECDSA_WITH_SHA256, |data| {
            super::sign_ecdsa_prehash(&self.key, &sha2::Sha256::digest(data))
        })
    }

    pub fn sign_with_sha1(&self) -> OcspResponse {
        self.sign_by(ECDSA_WITH_SHA1, |data| {
            super::sign_ecdsa_prehash(&self.key, &sha1::Sha1::digest(data))
        })
    }

    fn cert_id(&self) -> Vec<u8> {
        let hash = |data: &[u8]| {
            if self.has_sha256_id {
                sha2::Sha256::digest(data).to_vec()
            } else {
                sha1::Sha1::digest(data).to_vec()
            }
        };
        let id = if self.has_sha256_id { SHA256 } else { SHA1 };
        let (name, key, serial) = &self.about;
        let hashes = [name, key].map(|value| tlv(OCTET_STRING, &hash(value)));
        let algorithm = tlv(0x30, &oid(id));
        tlv(0x30, &[algorithm, hashes.concat(), serial.clone()].concat())
    }

    fn sign_by(&self, algorithm: &str, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> OcspResponse {
        let time = |time: &str| tlv(GENERALIZED_TIME, time.as_bytes());
        let mut single = [self.cert_id(), self.status.clone(), time(&self.issued)].concat();
        if let Some(next) = &self.next_update {
            single.extend(tlv(0xa0, &time(next)));
        }
        if !self.extensions.is_empty() {
            single.extend(tlv(0xa1, &tlv(0x30, &self.extensions.concat())));
        }
        let (name, key) = &self.signer;
        let responder = if self.by_key {
            tlv(0xa2, &tlv(OCTET_STRING, &sha1::Sha1::digest(key)))
        } else {
            tlv(0xa1, name)
        };
        let produced = time(self.produced.as_ref().unwrap_or(&self.issued));
        let singles = tlv(0x30, &tlv(0x30, &single));
        let data = tlv(0x30, &[responder, produced, singles].concat());
        let value = sign(&data);
        let value = tlv(0x03, &[&[0], &value[..]].concat());
        let mut basic = [data, tlv(0x30, &oid(algorithm)), value].concat();
        if !self.embedded.is_empty() {
            basic.extend(tlv(0xa0, &tlv(0x30, &self.embedded)));
        }
        let basic = tlv(OCTET_STRING, &tlv(0x30, &basic));
        let bytes = tlv(0x30, &[oid(ID_BASIC), basic].concat());
        let der = tlv(0x30, &[&[0x0a, 1, 0], &tlv(0xa0, &bytes)[..]].concat());
        OcspResponse::from_der(&der).unwrap()
    }
}
