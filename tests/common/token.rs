//! Time-stamp tokens `openssl ts` does not make: those of the test TSA changed and signed again.

use std::time::Duration;

use sha2::Digest as _;

use super::cms::{attribute, children, content_info, signed_data, signer_infos, tlv};

const ID_TST_INFO: &[u8] = b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04";
pub const CONTENT_TYPE: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x03";
pub const MESSAGE_DIGEST: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x04";
pub const SIGNING_CERTIFICATE_V2: &[u8] = b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x2f";
/// The tag of `TSTInfo.tsa`.
pub const TSA: u8 = 0xa0;
/// Positions of fields of a `TSTInfo`.
pub const IMPRINT: usize = 2;
pub const GEN_TIME: usize = 4;

/// What a token says and who signs it.
pub struct Token {
    /// The fields of the `TSTInfo`.
    pub info: Vec<Vec<u8>>,
    pub content_type: Vec<u8>,
    /// The key of the test PKI that signs.
    pub key: String,
    /// The certificate in DER, which need not be that of the key.
    pub certificate: Vec<u8>,
}

/// The parts of a certificate that name it.
struct Names {
    serial: Vec<u8>,
    issuer: Vec<u8>,
    subject: Vec<u8>,
}

fn names(certificate: &[u8]) -> Names {
    let tbs = children(&children(certificate)[0]);
    Names {
        serial: tbs[1].clone(),
        issuer: tbs[3].clone(),
        subject: tbs[5].clone(),
    }
}

/// `TSTInfo.tsa` with the subject of `certificate`.
pub fn tsa(certificate: &[u8]) -> Vec<u8> {
    tlv(TSA, &tlv(0xa4, &names(certificate).subject))
}

impl Token {
    /// What `tests/tsa/<name>.tsr` says, to be signed by `signer`.
    pub fn of(name: &str, signer: &str) -> Self {
        Self::with_certificate(name, signer, super::certificate_der(signer))
    }

    pub fn with_certificate(name: &str, key: &str, certificate: Vec<u8>) -> Self {
        let content = children(&signed_data(&original(name))[2])[1].clone();
        let mut info = children(super::split(&children(&content)[0]).1);
        *info.iter_mut().find(|field| field[0] == TSA).unwrap() = tsa(&certificate);
        Self {
            info,
            content_type: ID_TST_INFO.to_vec(),
            key: key.to_owned(),
            certificate,
        }
    }

    /// What `tests/tsa/content.tsr` says, over `data` at `time` in Unix seconds, signed by `tsa`.
    pub fn over(data: &[u8], time: u64) -> Self {
        let mut token = Self::of("content", "tsa");
        let algorithm = children(&token.info[IMPRINT])[0].clone();
        let digest = tlv(0x04, &sha2::Sha256::digest(data));
        token.info[IMPRINT] = tlv(0x30, &[algorithm, digest].concat());
        let time = der::DateTime::from_unix_duration(Duration::from_secs(time)).unwrap();
        let text = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            time.year(),
            time.month(),
            time.day(),
            time.hour(),
            time.minutes(),
            time.seconds()
        );
        token.info[GEN_TIME] = tlv(0x18, text.as_bytes());
        token
    }

    pub fn sign(&self) -> Vec<u8> {
        self.sign_with(|_| ())
    }

    /// Signs with the signed attributes edited.
    pub fn sign_with(&self, edit: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
        let original = original("content");
        let info = tlv(0x30, &self.info.concat());
        let digest = sha2::Sha256::digest(&info);
        let reference = tlv(0x04, &sha2::Sha256::digest(&self.certificate));
        let reference = tlv(0x30, &tlv(0x30, &tlv(0x30, &reference)));
        let mut attributes = vec![
            attribute(CONTENT_TYPE, &self.content_type),
            attribute(MESSAGE_DIGEST, &tlv(0x04, &digest)),
            attribute(SIGNING_CERTIFICATE_V2, &reference),
        ];
        edit(&mut attributes);
        attributes.sort();
        let signed = attributes.concat();
        let names = names(&self.certificate);
        let mut info_fields = children(&signer_infos(&original)[0]);
        info_fields[1] = tlv(0x30, &[names.issuer, names.serial].concat());
        info_fields[3] = tlv(0xa0, &signed);
        let value = super::sign_rsa_sha256_with(&self.key, &tlv(0x31, &signed));
        info_fields[5] = tlv(0x04, &value);
        let mut fields = signed_data(&original);
        let content = tlv(0xa0, &tlv(0x04, &info));
        fields[2] = tlv(0x30, &[self.content_type.clone(), content].concat());
        fields[3] = tlv(0xa0, &self.certificate);
        fields[4] = tlv(0x31, &tlv(0x30, &info_fields.concat()));
        content_info(&fields)
    }
}

/// The token of `tests/tsa/<name>.tsr`.
pub fn original(name: &str) -> Vec<u8> {
    children(&super::read(&format!("tsa/{name}.tsr")))[1].clone()
}
