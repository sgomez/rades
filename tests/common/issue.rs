//! Certificates of the test PKI changed and issued again by the P-384 key of one of its CAs.

use rades::Certificate;
use sha2::Digest as _;

use super::cms::{children, tlv};

/// Positions of fields of a `TBSCertificate`.
pub const SERIAL: usize = 1;
pub const ISSUER: usize = 3;
pub const VALIDITY: usize = 4;
pub const SUBJECT: usize = 5;

const ORGANIZATION: &[u8] = b"\x06\x03\x55\x04\x0a";
const COMMON_NAME: &[u8] = b"\x06\x03\x55\x04\x03";
pub const UTF8: u8 = 0x0c;
pub const PRINTABLE: u8 = 0x13;

/// The certificate `name` with the fields of its `TBSCertificate` edited, signed with the key of
/// `issuer`, `root` or `intermediate`.
pub fn issue(name: &str, issuer: &str, edit: impl FnOnce(&mut Vec<Vec<u8>>)) -> Certificate {
    let mut certificate = children(&super::certificate_der(name));
    let mut tbs = children(&certificate[0]);
    edit(&mut tbs);
    certificate[0] = tlv(0x30, &tbs.concat());
    let digest = sha2::Sha384::digest(&certificate[0]);
    let value = super::sign_ecdsa_prehash(issuer, &digest);
    certificate[2] = tlv(0x03, &[&[0], &value[..]].concat());
    Certificate::from_der(&tlv(0x30, &certificate.concat())).unwrap()
}

/// A `Name` with an organization and a common name in the string type `tag`.
pub fn name(tag: u8, organization: &str, common_name: &str) -> Vec<u8> {
    let rdn = |oid: &[u8], value: &str| {
        let attribute = [oid, &tlv(tag, value.as_bytes())].concat();
        tlv(0x31, &tlv(0x30, &attribute))
    };
    let rdns = [
        rdn(ORGANIZATION, organization),
        rdn(COMMON_NAME, common_name),
    ];
    tlv(0x30, &rdns.concat())
}
