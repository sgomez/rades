//! Certificates of the test PKI changed and issued again by the P-384 key of one of its CAs.

use der::Encode as _;
use rades::{Certificate, ObjectIdentifier};
use sha2::Digest as _;

use super::cms::{children, tlv};

/// Positions of fields of a `TBSCertificate`.
pub const SERIAL: usize = 1;
pub const ALGORITHM: usize = 2;
pub const ISSUER: usize = 3;
pub const VALIDITY: usize = 4;
pub const SUBJECT: usize = 5;
pub const PUBLIC_KEY: usize = 6;
const EXTENSIONS: usize = 7;

const ORGANIZATION: &[u8] = b"\x06\x03\x55\x04\x0a";
const COMMON_NAME: &[u8] = b"\x06\x03\x55\x04\x03";
pub const UTF8: u8 = 0x0c;
pub const PRINTABLE: u8 = 0x13;

/// The certificate `name` with the fields of its `TBSCertificate` edited, signed with the key of
/// `issuer`, `root` or `intermediate`.
pub fn issue(name: &str, issuer: &str, edit: impl FnOnce(&mut Vec<Vec<u8>>)) -> Certificate {
    Certificate::from_der(&issue_der(name, issuer, edit)).unwrap()
}

/// The same in DER.
pub fn issue_der(name: &str, issuer: &str, edit: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
    let digest = |tbs: &[u8]| sha2::Sha384::digest(tbs).to_vec();
    issue_der_with(name, issuer, "1.2.840.10045.4.3.3", digest, edit)
}

/// The same as [`issue`], signed over a SHA-1.
pub fn issue_with_sha1(
    name: &str,
    issuer: &str,
    edit: impl FnOnce(&mut Vec<Vec<u8>>),
) -> Certificate {
    Certificate::from_der(&issue_der_with_sha1(name, issuer, edit)).unwrap()
}

/// The same in DER.
pub fn issue_der_with_sha1(
    name: &str,
    issuer: &str,
    edit: impl FnOnce(&mut Vec<Vec<u8>>),
) -> Vec<u8> {
    let digest = |tbs: &[u8]| sha1::Sha1::digest(tbs).to_vec();
    issue_der_with(name, issuer, "1.2.840.10045.4.1", digest, edit)
}

fn issue_der_with(
    name: &str,
    issuer: &str,
    algorithm: &str,
    digest: impl FnOnce(&[u8]) -> Vec<u8>,
    edit: impl FnOnce(&mut Vec<Vec<u8>>),
) -> Vec<u8> {
    let algorithm = tlv(0x30, &oid(algorithm));
    let mut tbs = children(&children(&super::certificate_der(name))[0]);
    tbs[ALGORITHM].clone_from(&algorithm);
    edit(&mut tbs);
    let tbs = tlv(0x30, &tbs.concat());
    let value = super::sign_ecdsa_prehash(issuer, &digest(&tbs));
    let value = tlv(0x03, &[&[0], &value[..]].concat());
    tlv(0x30, &[tbs, algorithm, value].concat())
}

fn oid(id: &str) -> Vec<u8> {
    ObjectIdentifier::new_unwrap(id).to_der().unwrap()
}

/// Gives the `TBSCertificate` these extensions in DER, in place of those with their identifiers.
pub fn set_extensions(tbs: &mut [Vec<u8>], extensions: &[Vec<u8>]) {
    let kept = children(&children(&tbs[EXTENSIONS])[0]);
    let id = |extension: &[u8]| children(extension)[0].clone();
    let is_replaced = |kept: &Vec<u8>| extensions.iter().any(|new| id(new) == id(kept));
    let kept = kept.into_iter().filter(|kept| !is_replaced(kept));
    let all: Vec<_> = kept.chain(extensions.iter().cloned()).collect();
    tbs[EXTENSIONS] = tlv(0xa3, &tlv(0x30, &all.concat()));
}

/// An `Extension` with `value` in DER.
pub fn extension(id: &str, is_critical: bool, value: &[u8]) -> Vec<u8> {
    let critical: &[u8] = if is_critical { b"\x01\x01\xff" } else { b"" };
    tlv(0x30, &[&oid(id)[..], critical, &tlv(0x04, value)].concat())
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

/// The certificates of CAs below the root of the test PKI, each issued by the one before it, and
/// that of a signer below the last. `cas` has the common name of each and its extensions, and
/// `edit` changes the signer. A CA with the name of the one before it is self-issued.
pub fn chain(
    cas: &[(&str, Vec<Vec<u8>>)],
    edit: impl FnOnce(&mut Vec<Vec<u8>>),
) -> (Vec<Certificate>, Certificate) {
    let mut issuer = children(&children(&super::certificate_der("root"))[0])[SUBJECT].clone();
    let mut signed_by = "root";
    let mut certificates = Vec::new();
    for (common_name, extensions) in cas {
        let subject = name(UTF8, "rades test", common_name);
        certificates.push(issue("intermediate", signed_by, |tbs| {
            tbs[ISSUER].clone_from(&issuer);
            tbs[SUBJECT].clone_from(&subject);
            let is_ca = extension("2.5.29.19", true, b"\x30\x03\x01\x01\xff");
            set_extensions(tbs, &[&[is_ca], &extensions[..]].concat());
        }));
        issuer = subject;
        signed_by = "intermediate";
    }
    let signer = issue("signer-rsa", signed_by, |tbs| {
        tbs[ISSUER] = issuer;
        edit(tbs);
    });
    (certificates, signer)
}
