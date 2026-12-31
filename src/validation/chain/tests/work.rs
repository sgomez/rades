//! What each step takes of the work limit.

use std::time::Duration;

use p384::ecdsa::signature::Signer as _;
use p384::ecdsa::{DerSignature, SigningKey};
use p384::pkcs8::DecodePrivateKey as _;

use super::super::issuer::Given;
use super::super::{Accepts, Candidate, Chains, Pool, VERIFICATION, names, policies};
use super::{INTERMEDIATE, INTERMEDIATE_CRL, NOW, OCSP_RESPONSE, ROOT, decoys};
use crate::ber::{Element, tlv};
use crate::ocsp::OcspResponse;
use crate::validation::best_signature_time::chain_at;
use crate::validation::{Context, InputContext, ValidationMaterial};
use crate::{Certificate, Crl};

pub(super) const SIGNER_RSA: &str = include_str!("../../../../tests/pki/signer-rsa.crt");
pub(super) const SIGNER_ECDSA: &str = include_str!("../../../../tests/pki/signer-ecdsa.crt");
const INTERMEDIATE_KEY: &str = include_str!("../../../../tests/pki/intermediate.key");
const SEQUENCE: u8 = 0x30;
const OCTET_STRING: u8 = 0x04;
/// The octets of a long extension, and what the data that has it takes for them.
const LONG: usize = 1 << 14;
const LONG_COST: usize = 2;

pub(super) fn certificate(pem: &str) -> Certificate {
    Certificate::from_pem(pem).unwrap()
}

pub(super) fn candidate(pem: &str) -> Candidate {
    Candidate::new(&certificate(pem))
}

pub(super) fn children(der: &[u8]) -> Vec<Vec<u8>> {
    let element = Element::from_ber(der).unwrap();
    let children = element.children(element.tag()).unwrap();
    children.map(|c| c.unwrap().raw().to_vec()).collect()
}

pub(super) fn wrap(tag: u8, contents: &[Vec<u8>]) -> Vec<u8> {
    tlv(&[tag], &contents.concat()).unwrap()
}

/// What `step` takes of the work limit of `chains`.
fn spent<T>(chains: &Chains, step: impl FnOnce() -> T) -> usize {
    let before = chains.left.get();
    step();
    before - chains.left.get()
}

/// The fields of revocation data with a long extension more in the last, under `tag`.
fn lengthened(signed: &[u8], tag: u8) -> Vec<u8> {
    let mut fields = children(signed);
    let last = fields.pop().unwrap();
    assert_eq!(last[0], tag);
    let mut extensions = children(&children(&last)[0]);
    let id = b"\x06\x03\x2a\x03\x04".to_vec();
    let value = wrap(OCTET_STRING, &[vec![0; LONG]]);
    extensions.push(wrap(SEQUENCE, &[id, value]));
    fields.push(wrap(tag, &[wrap(SEQUENCE, &extensions)]));
    wrap(SEQUENCE, &fields)
}

/// `der`, whose first field is signed, with a long extension and signed again by the intermediate CA.
fn resigned(der: &[u8], tag: u8) -> Vec<u8> {
    let mut fields = children(der);
    fields[0] = lengthened(&fields[0], tag);
    let key = SigningKey::from_pkcs8_pem(INTERMEDIATE_KEY).unwrap();
    let signature: DerSignature = key.sign(&fields[0]);
    fields[2] = wrap(0x03, &[vec![0], signature.as_bytes().to_vec()]);
    wrap(SEQUENCE, &fields)
}

fn long_crl() -> Crl {
    Crl::from_der(&resigned(INTERMEDIATE_CRL, 0xa0)).unwrap()
}

fn long_response() -> OcspResponse {
    let response = children(OCSP_RESPONSE);
    let bytes = children(&children(&response[1])[0]);
    let basic = Element::from_ber(&bytes[1]).unwrap().contents();
    let basic = wrap(OCTET_STRING, &[resigned(basic, 0xa1)]);
    let bytes = wrap(SEQUENCE, &[bytes[0].clone(), basic]);
    let response = [response[0].clone(), wrap(0xa0, &[bytes])];
    OcspResponse::from_der(&wrap(SEQUENCE, &response)).unwrap()
}

/// What the status of `signer` by the intermediate CA, the trust anchor, takes with `material`.
fn status_cost(signer: &str, material: &ValidationMaterial) -> usize {
    let anchors = [certificate(INTERMEDIATE)];
    let context = Context::new(NOW).trust_anchors(&anchors).material(material);
    let chains = Chains::new(&context);
    let (signer, ca) = (candidate(signer), candidate(INTERMEDIATE));
    let given = Given::new(&chains.anchors, None);
    let issuer = chains.issuer(&ca, true, &given).unwrap();
    spent(&chains, || {
        let status = chains.status(&signer, &issuer).unwrap();
        assert!(status.data.is_some(), "{:?}", status.rejected);
    })
}

#[test]
fn long_revocation_data_takes_more() {
    // To look at it, to verify it and to read it.
    let mut material = ValidationMaterial::new();
    material.add_crl(long_crl());
    let read = 1 + LONG_COST;
    let verified = VERIFICATION + LONG_COST;
    assert_eq!(status_cost(SIGNER_RSA, &material), 1 + verified + read);

    // To find whom it is about, it is read once more.
    let mut material = ValidationMaterial::new();
    material.add_ocsp_response(long_response());
    let taken = status_cost(SIGNER_RSA, &material);
    assert_eq!(taken, read + verified + read);
}

#[test]
fn each_certificate_of_a_name_is_looked_at_once() {
    let mut chains = Chains::new(&Context::new(NOW));
    chains.material = Pool::of(&decoys(4));
    let (anchors, carried) = (Pool::of(&decoys(2)), Pool::of(&decoys(3)));
    let given = Given::new(&anchors, Some(&carried));
    let ca = candidate(INTERMEDIATE);
    let taken = spent(&chains, || chains.issuer(&ca, false, &given).is_ok());
    assert_eq!(taken, 2 + 3 + 4);
}

#[test]
fn the_status_by_another_certificate_of_the_ca_reads_the_certificate_again() {
    let chains = Chains::new(&Context::new(NOW));
    let anchors = Pool::of(&[certificate(INTERMEDIATE)]);
    let given = Given::new(&anchors, None);
    let (signer, ca) = (candidate(SIGNER_RSA), candidate(INTERMEDIATE));
    // The same certificate counts apart as an anchor.
    let issuer = chains.issuer(&ca, false, &given).unwrap();
    assert!(signer.certificate.der().len() < super::super::OCTETS);
    let taken = spent(&chains, || chains.status(&signer, &issuer).is_ok());
    assert_eq!(taken, 1);
}

#[test]
fn a_search_takes_more_the_longer_its_paths_are() {
    const CAS: usize = VERIFICATION;
    let root = certificate(ROOT);
    let serial = root.serial_number();
    let at = root.der().windows(serial.len()).position(|w| w == serial);
    let renewed: Vec<_> = (1..)
        .take(CAS + 1)
        .map(|by| {
            let mut der = root.der().to_vec();
            der[at.unwrap() + 1] = by;
            Certificate::from_der(&der).unwrap()
        })
        .collect();
    let mut chains = Chains::new(&Context::new(NOW));
    chains.material = Pool::of(&renewed[1..]);
    chains.left.set(usize::MAX);
    // Each was issued by the next.
    for (child, certificate) in renewed.iter().enumerate() {
        for (issuer, other) in renewed.iter().enumerate() {
            let pair = (certificate.sha256(), other.sha256());
            let mut verified = chains.verified.borrow_mut();
            verified.insert(pair, issuer == child + 1);
        }
    }
    let first = Candidate::new(&renewed[0]);
    let anchors = Pool::default();
    let given = Given::new(&anchors, None);
    let taken = spent(&chains, || {
        assert!(matches!(
            chains.search(&first, &given, Accepts::Any),
            Ok(None)
        ));
    });
    let looked_at = CAS * (CAS + 1);
    let compared = CAS * (CAS + 1) / 2;
    // Those above the two paths at least as long as a verification.
    let of_long_paths = 2 * CAS;
    assert_eq!(taken, looked_at + compared + of_long_paths);
}

#[test]
fn names_and_policies_take_at_least_one() {
    let ca = constrained(&root_name());
    let signer = candidate(SIGNER_RSA);
    assert!(ca.certificate.der().len() < super::super::OCTETS);
    assert_eq!(names::cost(&ca, &signer), 1);
    assert_eq!(names::cost(&candidate(INTERMEDIATE), &signer), 0);
    assert_eq!(policies::cost(&vec![&signer; VERIFICATION]), 1);
}

#[test]
fn a_chain_for_the_current_time_is_not_looked_for_again() {
    let anchors = [certificate(ROOT)];
    let mut material = ValidationMaterial::new();
    material.add_certificate(certificate(INTERMEDIATE));
    let context = Context::new(NOW)
        .trust_anchors(&anchors)
        .material(&material);
    let chains = Chains::new(&context);
    let context = InputContext::new(&context, &chains);
    let signer = certificate(SIGNER_RSA);
    let judge = || {
        // With no CRL, it has a finding.
        let judged = context.signer_chain(Some(&signer));
        assert!(judged.chain.is_some() && !judged.kinds.is_empty());
        judged
    };
    let judged = judge();
    let now = spent(&chains, || chain_at(judged, Some(&signer), NOW, &context));
    assert_eq!(now, 0);
    let (judged, earlier) = (judge(), NOW.checked_sub(Duration::from_secs(1)));
    let earlier = earlier.unwrap();
    let taken = spent(&chains, || {
        chain_at(judged, Some(&signer), earlier, &context)
    });
    assert!(taken > 0);
}

/// The subject of the root, in DER.
pub(super) fn root_name() -> Vec<u8> {
    children(&children(certificate(ROOT).der())[0])[5].clone()
}

/// The intermediate CA with name constraints that exclude the directory `name`.
pub(super) fn constrained(name: &[u8]) -> Candidate {
    let mut fields = children(certificate(INTERMEDIATE).der());
    let mut tbs = children(&fields[0]);
    let mut extensions = children(&children(&tbs[7])[0]);
    let subtree = wrap(SEQUENCE, &[wrap(0xa4, &[name.to_vec()])]);
    let value = wrap(SEQUENCE, &[wrap(0xa1, &[subtree])]);
    let id = b"\x06\x03\x55\x1d\x1e".to_vec();
    extensions.push(wrap(SEQUENCE, &[id, wrap(OCTET_STRING, &[value])]));
    tbs[7] = wrap(0xa3, &[wrap(SEQUENCE, &extensions)]);
    fields[0] = wrap(SEQUENCE, &tbs);
    Candidate::new(&Certificate::from_der(&wrap(SEQUENCE, &fields)).unwrap())
}
