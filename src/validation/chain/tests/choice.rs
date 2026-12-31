//! What decides whether the first chain is good enough, and what is read off the chosen one.

use std::time::Duration;

use super::super::issuer::Given;
use super::super::{Chains, Gaps, JudgedChain};
use super::work::{SIGNER_ECDSA, SIGNER_RSA, candidate, certificate, constrained, root_name};
use super::{INTERMEDIATE, INTERMEDIATE_CRL, NOW, ROOT, ROOT_CRL};
use crate::Crl;
use crate::validation::best_signature_time::chain_at;
use crate::validation::{Context, FindingKind, HashFunction, InputContext, ValidationMaterial};

fn material() -> ValidationMaterial {
    let mut material = ValidationMaterial::new();
    material.add_certificate(certificate(INTERMEDIATE));
    for der in [INTERMEDIATE_CRL, ROOT_CRL] {
        material.add_crl(Crl::from_der(der).unwrap());
    }
    material
}

#[test]
fn a_path_is_sound_whatever_its_anchor_is() {
    let chains = Chains::new(&Context::new(NOW));
    let [signer, ca, no_ca] = [SIGNER_RSA, INTERMEDIATE, SIGNER_ECDSA].map(candidate);
    assert_eq!(chains.is_sound(&[&signer, &ca, &no_ca]), Ok(true));
    assert_eq!(chains.is_sound(&[&signer, &no_ca, &ca]), Ok(false));
}

#[test]
fn a_path_is_unrevoked_if_data_says_so_of_each_certificate() {
    let anchors = [certificate(ROOT)];
    let path = [SIGNER_RSA, INTERMEDIATE, ROOT].map(candidate);
    let path = path.each_ref();
    for (material, is_unrevoked) in [(material(), true), (ValidationMaterial::new(), false)] {
        let context = Context::new(NOW)
            .trust_anchors(&anchors)
            .material(&material);
        let chains = Chains::new(&context);
        let given = Given::new(&chains.anchors, None);
        assert_eq!(chains.is_unrevoked(&path, &given, NOW), Ok(is_unrevoked));
    }
}

#[test]
fn a_chain_without_findings_is_not_looked_for_again() {
    let (anchors, material) = ([certificate(ROOT)], material());
    let context = Context::new(NOW)
        .trust_anchors(&anchors)
        .material(&material);
    let chains = Chains::new(&context);
    let context = InputContext::new(&context, &chains);
    let signer = certificate(SIGNER_RSA);
    let judged = context.signer_chain(Some(&signer));
    assert!(judged.chain.is_some() && judged.kinds.is_empty());
    let earlier = NOW.checked_sub(Duration::from_secs(1)).unwrap();
    let left = chains.left.get();
    chain_at(judged, Some(&signer), earlier, &context);
    assert_eq!(chains.left.get(), left);
}

#[test]
fn the_material_is_not_read_without_anchors() {
    let material = material();
    let context = Context::new(NOW).material(&material);
    assert!(Chains::new(&context).material.is_empty());
    let anchors = [certificate(ROOT)];
    let chains = Chains::new(&context.trust_anchors(&anchors));
    assert!(!chains.material.is_empty());
}

#[test]
fn a_self_issued_ca_in_a_path_has_any_name() {
    let chains = Chains::new(&Context::new(NOW));
    let (signer, self_issued) = (candidate(SIGNER_RSA), candidate(ROOT));
    let ca = constrained(&root_name());
    assert_eq!(chains.can_end(&[&signer, &self_issued, &ca]), Ok(true));
    // The last certificate does not, even if self-issued.
    assert_eq!(chains.can_end(&[&self_issued, &ca]), Ok(false));
}

#[test]
fn the_referenced_certificate_of_the_material_replaces_another_that_is_carried() {
    let (referenced, other) = (certificate(SIGNER_RSA), certificate(SIGNER_ECDSA));
    let mut material = ValidationMaterial::new();
    material.add_certificate(referenced.clone());
    let context = Context::new(NOW).material(&material);
    let chains = Chains::new(&context);
    let context = InputContext::new(&context, &chains);
    let digest = HashFunction::Sha256.digest(referenced.der());
    let reference = Some((HashFunction::Sha256, &digest[..]));
    let found = context.signing_certificate(Some(&other), reference);
    assert_eq!(found, Some(&referenced));
}

#[test]
fn a_revoked_ca_does_not_revoke_the_signer() {
    let (signer, ca) = (certificate(SIGNER_RSA), certificate(INTERMEDIATE));
    let time = Duration::from_secs(1);
    let judged = JudgedChain {
        chain: None,
        kinds: vec![FindingKind::CertificateRevoked {
            certificate: ca.sha256(),
            time,
            reason: None,
        }],
        gaps: Gaps::default(),
    };
    assert_eq!(judged.revoked(&signer), None);
    assert_eq!(judged.revoked(&ca), Some(time));
}
