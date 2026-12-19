//! The round trip of countersignatures, over any signer of the tree.

use std::collections::BTreeSet;

use proptest::sample::Index;
use rades::SignatureValue;
use rades::cades::{self, SignerPath};

use super::strategies::Case;
use super::{SIGNERS, Signed, algorithm, check_signer, common, is_embedded, options, sign, time};

/// Every signer of the tree with its path.
fn tree(level: &[cades::Signer], path: &dyn Fn(usize) -> SignerPath) -> Vec<(SignerPath, Vec<u8>)> {
    let mut found = Vec::new();
    for (position, signer) in level.iter().enumerate() {
        let path = path(position);
        found.push((path.clone(), signer.signature_value().to_vec()));
        found.extend(tree(signer.countersignatures(), &|position| {
            path.clone().countersignature(position)
        }));
    }
    found
}

/// The countersignatures of the signer with this signature value.
fn countersignatures_of<'a>(
    level: &'a [cades::Signer],
    value: &[u8],
) -> Option<&'a [cades::Signer]> {
    level.iter().find_map(|signer| {
        if signer.signature_value() == value {
            Some(signer.countersignatures())
        } else {
            countersignatures_of(signer.countersignatures(), value)
        }
    })
}

/// `first` signs and each of `others` countersigns the signers its indexes pick from the tree.
pub(crate) fn round_trip(first: &Case, others: &[(Case, Vec<Index>)]) {
    let (mut signature, entry) = sign(first);
    let mut signers = vec![entry];
    let mut covered = vec![first.content.clone()];
    for (case, picks) in others {
        let all = tree(
            cades::decode(&signature).unwrap().signers(),
            &SignerPath::signer,
        );
        let positions: BTreeSet<_> = picks.iter().map(|pick| pick.index(all.len())).collect();
        let targets: Vec<_> = positions.iter().map(|&p| all[p].0.clone()).collect();
        let pending = cades::countersign(
            &signature,
            &targets,
            &common::certificate(SIGNERS[case.signer]),
            algorithm(case).0,
            time(case),
            &options(case),
        )
        .unwrap();
        let data = pending.data_to_sign();
        let entries: Vec<_> = data.iter().map(|d| Signed::value(case, d)).collect();
        let values: Vec<_> = entries.iter().map(|e| e.value.clone()).collect();
        signature = pending.complete(&values).unwrap();
        signers.extend(entries);
        covered.extend(positions.iter().map(|&p| all[p].1.clone()));
    }
    let decoded = cades::decode(&signature).unwrap();

    assert_eq!(decoded.signers().len(), 1);
    assert_eq!(
        tree(decoded.signers(), &SignerPath::signer).len(),
        signers.len()
    );
    for (position, (entry, covered)) in signers.iter().zip(&covered).enumerate() {
        let level = match position {
            0 => decoded.signers(),
            _ => countersignatures_of(decoded.signers(), covered).unwrap(),
        };
        let is_mine =
            |s: &&cades::Signer| SignatureValue::new(s.signature_value().to_vec()) == entry.value;
        let info = level.iter().find(is_mine).unwrap();
        check_signer(entry, info, covered, is_embedded(entry.case, &signers));
    }
}
