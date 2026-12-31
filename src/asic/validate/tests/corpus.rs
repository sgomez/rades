//! Validates the ASiC-E with CAdES of a DSS checkout, naming each file by its digest only; `just
//! dss-asic` runs it, and nothing of DSS is committed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use sha2::Digest as _;

use super::super::manifests::{self, Files};
use crate::asic::tests::{MODULES, files};
use crate::asic::{Container, Form, SignatureKind};
use crate::validation::{
    Context, DigestCheck, FileReport, FindingKind, FormatFault, SignatureReport, SignedObject,
};

/// The containers of this form that open at the oracles' version; the build may raise it, never
/// lower it.
const OPENED_FLOOR: usize = 41;
/// Those with every manifest read and every digest of every manifest matching.
const MATCHING_FLOOR: usize = 36;
/// The signature files that verify over their manifest, whatever its files.
const VERIFIED_FLOOR: usize = 40;
/// 2026-12-31T00:00:00Z.
const NOW: Duration = Duration::from_secs(1_798_675_200);

/// Why the files the manifests of `container` list are not all what was signed.
fn unmatched(container: &Container) -> BTreeSet<&'static str> {
    let files = Files::of(container);
    let signature_files = container.signature_files();
    let naming = manifests::naming(&files, &signature_files);
    let coverages: Vec<_> = naming
        .values()
        .flatten()
        .map(|m| m.coverage(&files))
        .collect();
    let mut reasons = BTreeSet::new();
    let manifests = signature_files
        .iter()
        .filter(|f| f.kind() == SignatureKind::AsicManifest);
    for manifest in manifests {
        let Some(coverage) = coverages.iter().find(|c| c.name() == manifest.name()) else {
            reasons.insert("a manifest leads to no signature");
            continue;
        };
        if coverage.references().is_empty() {
            reasons.insert("a manifest lists no file");
        }
        for reference in coverage.references() {
            match reference.digest() {
                DigestCheck::Matches => {}
                DigestCheck::Differs => _ = reasons.insert("a digest does not match"),
                DigestCheck::NotFound => _ = reasons.insert("a referenced file is missing"),
                DigestCheck::NotChecked => _ = reasons.insert("a digest is not checked"),
            }
        }
    }
    reasons
}

/// The variant of a `Debug` value, without what it holds, which may be a name of the file.
fn variant(value: &impl std::fmt::Debug) -> String {
    let debug = format!("{value:?}");
    let name = debug.split([' ', '(', '{']).next().unwrap_or_default();
    name.to_owned()
}

/// Why a signature does not verify over its manifest, if the finding says so.
fn unverified(kind: &FindingKind) -> Option<String> {
    match kind {
        // No trust anchors are given, and the certificates of DSS expire.
        FindingKind::NoCertificateChainFound
        | FindingKind::OutsideCertificateValidity
        // About the manifest and the files it lists, not the signature over it.
        | FindingKind::HashFailure {
            object: SignedObject::Reference { .. },
        }
        | FindingKind::SignedDataNotFound {
            object: SignedObject::Reference { .. },
        }
        | FindingKind::FormatFailure {
            fault: FormatFault::NonconformantAsicManifest { .. },
        } => None,
        FindingKind::FormatFailure { fault } => Some(format!("FormatFailure {}", variant(fault))),
        FindingKind::HashFailure { object } | FindingKind::SignedDataNotFound { object } => {
            Some(format!("{} over {}", variant(kind), variant(object)))
        }
        other => Some(variant(other)),
    }
}

/// The distinct files of the checkout that open as an ASiC-E with CAdES, each with the start of
/// its digest.
fn containers() -> Vec<(String, Container)> {
    let input = std::env::var("RADES_DSS_ASIC").expect("RADES_DSS_ASIC: the DSS checkout");
    let mut paths = BTreeSet::new();
    for module in MODULES {
        files(
            &Path::new(&input).join(module).join("src/test/resources"),
            &mut paths,
        );
    }
    let mut seen = BTreeSet::new();
    let containers = paths.into_iter().filter_map(|path| {
        let bytes = std::fs::read(path).unwrap();
        let digest = sha2::Sha256::digest(&bytes);
        let container = seen
            .insert(digest)
            .then(|| Container::open(&bytes).ok())??;
        let signed = container.signature_files();
        let cades = signed.iter().any(|f| f.kind() == SignatureKind::Cades);
        let start = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
        let id = format!("{start:08x}");
        (container.form() == Form::Extended && cades).then_some((id, container))
    });
    containers.collect()
}

#[test]
#[ignore = "needs a DSS checkout: `just dss-asic`"]
fn the_asic_e_cades_of_a_dss_checkout_are_validated() {
    let containers = containers();
    let opened = containers.len();
    let mut matching = 0;
    let mut signatures = 0;
    let mut verified = 0;
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    for (id, container) in containers {
        let unmatched = unmatched(&container);
        if unmatched.is_empty() {
            matching += 1;
        }
        for reason in unmatched {
            println!("not matching {id}: {reason}");
            *reasons
                .entry(format!("not matching: {reason}"))
                .or_default() += 1;
        }
        let report = match container.validate(&Context::new(NOW)) {
            Ok(report) => report,
            Err(error) => {
                println!("not validated {id}: {error}");
                *reasons
                    .entry(format!("not validated: {error}"))
                    .or_default() += 1;
                continue;
            }
        };
        for (n, file) in report.files().iter().enumerate() {
            let FileReport::Cades(cades) = file.report() else {
                continue;
            };
            signatures += 1;
            let signers = cades.signatures().iter();
            let findings = signers.flat_map(SignatureReport::findings);
            let why: BTreeSet<_> = findings.filter_map(|f| unverified(f.kind())).collect();
            if why.is_empty() {
                verified += 1;
                continue;
            }
            let why = why.into_iter().collect::<Vec<_>>().join(", ");
            println!("not verified {id}, signature file {n}: {why}");
            *reasons.entry(format!("not verified: {why}")).or_default() += 1;
        }
    }
    println!("{opened} containers of ASiC-E with CAdES open");
    println!("{matching} of {opened} with every digest matching");
    println!("{verified} of {signatures} signatures verify over their manifest");
    for (reason, n) in reasons {
        println!("{n:5} {reason}");
    }
    assert!(
        opened >= OPENED_FLOOR,
        "only {opened} containers open, the floor is {OPENED_FLOOR}"
    );
    assert!(
        matching >= MATCHING_FLOOR,
        "only {matching} containers match, the floor is {MATCHING_FLOOR}"
    );
    assert!(
        verified >= VERIFIED_FLOOR,
        "only {verified} signatures verify, the floor is {VERIFIED_FLOOR}"
    );
}
