//! What the reports of the other formats ask for, and the whole loop of fetching it.

use crate::cades_validate_chronology::time_stamped;
use crate::chain::sign;
use crate::common;
use crate::missing_material::{NOW, access, points, subject, with};
use crate::pades_validate_document_time_stamps::{BEFORE, REVOKED_AT, blank, stamped_by};

use std::time::Duration;

use common::FixedRng;
use common::crl::CrlBuilder;
use common::issue::{ISSUER, issue_der, set_extensions};
use common::ocsp::{OcspBuilder, answers_ocsp};
use common::revocation::certificate;
use common::token::Token;
use common::zip::asic_s;
use rades::asic::Container;
use rades::ocsp::OcspRequest;
use rades::validation::{Context, Indication, MissingMaterial, ValidationMaterial, ValidationReport};
use rades::{Certificate, Crl, cades, jades, pades, xades};

/// 2026-12-20T00:00:00Z.
const DECEMBER_20: u64 = 1_797_724_800;

/// Asserts that they are the revocation data of the certificates of `names`, or the issuer of the
/// first one if the signature does not carry it.
fn assert_asks(missing: &[MissingMaterial], names: &[&str]) {
    let found: Vec<_> = missing
        .iter()
        .map(|entry| match entry {
            MissingMaterial::Issuer { certificate, .. } => (true, certificate.sha256()),
            MissingMaterial::RevocationData { certificate, .. } => (false, certificate.sha256()),
            other => panic!("{other:?}"),
        })
        .collect();
    let expected = names.iter().map(|name| match name.strip_prefix("issuer of ") {
        Some(name) => (true, certificate(name).sha256()),
        None => (false, certificate(name).sha256()),
    });
    assert_eq!(found, expected.collect::<Vec<_>>());
}

#[test]
fn every_format_asks_for_what_its_whole_input_lacks() {
    let anchors = [certificate("root")];
    let context = Context::new(NOW).trust_anchors(&anchors);
    let read = |name: &str| common::read(&format!("revocation/bt.{name}"));
    let all = ["signer", "ca", "tsa"];
    let report = cades::decode(&read("p7m")).unwrap().validate(&context);
    assert_asks(&report.missing(), &all);
    let report = pades::Document::open(&read("pdf")).unwrap().validate(&context);
    assert_asks(&report.missing(), &all);
    let report = jades::Jws::open(&read("jws")).unwrap().validate(&context);
    assert_asks(&report.missing(), &all);
    let report = Container::open(&read("asics")).unwrap().validate(&context).unwrap();
    assert_asks(&report.missing(), &all);
    let report = xades::Document::open(&read("xml")).unwrap().validate(&context);
    assert_asks(&report.missing(), &["issuer of signer", "tsa"]);
}

#[test]
fn every_report_has_the_validation_time() {
    let context = Context::new(NOW);
    let read = |name: &str| common::read(&format!("revocation/bt.{name}"));
    let times = [
        cades::decode(&read("p7m")).unwrap().validate(&context).validation_time(),
        pades::Document::open(&read("pdf")).unwrap().validate(&context).validation_time(),
        jades::Jws::open(&read("jws")).unwrap().validate(&context).validation_time(),
        xades::Document::open(&read("xml")).unwrap().validate(&context).validation_time(),
        Container::open(&read("asics")).unwrap().validate(&context).unwrap().validation_time(),
    ];
    assert_eq!(times, [NOW; 5]);
}

#[test]
fn a_document_time_stamp_and_a_file_that_is_a_time_stamp_ask_too() {
    let anchors = [common::certificate("root")];
    let context = Context::new(NOW).trust_anchors(&anchors);
    let tsa = common::certificate("tsa").sha256();
    let is_of_tsa = |entry: &MissingMaterial| {
        matches!(entry, MissingMaterial::Issuer { certificate, .. } if certificate.sha256() == tsa)
    };
    let pdf = common::read("pades/bt-doc-rsa.pdf");
    let report = pades::Document::open(&pdf).unwrap().validate(&context);
    assert_eq!(report.document_time_stamps().len(), 1);
    assert_eq!(report.missing().iter().filter(|entry| is_of_tsa(entry)).count(), 1);
    let signed_bytes = common::read("cades/content.txt");
    let token = Token::over(&signed_bytes, DECEMBER_20).sign();
    let stamp = ("META-INF/timestamp.tst", token.as_slice());
    let container = asic_s("content.txt", &signed_bytes, Some(stamp)).bytes();
    let report = Container::open(&container).unwrap().validate(&context).unwrap();
    assert!(matches!(&report.missing()[..], [only] if is_of_tsa(only)));
}

#[test]
fn a_document_time_stamp_that_passes_makes_a_revoked_signer_worth_asking_for() {
    let anchors = [common::certificate("root"), certificate("root")];
    let signer = common::certificate("signer-rsa");
    let revoking = CrlBuilder::of("intermediate").revoking(&signer, REVOKED_AT, Some(1));
    let original = common::pades::sign(&blank(), &pades::Options::default());
    let pdf = stamped_by("../revocation/tsa", &original, BEFORE);
    let document = pades::Document::open(&pdf).unwrap();
    let mut material = ValidationMaterial::new();
    material.add_certificate(common::certificate("intermediate"));
    material.add_crl(revoking.sign());
    let missing = |material: &ValidationMaterial| -> Vec<_> {
        let context = Context::new(NOW).trust_anchors(&anchors).material(material);
        let missing = document.validate(&context).missing().into_iter();
        let certificates = missing.map(|entry| match entry {
            MissingMaterial::RevocationData { certificate, .. } => certificate.sha256(),
            other => panic!("{other:?}"),
        });
        certificates.collect()
    };
    assert_eq!(missing(&material), [certificate("tsa").sha256()]);
    material.add_crl(common::crl("revocation/root-good.crl"));
    assert_eq!(missing(&material), [common::certificate("intermediate").sha256()]);
    material.add_crl(CrlBuilder::of("root").sign());
    assert_eq!(missing(&material), [[0; 32]; 0]);
}

/// The servers of the test CAs: what each URL answers, and of the OCSP one the response to any request.
struct Servers {
    files: Vec<(&'static str, Vec<u8>)>,
    ocsp: Vec<u8>,
}

/// Adds what `entry` asks for.
fn fetch(entry: &MissingMaterial, servers: &Servers, material: &mut ValidationMaterial) {
    let get = |url: &String| {
        let found = servers.files.iter().find(|(name, _)| name == url);
        found.unwrap_or_else(|| panic!("{url}")).1.clone()
    };
    match entry {
        MissingMaterial::Issuer { urls, .. } => {
            for url in urls {
                material.add_ca_issuers(&get(url)).unwrap();
            }
        }
        MissingMaterial::RevocationData { certificate, issuer, ocsp_urls, crl_urls } => {
            for url in ocsp_urls {
                assert_eq!(url, "http://test/ocsp");
                let request = OcspRequest::new(certificate, issuer, &mut FixedRng(7)).unwrap();
                material.add_ocsp_response(request.check(&servers.ocsp).unwrap());
            }
            for url in crl_urls {
                material.add_crl(Crl::from_der(&get(url)).unwrap());
            }
        }
        other => panic!("{other:?}"),
    }
}

/// The reports of each round, the last one that of the round that asks for nothing new.
fn rounds(signature: &[u8], servers: &Servers) -> Vec<ValidationReport> {
    let signature = cades::decode(signature).unwrap();
    let anchors = [common::certificate("root")];
    let mut material = ValidationMaterial::new();
    let mut asked = Vec::new();
    let mut reports = Vec::new();
    loop {
        let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
        let report = signature.validate(&context);
        let mut missing = report.missing();
        reports.push(report);
        missing.retain(|entry| !asked.contains(entry));
        if missing.is_empty() {
            return reports;
        }
        for entry in &missing {
            fetch(entry, servers, &mut material);
        }
        asked.append(&mut missing);
    }
}

#[test]
fn the_loop_goes_from_no_material_to_total_passed() {
    let signer = with(
        "signer-rsa",
        "intermediate",
        &[access(&["http://test/ca.crt"], &["http://test/ocsp"])],
    );
    let root_crl = points(&["http://test/root.crl"]);
    let set = |name, extension: Vec<u8>| {
        issue_der(name, "root", |tbs| {
            tbs[ISSUER] = subject("root");
            set_extensions(tbs, &[extension]);
        })
    };
    let ca = set("intermediate", root_crl.clone());
    let tsa = set("tsa", root_crl);
    let responder = issue_der("signer-ecdsa", "intermediate", |tbs| {
        answers_ocsp(tbs, &[points(&["http://test/ca.crl"])]);
    });
    // The serial number and the names are those of the test signer.
    let about = common::certificate_der("signer-rsa");
    let response = OcspBuilder::by("signer-ecdsa", &responder, "intermediate", &about);
    let mut servers = Servers {
        files: vec![
            ("http://test/ca.crt", ca),
            ("http://test/ca.crl", CrlBuilder::of("intermediate").sign().as_bytes().to_vec()),
            ("http://test/root.crl", CrlBuilder::of("root").sign().as_bytes().to_vec()),
        ],
        ocsp: response.embedding(&responder).sign().as_bytes().to_vec(),
    };
    let stamp = |value: &[u8]| {
        let certificate = tsa.clone();
        Token { certificate, ..Token::over(value, DECEMBER_20) }.sign()
    };
    let signature = time_stamped(&sign(&signer, Vec::<Certificate>::new()), &[&stamp]);

    let reports = rounds(&signature, &servers);
    let asked: Vec<_> = reports.iter().map(|report| report.missing().len()).collect();
    // The CA and the CRL of the root, the status of the signer, that of the responder.
    assert_eq!(asked, [2, 1, 2, 0]);
    let last = &reports.last().unwrap().signatures()[0];
    assert_eq!(last.verdict().indication(), Indication::TotalPassed);
    assert_eq!(last.best_signature_time().time(), Duration::from_secs(DECEMBER_20));

    // It ends too if a server gives nothing that counts.
    servers.files[1] = ("http://test/ca.crl", CrlBuilder::of("root").sign().as_bytes().to_vec());
    let reports = rounds(&signature, &servers);
    assert_eq!(reports.len(), 4);
    let last = reports.last().unwrap();
    assert_eq!(last.missing().len(), 2);
    assert!(matches!(last.signatures()[0].verdict().indication(), Indication::Indeterminate(_)));
}
