//! The CRLs that do not count, each with its reason.

use crate::common;
use crate::crl_status::{judged, rejected};

use common::cms::tlv;
use common::crl::CrlBuilder;
use common::issue::{UTF8, extension, issue, name, set_extensions};
use rades::validation::{Finding, FindingKind, RevocationDataFault};
use rades::{Certificate, Crl, ObjectIdentifier};

const ISSUING_DISTRIBUTION_POINT: &str = "2.5.29.28";
const DISTRIBUTION_POINTS: &str = "2.5.29.31";
const UNKNOWN: &str = "1.2.3.4.5";
const NULL: &[u8] = b"\x05\x00";
const TRUE: &[u8] = b"\xff";
const URL: &str = "http://test.invalid/a.crl";

fn signer() -> Certificate {
    common::certificate("signer-rsa")
}

fn of_ca() -> CrlBuilder<'static> {
    CrlBuilder::of("intermediate")
}

/// Checks a signature of `signer` under `ca`, of whose certificate `crl` tells only its fault, if any.
fn assert_judged(signer: &Certificate, ca: &Certificate, crl: &Crl, fault: Option<RevocationDataFault>) {
    let report = judged(signer, ca, &[CrlBuilder::of("root").sign(), crl.clone()]);
    let found: Vec<_> = report.findings().iter().map(Finding::kind).collect();
    let verdict = report.verdict().indication().to_string();
    if let Some(fault) = fault {
        let certificate = signer.sha256();
        let missing = FindingKind::RevocationDataMissing { certificate };
        assert_eq!(found, [&rejected(signer, crl, fault), &missing]);
        assert_eq!(report.verdict().causes().len(), 1);
        assert_eq!(verdict, "INDETERMINATE/CERTIFICATE_CHAIN_GENERAL_FAILURE");
    } else {
        assert_eq!(found, [] as [&FindingKind; 0]);
        assert_eq!(verdict, "TOTAL-PASSED");
    }
}

fn assert_rejected(crl: &Crl, fault: RevocationDataFault) {
    assert_judged(&signer(), &common::certificate("intermediate"), crl, Some(fault));
}

#[test]
fn a_crl_whose_signature_does_not_verify() {
    let forged = of_ca().sign_over("1.2.840.10045.4.3.3", |_| vec![0; 48]);
    assert_rejected(&forged, RevocationDataFault::Signature);
    let unknown = of_ca().sign_over(UNKNOWN, |_| vec![0; 48]);
    let algorithm = ObjectIdentifier::new_unwrap(UNKNOWN);
    assert_rejected(&unknown, RevocationDataFault::UnsupportedAlgorithm { algorithm });
}

#[test]
fn a_crl_of_a_ca_that_may_not_sign_it() {
    let usage = |bits: &[u8]| {
        issue("intermediate", "root", |tbs| {
            set_extensions(tbs, &[extension("2.5.29.15", true, bits)]);
        })
    };
    // `keyCertSign` with and without `cRLSign`.
    assert_judged(&signer(), &usage(b"\x03\x02\x01\x06"), &of_ca().sign(), None);
    let without = usage(b"\x03\x02\x02\x04");
    assert_judged(&signer(), &without, &of_ca().sign(), Some(RevocationDataFault::CrlSign));
    // With an extension of another identifier in the place of the `keyUsage`.
    let absent = issue("intermediate", "root", |tbs| {
        let extensions = tbs.last_mut().unwrap();
        *extensions = common::replace(extensions, b"\x06\x03\x55\x1d\x0f\x01\x01\xff", b"\x06\x03\x55\x1d\x7f\x01\x01\x00");
    });
    assert_judged(&signer(), &absent, &of_ca().sign(), Some(RevocationDataFault::CrlSign));
}

#[test]
fn a_crl_issued_outside_the_validity_of_the_ca() {
    let early = of_ca().issued("20261021114037Z").sign();
    assert_rejected(&early, RevocationDataFault::IssuerValidity);
    let first = of_ca().issued("20261021114038Z").sign();
    assert_judged(&signer(), &common::certificate("intermediate"), &first, None);
}

#[test]
fn a_delta_crl() {
    let delta = of_ca().with(extension("2.5.29.27", true, b"\x02\x01\x01")).sign();
    assert_rejected(&delta, RevocationDataFault::Delta);
}

#[test]
fn a_crl_with_an_unknown_critical_extension() {
    let unknown = extension(UNKNOWN, true, NULL);
    let id = ObjectIdentifier::new_unwrap(UNKNOWN);
    let fault = RevocationDataFault::CriticalExtension { extension: id };
    assert_rejected(&of_ca().with(unknown.clone()).sign(), fault);
    let other = common::certificate("signer-ecdsa");
    let in_entry = of_ca().with_entry(&other, "20261201000000Z", &[unknown]);
    assert_rejected(&in_entry.sign(), fault);
    let known = of_ca().with(extension(UNKNOWN, false, NULL)).sign();
    assert_judged(&signer(), &common::certificate("intermediate"), &known, None);
}

/// A CRL with an `IssuingDistributionPoint` of these fields.
fn scoped(fields: &[u8]) -> Crl {
    let point = extension(ISSUING_DISTRIBUTION_POINT, true, &tlv(0x30, fields));
    of_ca().with(point).sign()
}

#[test]
fn an_indirect_crl_or_one_for_some_reasons() {
    assert_rejected(&scoped(&tlv(0x84, TRUE)), RevocationDataFault::Indirect);
    let some_reasons = scoped(&tlv(0x83, b"\x06\x40"));
    assert_rejected(&some_reasons, RevocationDataFault::SomeReasons);
}

#[test]
fn an_indirect_crl_of_the_issuer_that_the_certificate_names() {
    let crl_issuer = name(UTF8, "rades test", "CRL issuer");
    let points = tlv(0x30, &tlv(0x30, &tlv(0xa2, &tlv(0xa4, &crl_issuer))));
    let signer = with_points(&points);
    let ca = common::certificate("intermediate");
    let point = extension(ISSUING_DISTRIBUTION_POINT, true, &tlv(0x30, &tlv(0x84, TRUE)));
    let indirect = CrlBuilder::named(&crl_issuer, "root").with(point).sign();
    assert_judged(&signer, &ca, &indirect, Some(RevocationDataFault::Indirect));
}

/// The test signer with these `cRLDistributionPoints`.
fn with_points(points: &[u8]) -> Certificate {
    issue("signer-rsa", "intermediate", |tbs| {
        set_extensions(tbs, &[extension(DISTRIBUTION_POINTS, false, points)]);
    })
}

#[test]
fn a_crl_for_other_types_of_certificate() {
    let ca = common::certificate("intermediate");
    let scope = Some(RevocationDataFault::Scope);
    let authority = extension("2.5.29.19", true, b"\x30\x03\x01\x01\xff");
    let signing_ca = issue("signer-rsa", "intermediate", |tbs| set_extensions(tbs, &[authority]));
    // Of users, of CAs and of attributes.
    for (tag, of_signer, of_ca) in [(0x81, None, scope), (0x82, scope, None), (0x85, scope, scope)] {
        let crl = scoped(&tlv(tag, TRUE));
        assert_judged(&signer(), &ca, &crl, of_signer);
        assert_judged(&signing_ca, &ca, &crl, of_ca);
    }
}

#[test]
fn a_crl_of_another_distribution_point() {
    let ca = common::certificate("intermediate");
    let issuer = name(UTF8, "rades test", "rades test intermediate CA");
    let uri = |uri: &str| tlv(0xa0, &tlv(0x86, uri.as_bytes()));
    let directory = |name: &[u8]| tlv(0xa0, &tlv(0xa4, name));
    let common_name = [b"\x06\x03\x55\x04\x03".to_vec(), tlv(UTF8, b"point")].concat();
    let common_name = tlv(0x30, &common_name);
    let relative = tlv(0xa1, &common_name);
    let mut full = issuer[2..].to_vec();
    full.extend(tlv(0x31, &common_name));
    let full = directory(&tlv(0x30, &full));

    // Those of the certificate, that of the CRL and whether it covers the certificate.
    for (own, of_crl, covered) in [
        (Some(uri(URL)), uri(URL), true),
        (Some(uri(URL)), uri("http://test.invalid/b.crl"), false),
        (Some(uri(URL)), directory(&issuer), false),
        (Some(relative.clone()), full.clone(), true),
        (Some(full.clone()), relative.clone(), true),
        (None, directory(&name(UTF8, "RADES test", "rades test intermediate CA")), true),
        (None, uri(URL), false),
    ] {
        let signer = own.map_or_else(signer, |own| {
            with_points(&tlv(0x30, &tlv(0x30, &tlv(0xa0, &own))))
        });
        let fault = (!covered).then_some(RevocationDataFault::Scope);
        assert_judged(&signer, &ca, &scoped(&tlv(0xa0, &of_crl)), fault);
    }
    // A relative name is under that of the CRL issuer, if the point has one.
    let crl_issuer = tlv(0xa2, &tlv(0xa4, &name(UTF8, "rades test", "CRL issuer")));
    let of_other = [tlv(0xa0, &relative), crl_issuer].concat();
    let signer = with_points(&tlv(0x30, &tlv(0x30, &of_other)));
    let of_ca_point = scoped(&tlv(0xa0, &full));
    assert_judged(&signer, &ca, &of_ca_point, Some(RevocationDataFault::Scope));

    // One with no name covers any, whatever the points of the certificate.
    let signer = with_points(&tlv(0x30, &tlv(0x30, &tlv(0xa0, &uri(URL)))));
    assert_judged(&signer, &ca, &of_ca().sign(), None);
}
