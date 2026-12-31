//! A revocation that only one of the certificates of a CA with the same key can show.

use crate::cades_validate_chronology::time_stamped;
use crate::chain::{report, sign};
use crate::common;

use std::time::Duration;

use common::cms::tlv;
use common::crl::CrlBuilder;
use common::issue::{VALIDITY, extension, issue, set_extensions};
use common::ocsp::OcspBuilder;
use common::token::Token;
use rades::ocsp::OcspResponse;
use rades::validation::{
    BestSignatureTime, Constraints, Context, FindingKind, SignatureReport, ValidationMaterial,
};
use rades::{Certificate, Crl};

/// 2026-12-31T00:00:00Z.
const NOW: Duration = Duration::from_secs(1_798_675_200);
/// 2026-10-21T12:00:00Z.
const OCTOBER: u64 = 1_792_584_000;
const PASSED: &str = "TOTAL-PASSED";
const REVOKED: &str = "INDETERMINATE/REVOKED_NO_POE";
const KEY_COMPROMISE: Option<u8> = Some(1);
const CERTIFICATE_HOLD: Option<u8> = Some(6);

fn ca() -> Certificate {
    common::certificate("intermediate")
}

/// The CA with the same key and another validity.
fn renewed(not_before: &[u8], not_after: &[u8]) -> Certificate {
    issue("intermediate", "root", |tbs| {
        let validity = [tlv(0x17, not_before), tlv(0x17, not_after)];
        tbs[VALIDITY] = tlv(0x30, &validity.concat());
    })
}

/// That of `name` with the same key and without `cRLSign`.
fn without_crl_sign(name: &str) -> Certificate {
    let cert_sign = extension("2.5.29.15", true, b"\x03\x02\x02\x04");
    issue(name, "root", |tbs| set_extensions(tbs, &[cert_sign]))
}

/// Those of the CA for which its CRL of 2026-12-15 does not count.
fn others() -> [Certificate; 2] {
    let later = renewed(b"261218000000Z", b"300101000000Z");
    [later, without_crl_sign("intermediate")]
}

fn revoking(name: &str, time: &str, reason: Option<u8>) -> Crl {
    let certificate = common::certificate(name);
    CrlBuilder::of("intermediate").revoking(&certificate, time, reason).sign()
}

/// An answer of the CA older than its CRL, though made later.
fn older_answer(name: &str) -> OcspResponse {
    let answer = OcspBuilder::of("intermediate", &common::certificate_der(name));
    answer.issued("20261212000000Z").produced("20261219000000Z").sign()
}

fn material(cas: &[&Certificate], crls: &[Crl], responses: &[OcspResponse]) -> ValidationMaterial {
    let mut material = ValidationMaterial::new();
    for ca in cas {
        material.add_certificate((*ca).clone());
    }
    for crl in crls.iter().chain([&CrlBuilder::of("root").sign()]) {
        material.add_crl(crl.clone());
    }
    for response in responses {
        material.add_ocsp_response(response.clone());
    }
    material
}

/// The reports under the root with revocation data required and without.
fn both(signature: &[u8], anchors: &[Certificate], material: &ValidationMaterial) -> [SignatureReport; 2] {
    let context = Context::new(NOW).trust_anchors(anchors).material(material);
    let relaxed = Constraints::new().with_optional_revocation_data();
    [context, context.constraints(relaxed)].map(|context| report(signature, &context))
}

fn verdict(report: &SignatureReport) -> String {
    report.verdict().indication().to_string()
}

/// Every order of the CA and its `other` certificate, with and without an older answer about `name`.
fn assert_each(name: &str, crl: &Crl, assert: impl Fn(&ValidationMaterial)) {
    let ca = ca();
    for other in &others() {
        for cas in [vec![&ca], vec![&ca, other], vec![other, &ca]] {
            for answers in [vec![], vec![older_answer(name)]] {
                assert(&material(&cas, std::slice::from_ref(crl), &answers));
            }
        }
    }
}

#[test]
fn a_revoked_signer_is_revoked_by_any_certificate_of_its_ca() {
    let signature = sign(&common::certificate("signer-rsa"), Vec::new());
    let root = [common::certificate("root")];
    let on_hold = "INDETERMINATE/TRY_LATER";
    for (reason, indication) in [(KEY_COMPROMISE, REVOKED), (CERTIFICATE_HOLD, on_hold)] {
        let crl = revoking("signer-rsa", "20261210000000Z", reason);
        assert_each("signer-rsa", &crl, |material| {
            for report in both(&signature, &root, material) {
                assert_eq!(verdict(&report), indication, "{:?}", report.findings());
                let is_rejected = |kind: &FindingKind| {
                    matches!(kind, FindingKind::RevocationDataRejected { data, .. } if *data == crl.sha256())
                };
                assert!(!report.findings().iter().any(|f| is_rejected(f.kind())));
            }
        });
    }
}

#[test]
fn a_certificate_of_the_ca_that_the_signature_carries_counts_too() {
    let crl = revoking("signer-rsa", "20261210000000Z", KEY_COMPROMISE);
    let root = [common::certificate("root")];
    let signer = common::certificate("signer-rsa");
    for other in others() {
        let given = [(ca(), other.clone()), (other, ca())];
        for (carried, in_material) in given {
            let material = material(&[&in_material], std::slice::from_ref(&crl), &[]);
            let reports = both(&sign(&signer, vec![carried]), &root, &material);
            assert_eq!(reports.each_ref().map(verdict), [REVOKED, REVOKED]);
        }
    }
}

#[test]
fn the_time_stamp_of_a_revoked_tsa_proves_nothing() {
    let crl = revoking("tsa", "20260601000000Z", KEY_COMPROMISE);
    let root = [common::certificate("root")];
    let stamp = |value: &[u8]| Token::over(value, OCTOBER).sign();
    let signature = sign(&common::certificate("signer-rsa"), Vec::new());
    let signature = time_stamped(&signature, &[&stamp]);
    assert_each("tsa", &crl, |material| {
        for report in both(&signature, &root, material) {
            let stamp = report.signature_time_stamps()[0].verdict();
            assert_eq!(stamp.indication().to_string(), REVOKED);
            assert_eq!(report.best_signature_time(), BestSignatureTime::Now(NOW));
        }
    });
}

#[test]
fn a_revoked_ca_is_revoked_by_any_certificate_of_its_anchor() {
    let ca = ca();
    let revoking = CrlBuilder::of("root").issued("20261216000000Z");
    let revoking = revoking.revoking(&ca, "20261210000000Z", KEY_COMPROMISE).sign();
    let material = material(&[&ca], &[revoking, CrlBuilder::of("intermediate").sign()], &[]);
    let signature = sign(&common::certificate("signer-rsa"), Vec::new());
    let [root, other] = [common::certificate("root"), without_crl_sign("root")];
    for anchors in [[root.clone(), other.clone()], [other, root]] {
        for report in both(&signature, &anchors, &material) {
            assert_eq!(verdict(&report), "INDETERMINATE/REVOKED_CA_NO_POE");
        }
    }
}

#[test]
fn later_data_lifts_a_hold_that_another_certificate_of_the_ca_shows() {
    let old = renewed(b"260101000000Z", b"261217000000Z");
    let [new, _] = others();
    let on_hold = revoking("signer-rsa", "20261210000000Z", CERTIFICATE_HOLD);
    let lifted = CrlBuilder::of("intermediate").issued("20261219000000Z").sign();
    let signature = sign(&common::certificate("signer-rsa"), Vec::new());
    let root = [common::certificate("root")];
    for cas in [[&old, &new], [&new, &old]] {
        let material = material(&cas, &[on_hold.clone(), lifted.clone()], &[]);
        for report in both(&signature, &root, &material) {
            assert_eq!(verdict(&report), PASSED, "{:?}", report.findings());
        }
    }
}
