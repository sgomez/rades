//! What a verdict no longer holds against a signature that existed before, and what it still does.

use crate::cades_validate_chronology::{signed, time_stamped};
use crate::chain::{certificates, report, sign};
use crate::common;
use crate::manifest_agreement::{validate, validate_pdf};

use std::time::Duration;

use common::cms::tlv;
use common::crl::CrlBuilder;
use common::issue::{
    ISSUER, SUBJECT, UTF8, VALIDITY, extension, issue, issue_with_sha1, name, set_extensions,
};
use common::revocation::{self, ES256, rng, signing_time};
use common::token::Token;
use rades::cades::{self, SignerPath};
use rades::validation::{
    BestSignatureTime, Context, Finding, FindingKind, JudgedAt, Material, PathRule, SignatureReport,
    ValidationMaterial,
};
use rades::{Certificate, Crl, DigestAlgorithm};

const SECOND: Duration = Duration::from_secs(1);
/// 2026-12-31T00:00:00Z.
const NOW: Duration = Duration::from_secs(1_798_675_200);
/// 2027-01-01T00:00:00Z, when RSA under 3000 bits is no longer reliable.
const IN_2027: Duration = Duration::from_secs(1_798_761_600);
/// 2026-12-20T00:00:00Z, as a `GeneralizedTime` and as [`DECEMBER_20`].
const THEN: &str = "20261220000000Z";
const DECEMBER_20: Duration = Duration::from_secs(1_797_724_800);
const JUST_BEFORE: Duration = Duration::from_secs(DECEMBER_20.as_secs() - 1);
/// 2012-07-31T12:00:00Z, the last day of SHA-1.
const IN_2012: Duration = Duration::from_secs(1_343_736_000);
/// 2026-06-01T00:00:00Z, the time of the stamps of `tests/revocation`.
const JUNE: Duration = Duration::from_secs(1_780_272_000);
const PASSED: &str = "TOTAL-PASSED";
const TRY_LATER: &str = "INDETERMINATE/TRY_LATER";
const REVOKED: &str = "INDETERMINATE/REVOKED_NO_POE";
const NOT_REVOKED: &str = "INDETERMINATE/OUT_OF_BOUNDS_NOT_REVOKED";
const GENERAL_FAILURE: &str = "INDETERMINATE/CERTIFICATE_CHAIN_GENERAL_FAILURE";
const WEAK: &str = "INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE";
const KEY_COMPROMISE: Option<u8> = Some(1);
const CERTIFICATE_HOLD: Option<u8> = Some(6);

fn signer() -> Certificate {
    common::certificate("signer-rsa")
}

fn ca() -> Certificate {
    common::certificate("intermediate")
}

fn of_ca() -> CrlBuilder<'static> {
    CrlBuilder::of("intermediate")
}

fn of_root() -> CrlBuilder<'static> {
    CrlBuilder::of("root")
}

fn kinds(findings: &[Finding]) -> Vec<FindingKind> {
    findings.iter().map(|finding| finding.kind().clone()).collect()
}

fn verdict(report: &SignatureReport) -> String {
    report.verdict().indication().to_string()
}

fn material(cas: &[Certificate], crls: &[Crl]) -> ValidationMaterial {
    let mut material = ValidationMaterial::new();
    for ca in cas {
        material.add_certificate(ca.clone());
    }
    for crl in crls {
        material.add_crl(crl.clone());
    }
    material
}

/// `signature` with a time stamp of the test TSA for each of `times`.
pub(crate) fn stamped_at(signature: &[u8], times: &[Duration]) -> Vec<u8> {
    let stamps: Vec<_> = times
        .iter()
        .map(|time| move |value: &[u8]| Token::over(value, time.as_secs()).sign())
        .collect();
    let stamps: Vec<_> = stamps.iter().map(|stamp| stamp as &dyn Fn(&[u8]) -> Vec<u8>).collect();
    time_stamped(signature, &stamps)
}

/// The report of a signature under the root that nothing proves to be earlier than now, and the one it
/// has with a time stamp of `time`, which is the same if the caller vouches for that time.
fn proven(signature: &[u8], context: &Context<'_>, time: Duration) -> [SignatureReport; 2] {
    let anchors = [common::certificate("root")];
    let tsa = [common::certificate("tsa")];
    let context = context.trust_anchors(&anchors).tsa_trust_anchors(&tsa);
    let unproven = report(signature, &context);
    let stamped = report(&stamped_at(signature, &[time]), &context);
    let vouched = report(signature, &context.existed_at(time));
    assert_eq!(stamped.best_signature_time(), BestSignatureTime::SignatureTimeStamp(time));
    assert_eq!(vouched.best_signature_time(), BestSignatureTime::Caller(time));
    assert_eq!(stamped.findings(), vouched.findings());
    assert_eq!(stamped.verdict(), vouched.verdict());
    [unproven, stamped]
}

/// The same for a signature of `signer` under `ca`, with these CRLs.
fn judged(signer: &Certificate, ca: &Certificate, crls: &[Crl], time: Duration) -> [SignatureReport; 2] {
    let material = material(std::slice::from_ref(ca), crls);
    let context = Context::new(NOW).material(&material);
    proven(&sign(signer, Vec::new()), &context, time)
}

/// Asserts that what gives `indication` is no cause if the signature existed at `time`, though still
/// reported.
fn assert_goes_on(signer: &Certificate, crls: &[Crl], time: Duration, indication: &str) {
    let [unproven, proven] = judged(signer, &ca(), crls, time);
    assert_eq!(verdict(&unproven), indication);
    assert_eq!(unproven.findings(), proven.findings());
    assert_eq!(verdict(&proven), PASSED);
    assert_eq!(proven.verdict().causes(), []);
}

/// Asserts that the verdict is `indication`, and for the same causes, with that proof and without it.
fn assert_stays(signer: &Certificate, ca: &Certificate, crls: &[Crl], time: Duration, indication: &str) {
    let [unproven, proven] = judged(signer, ca, crls, time);
    assert_eq!(unproven.findings(), proven.findings());
    assert_eq!(unproven.verdict(), proven.verdict());
    assert_eq!(verdict(&proven), indication);
}

pub(crate) fn expiring(name: &str, issuer: &str, not_after: &[u8]) -> Certificate {
    issue(name, issuer, |tbs| {
        let validity = [tlv(0x17, b"261021114038Z"), tlv(0x17, not_after)];
        tbs[VALIDITY] = tlv(0x30, &validity.concat());
    })
}

#[test]
fn a_certificate_revoked_or_on_hold_after_the_best_signature_time_goes_on() {
    for (reason, indication) in [(KEY_COMPROMISE, REVOKED), (CERTIFICATE_HOLD, TRY_LATER)] {
        let crls = [of_root().sign(), of_ca().revoking(&signer(), THEN, reason).sign()];
        assert_goes_on(&signer(), &crls, JUST_BEFORE, indication);
        assert_stays(&signer(), &ca(), &crls, DECEMBER_20, indication);

        let crls = [of_root().revoking(&ca(), THEN, reason).sign(), of_ca().sign()];
        let of_ca = "INDETERMINATE/REVOKED_CA_NO_POE";
        assert_goes_on(&signer(), &crls, JUST_BEFORE, of_ca);
        assert_stays(&signer(), &ca(), &crls, DECEMBER_20, of_ca);
    }
}

#[test]
fn revocation_data_fresh_at_the_best_signature_time_goes_on() {
    let dated = |crl: CrlBuilder<'static>| crl.next_update(Some(THEN)).sign();
    let undated = |crl: CrlBuilder<'static>| crl.issued("20261219000000Z").next_update(None).sign();
    for crls in [
        [of_root().sign(), dated(of_ca())],
        [dated(of_root()), of_ca().sign()],
        [of_root().sign(), undated(of_ca())],
        [undated(of_root()), of_ca().sign()],
    ] {
        assert_goes_on(&signer(), &crls, JUST_BEFORE, TRY_LATER);
        assert_stays(&signer(), &ca(), &crls, DECEMBER_20, TRY_LATER);
    }
}

#[test]
fn an_expired_certificate_goes_on_if_known_not_to_be_revoked() {
    let expired = expiring("signer-rsa", "intermediate", b"261220000000Z");
    let crls = [of_root().sign(), of_ca().sign()];
    // It is valid through its last second.
    assert_goes_on(&expired, &crls, DECEMBER_20, NOT_REVOKED);
    let after = DECEMBER_20 + SECOND;
    assert_stays(&expired, &ca(), &crls, after, NOT_REVOKED);

    let outside = FindingKind::OutsideCertificateValidity;
    let certificate = expired.sha256();
    let missing = FindingKind::RevocationDataMissing { certificate };
    let [_, unknown] = judged(&expired, &ca(), &[of_root().sign()], JUST_BEFORE);
    assert_eq!(kinds(unknown.verdict().causes()), [missing, outside]);
}

#[test]
fn a_certificate_expired_at_the_best_signature_time_does_not_go_on_whatever_else_does() {
    let expired = expiring("signer-rsa", "intermediate", b"261218000000Z");
    let stale = of_ca().next_update(Some(THEN));
    let revoked = of_ca().revoking(&expired, THEN, KEY_COMPROMISE);
    let on_hold = of_ca().revoking(&expired, THEN, CERTIFICATE_HOLD);
    for crl in [stale, revoked, on_hold] {
        let [_, proven] = judged(&expired, &ca(), &[of_root().sign(), crl.sign()], JUST_BEFORE);
        assert_eq!(verdict(&proven), NOT_REVOKED);
        let causes = kinds(proven.verdict().causes());
        assert_eq!(causes, [FindingKind::OutsideCertificateValidity]);
    }
}

#[test]
fn what_no_earlier_time_makes_up_for_stays() {
    let crls = [of_root().sign(), of_ca().sign()];
    let unknown = extension("1.2.3.4", true, b"\x05\x00");
    let faulty = issue("intermediate", "root", |tbs| set_extensions(tbs, &[unknown]));
    assert_stays(&signer(), &faulty, &crls, JUST_BEFORE, GENERAL_FAILURE);
    assert_stays(&signer(), &ca(), &crls[..1], JUST_BEFORE, GENERAL_FAILURE);

    let expired = expiring("intermediate", "root", b"261220000000Z");
    let out_of_bounds = "INDETERMINATE/REVOCATION_OUT_OF_BOUNDS_NO_POE";
    assert_stays(&signer(), &expired, &crls, JUST_BEFORE, out_of_bounds);
    let [_, proven] = judged(&signer(), &expired, &crls, JUST_BEFORE);
    let certificate = expired.sha256();
    let fault = FindingKind::PathFault { certificate, rule: PathRule::CaValidity };
    assert!(kinds(proven.verdict().causes()).contains(&fault));
}

#[test]
fn a_weak_algorithm_of_the_signature_goes_on_if_it_was_reliable_then() {
    let file = common::read("cades/content.txt");
    let signature = signed("signer-rsa-2048", 1_792_584_000, None);
    let crls = material(&[], &[of_root().sign(), of_ca().sign()]);
    let context = Context::new(IN_2027).material(&crls).detached_content(&file);
    // 2026-12-31 is the last day of RSA-2048.
    let [unproven, found] = proven(&signature, &context, IN_2027.checked_sub(SECOND).unwrap());
    let [FindingKind::WeakAlgorithm { material, .. }] = &kinds(found.findings())[..] else {
        panic!("{:?}", found.findings())
    };
    assert_eq!(*material, Material::SignatureValue);
    assert_eq!([verdict(&unproven), verdict(&found)], [WEAK, PASSED]);

    let next_day = Context::new(IN_2027 + Duration::from_secs(86_400));
    let context = next_day.material(&crls).detached_content(&file);
    let [_, late] = proven(&signature, &context, IN_2027);
    assert_eq!(kinds(late.findings()), kinds(found.findings()));
    assert_eq!(verdict(&late), WEAK);
}

#[test]
fn a_weak_algorithm_of_a_certificate_or_of_revocation_data_stays() {
    let old = |tbs: &mut Vec<Vec<u8>>| {
        let validity = [tlv(0x17, b"100101000000Z"), tlv(0x17, b"291231000000Z")];
        tbs[VALIDITY] = tlv(0x30, &validity.concat());
    };
    let signer = issue("signer-rsa", "intermediate", old);
    let (root_crl, ca_crl) = (of_root().sign(), of_ca().sign());
    let crls = [root_crl.clone(), ca_crl];
    // Its signature on one of the three is over a SHA-1, which was still reliable.
    let weak_signer = issue_with_sha1("signer-rsa", "intermediate", old);
    assert_stays(&weak_signer, &ca(), &crls, IN_2012, WEAK);
    let weak_ca = issue_with_sha1("intermediate", "root", |_| ());
    assert_stays(&signer, &weak_ca, &crls, IN_2012, WEAK);
    let weak_crl = [root_crl, of_ca().sign_with_sha1()];
    assert_stays(&signer, &ca(), &weak_crl, IN_2012, WEAK);
}

#[test]
fn a_time_of_the_caller_before_the_validity_of_the_certificate_is_a_failure() {
    let signature = common::read("cades/bb-attached-ecdsa-sha1.p7m");
    let anchors = [common::certificate("root")];
    let material = material(&[ca()], &[of_root().sign(), of_ca().sign()]);
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let judged = |time| report(&signature, &context.existed_at(time));

    let early = judged(IN_2012);
    assert_eq!(verdict(&early), "TOTAL-FAILED/NOT_YET_VALID");
    // SHA-1, still reliable then, is no cause.
    let [cause] = early.verdict().causes() else {
        panic!("{:?}", early.verdict())
    };
    assert_eq!(*cause.kind(), FindingKind::OutsideCertificateValidity);
    assert_eq!(cause.judged_at(), JudgedAt::BestSignatureTime(IN_2012));

    let not_before = common::certificate("signer-ecdsa").not_before();
    assert_eq!(verdict(&judged(not_before)), WEAK);
    let too_early = judged(not_before.checked_sub(SECOND).unwrap());
    assert_eq!(verdict(&too_early), "TOTAL-FAILED/NOT_YET_VALID");
}

#[test]
fn the_earliest_proof_is_the_best_signature_time() {
    let day = |days: u64| DECEMBER_20 + Duration::from_secs(days * 86_400);
    let anchors = [common::certificate("root")];
    let material = material(&[ca()], &[of_root().sign(), of_ca().sign()]);
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let bare = sign(&signer(), Vec::new());
    let stamped = stamped_at(&bare, &[day(3), day(2), day(4)]);
    let of = |signature: &[u8], context: &Context<'_>| {
        let found = report(signature, context);
        assert_eq!(found, report(signature, context));
        assert_eq!(verdict(&found), PASSED);
        found.best_signature_time()
    };
    let by_stamp = BestSignatureTime::SignatureTimeStamp(day(2));
    assert_eq!(of(&bare, &context), BestSignatureTime::Now(NOW));
    assert_eq!(of(&stamped, &context), by_stamp);
    assert_eq!(of(&stamped, &context.existed_at(day(1))), BestSignatureTime::Caller(day(1)));
    for no_earlier in [day(2), day(3)] {
        assert_eq!(of(&stamped, &context.existed_at(no_earlier)), by_stamp);
    }
    for no_earlier in [NOW, NOW + SECOND] {
        assert_eq!(of(&bare, &context.existed_at(no_earlier)), BestSignatureTime::Now(NOW));
    }
    assert_eq!(by_stamp.time(), day(2));
}

#[test]
fn what_the_signer_says_and_a_time_stamp_that_does_not_pass_prove_nothing() {
    let file = common::read("cades/content.txt");
    let anchors = [common::certificate("root")];
    let revoked = of_ca().revoking(&signer(), THEN, KEY_COMPROMISE).sign();
    let material = material(&[], &[of_root().sign(), revoked]);
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let context = context.detached_content(&file);

    let before = JUST_BEFORE.as_secs();
    let token = Token::over(&file, before).sign();
    let content_stamped = signed("signer-rsa", before, Some(&token));
    let found = report(&content_stamped, &context);
    let [stamp] = found.content_time_stamps() else {
        panic!("one content time stamp expected")
    };
    assert_eq!(stamp.verdict().indication().to_string(), PASSED);
    assert_eq!(found.best_signature_time(), BestSignatureTime::Now(NOW));
    assert_eq!(verdict(&found), REVOKED);

    let stamped = stamped_at(&signed("signer-rsa", before, None), &[JUST_BEFORE]);
    assert_eq!(verdict(&report(&stamped, &context)), PASSED);
    let untrusted = report(&stamped, &context.tsa_trust_anchors(&[]));
    assert_eq!(untrusted.best_signature_time(), BestSignatureTime::Now(NOW));
    assert_eq!(verdict(&untrusted), REVOKED);
}

#[test]
fn a_time_of_the_caller_does_not_count_for_a_time_stamp() {
    let bare = sign(&signer(), Vec::new());
    let stamped = stamped_at(&bare, &[JUST_BEFORE]);
    let anchors = [common::certificate("root")];
    let revoked = of_ca().revoking(&common::certificate("tsa"), THEN, KEY_COMPROMISE).sign();
    let material = material(&[ca()], &[of_root().sign(), revoked]);
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let vouched = JUST_BEFORE.checked_sub(SECOND).unwrap();
    let found = report(&stamped, &context.existed_at(vouched));
    let stamp = found.signature_time_stamps()[0].verdict();
    assert_eq!(stamp.indication().to_string(), REVOKED);
    assert_eq!(found.best_signature_time(), BestSignatureTime::Caller(vouched));
}

#[test]
fn another_path_is_tried_if_it_passes_at_the_best_signature_time() {
    let of_other = |tbs: &mut Vec<Vec<u8>>, field| tbs[field] = name(UTF8, "rades test", "other CA");
    // The same CA under two roots: one revoked it, and of the other there is no CRL.
    let crossed = issue("intermediate", "root", |tbs| of_other(tbs, ISSUER));
    let other_root = issue("root", "root", |tbs| of_other(tbs, SUBJECT));
    let anchors = [common::certificate("root"), other_root];
    let tsa = [common::certificate("tsa")];
    let revoking = of_root().revoking(&ca(), THEN, KEY_COMPROMISE).sign();
    let material = material(&[ca(), crossed.clone()], &[revoking, of_ca().sign()]);
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let context = context.tsa_trust_anchors(&tsa);
    let signature = sign(&signer(), Vec::new());

    let unproven = report(&signature, &context);
    assert_eq!(certificates(unproven.chain())[1], crossed);
    assert_eq!(verdict(&unproven), GENERAL_FAILURE);
    let stamped = report(&stamped_at(&signature, &[JUST_BEFORE]), &context);
    assert_eq!(certificates(stamped.chain())[1], ca());
    assert_eq!(verdict(&stamped), PASSED);
}

/// The data of `tests/revocation` that revokes the signer after its stamps.
fn revoking_later() -> ValidationMaterial {
    let crls = ["root-good", "ca-revoked"];
    let crls = crls.map(|crl| common::crl(&format!("revocation/{crl}.crl")));
    material(&[revocation::certificate("ca")], &crls)
}

/// `signature` with a time stamp of 2026-06-01 on the signature of `path`.
fn stamped_by_tsa(signature: &[u8], path: &SignerPath) -> Vec<u8> {
    let sha256 = DigestAlgorithm::Sha256;
    let request = cades::signature_time_stamp_request(signature, path, sha256, None, &mut rng());
    let token = revocation::token("tsa", &request.unwrap());
    cades::add_signature_time_stamp(signature, path, &token).unwrap()
}

#[test]
fn a_countersignature_has_its_own_best_signature_time() {
    let signer = revocation::certificate("signer");
    let parent = SignerPath::signer(0);
    let path = std::slice::from_ref(&parent);
    let signature = revocation::cades("signer", &["ca"]);
    let options = cades::Options::default();
    let pending =
        cades::countersign(&signature, path, &signer, ES256, signing_time(), &options).unwrap();
    let value = revocation::value(&pending.data_to_sign()[0]);
    let signature = pending.complete(&[value]).unwrap();

    let anchors = [revocation::certificate("root")];
    let material = revoking_later();
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let judged = |signature: &[u8], context: &Context<'_>| {
        let parent = report(signature, context);
        let child = &parent.countersignatures()[0];
        [&parent, child].map(|node| (node.best_signature_time(), verdict(node)))
    };
    let now = (BestSignatureTime::Now(NOW), REVOKED.to_owned());
    let in_june = BestSignatureTime::SignatureTimeStamp(JUNE);
    let in_june = (in_june, PASSED.to_owned());
    let on_parent = stamped_by_tsa(&signature, &parent);
    assert_eq!(judged(&on_parent, &context), [in_june.clone(), now.clone()]);
    let on_child = stamped_by_tsa(&signature, &parent.countersignature(0));
    assert_eq!(judged(&on_child, &context), [now, in_june]);

    let vouched = (BestSignatureTime::Caller(JUNE), PASSED.to_owned());
    let both = [vouched.clone(), vouched];
    assert_eq!(judged(&signature, &context.existed_at(JUNE)), both);
}

#[test]
fn a_time_stamp_proves_a_time_in_every_format() {
    let anchors = [revocation::certificate("root")];
    let material = revoking_later();
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    for extension in ["p7m", "pdf", "xml", "jws", "asics"] {
        let signature = common::read(&format!("revocation/bt.{extension}"));
        let (signatures, _) = match extension {
            "pdf" => validate_pdf(&signature, None, &context),
            _ => validate(extension, &signature, &[], &context),
        };
        let proven = BestSignatureTime::SignatureTimeStamp(JUNE);
        assert_eq!(signatures[0].best_signature_time(), proven, "{extension}");
        assert_eq!(verdict(&signatures[0]), PASSED, "{extension}");
    }
}
