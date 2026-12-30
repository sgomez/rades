//! What `validate` finds of the time stamps of a CAdES signer: each has a report of its own.

use crate::cades_validate::{NOW, kinds, oid, unsupported, validate, with_field};
use crate::common;

use std::time::Duration;

use common::cms::{attribute, children, signer_infos, tlv, with_signer_infos};
use common::cms::{resigned, with_unsigned};
use common::token::{
    CONTENT_TYPE, GEN_TIME, IMPRINT, MESSAGE_DIGEST, SIGNING_CERTIFICATE_V2, TSA, Token, original,
    tsa,
};
use rades::cades;
use rades::validation::{
    Context, Finding, FindingKind, FormatFault, JudgedAt, Material, SignedObject,
    SubIndication, TimeStampReport,
};

const SIGNATURE_TIME_STAMP: &str = "1.2.840.113549.1.9.16.2.14";
const CONTENT_TIME_STAMP: &str = "1.2.840.113549.1.9.16.2.20";
const ID_DATA: &str = "1.2.840.113549.1.7.1";
/// The token over the signature value of `bb-detached-rsa-sha256.p7m`, and when it was made.
const TOKEN: &str = "bt-detached-rsa";
const SHA1: &str = "1.3.14.3.2.26";
const IN_2020: &[u8] = b"20200601000000Z";
/// 2020-06-01T00:00:00Z, within the validity of `tsa-expired`.
const IN_2020_SECONDS: Duration = Duration::from_secs(1_590_969_600);
const SIGNATURE_VALUE: usize = 5;
/// The extended key usage extension of `tsa.crt`.
const PURPOSE: &[u8] =
    b"\x30\x16\x06\x03\x55\x1d\x25\x01\x01\xff\x04\x0c\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x08";

fn content() -> Vec<u8> {
    common::read("cades/content.txt")
}

fn context(content: &[u8]) -> Context<'_> {
    Context::new(NOW).detached_content(content)
}

/// `bb-detached-rsa-sha256.p7m` with `token` as its signature time stamp.
fn stamped(token: &[u8]) -> Vec<u8> {
    let signature = common::read("cades/bb-detached-rsa-sha256.p7m");
    let stamp = attribute(&oid(SIGNATURE_TIME_STAMP), token);
    let info = with_unsigned(&signer_infos(&signature)[0], &stamp);
    with_signer_infos(&signature, &[info])
}

/// `bb-detached-rsa-sha256.p7m` with `token` as its content time stamp.
fn content_stamped(token: &[u8]) -> Vec<u8> {
    let signature = common::read("cades/bb-detached-rsa-sha256.p7m");
    resigned(&signature, |attributes| {
        attributes.push(attribute(&oid(CONTENT_TIME_STAMP), token));
    })
}

/// The report of the only signature time stamp, under a signature nothing else is found of.
fn report(signature: &[u8]) -> TimeStampReport {
    let report = validate(signature, &context(&content()));
    assert_eq!(kinds(&report), [], "of the signature");
    let [stamp] = report.signature_time_stamps() else {
        panic!("one time stamp expected")
    };
    stamp.clone()
}

/// The findings of a time stamp, but the chain that is never found.
fn stamp_kinds(report: &TimeStampReport) -> Vec<FindingKind> {
    let kinds = report.findings().iter().map(Finding::kind);
    let (chain, others): (Vec<_>, Vec<_>) =
        kinds.partition(|kind| **kind == FindingKind::NoCertificateChainFound);
    assert_eq!(chain.len(), 1, "one missing chain expected");
    others.into_iter().cloned().collect()
}

pub(crate) fn token_findings(token: &[u8]) -> Vec<FindingKind> {
    stamp_kinds(&report(&stamped(token)))
}

fn hash_failure(object: SignedObject) -> FindingKind {
    FindingKind::HashFailure { object }
}

fn assert_reproduction(name: &str, signature: &[u8]) {
    common::assert_golden(&format!("cades/bt-detached-rsa-sha256-{name}.p7m"), signature);
}

/// The token of `tests/tsa/<TOKEN>.tsr` by a TSA whose certificate has another purpose extension.
fn with_purpose(extension: &[u8]) -> Vec<u8> {
    let certificate = common::substitute(&common::certificate_der("tsa"), PURPOSE, extension);
    Token::with_certificate(TOKEN, "tsa", certificate).sign()
}

fn purpose(critical: bool, purposes: &[&str]) -> Vec<u8> {
    let purposes: Vec<_> = purposes.iter().map(|purpose| oid(purpose)).collect();
    let value = tlv(0x04, &tlv(0x30, &purposes.concat()));
    let critical = if critical { &b"\x01\x01\xff"[..] } else { b"" };
    tlv(0x30, &[&oid("2.5.29.37"), critical, &value].concat())
}

#[test]
fn a_correct_time_stamp_says_who_stamped_and_when_and_only_lacks_its_chain() {
    let signature = common::read("cades/bt-detached-rsa-sha256.p7m");
    let report = validate(&signature, &context(&content()));
    assert_eq!(report.content_time_stamps(), []);
    let decoded = cades::decode(&signature).unwrap();
    let token = &decoded.signers()[0].signature_time_stamps()[0];
    let [stamp] = report.signature_time_stamps() else {
        panic!("one time stamp expected")
    };
    assert_eq!(stamp.gen_time(), Some(token.time()));
    assert_eq!(stamp.tsa_certificate(), Some(&common::certificate("tsa")));
    assert_eq!(stamp.tsa_name(), Some("CN=rades test TSA,O=rades test"));
    assert_eq!(token.tsa_name().as_deref(), stamp.tsa_name());
    let [chain] = stamp.findings() else {
        panic!("{:?}", stamp.findings())
    };
    assert_eq!(chain.kind(), &FindingKind::NoCertificateChainFound);
    assert_eq!(chain.judged_at(), JudgedAt::Now(NOW));

    let attached = common::read("cades/bb-attached-rsa-sha256-content-time-stamp.p7m");
    let report = validate(&attached, &Context::new(NOW));
    assert_eq!(report.signature_time_stamps(), []);
    assert_eq!(report.content_time_stamps().len(), 1);
    assert_eq!(stamp_kinds(&report.content_time_stamps()[0]), []);
}

#[test]
fn a_summary_gives_the_first_signature_time_stamp() {
    let summary = |file: &str| {
        let decoded = cades::decode(&common::read(&format!("cades/{file}.p7m"))).unwrap();
        let signer = &decoded.signers()[0];
        let stamp = signer.summary().signature_time_stamp().cloned();
        assert_eq!(stamp.as_ref(), signer.signature_time_stamps().first());
        stamp
    };
    let stamp = summary("bt-detached-rsa-sha256-twice").unwrap();
    assert_eq!(stamp.certificate(), Some(&common::certificate("tsa")));
    assert_eq!(summary("bb-detached-rsa-sha256-content-time-stamp"), None);
}

#[test]
fn the_time_stamp_of_a_countersignature_is_reported_on_its_node() {
    let signature = common::read("cades/bt-countersign.p7m");
    let report = validate(&signature, &Context::new(NOW));
    assert_eq!(report.signature_time_stamps(), []);
    let stamps = report.countersignatures()[0].signature_time_stamps();
    assert_eq!(stamps.len(), 1);
    assert_eq!(stamp_kinds(&stamps[0]), []);
}

#[test]
fn a_time_stamp_over_something_else_is_a_hash_failure_of_the_token_only() {
    let foreign = report(&common::read("cades/bt-detached-rsa-sha256-foreign.p7m"));
    let expected = [hash_failure(SignedObject::SignatureValue)];
    assert_eq!(stamp_kinds(&foreign), expected);

    let other = common::read("cades/bb-detached-rsa-sha256-content-time-stamp-other.p7m");
    let report = validate(&other, &context(&content()));
    assert_eq!(kinds(&report), []);
    let found = stamp_kinds(&report.content_time_stamps()[0]);
    assert_eq!(found, [hash_failure(SignedObject::Content)]);
}

#[test]
fn without_the_content_its_time_stamp_is_not_checked() {
    let signature = common::read("cades/bb-detached-rsa-sha256-content-time-stamp.p7m");
    let report = validate(&signature, &Context::new(NOW));
    let missing = FindingKind::SignedDataNotFound {
        object: SignedObject::Content,
    };
    assert_eq!(stamp_kinds(&report.content_time_stamps()[0]), [missing]);
}

#[test]
fn a_forged_token_is_a_crypto_failure_of_the_token_only() {
    let forged = with_field(&original(TOKEN), SIGNATURE_VALUE, tlv(0x04, &[1; 384]));
    assert_eq!(token_findings(&forged), [FindingKind::SigCryptoFailure]);
    assert_reproduction("token-tampered", &stamped(&forged));
}

#[test]
fn a_changed_time_is_a_hash_failure_of_what_the_tsa_signs() {
    let token = Token::of(TOKEN, "tsa");
    let changed = common::substitute(&token.sign(), &tlv(0x04, &tst_info(&token)), &{
        let mut later = Token::of(TOKEN, "tsa");
        later.info[GEN_TIME] = tlv(0x18, b"20261213000000Z");
        tlv(0x04, &tst_info(&later))
    });
    let expected = [hash_failure(SignedObject::TimeStampInfo)];
    assert_eq!(token_findings(&changed), expected);
}

fn tst_info(token: &Token) -> Vec<u8> {
    tlv(0x30, &token.info.concat())
}

#[test]
fn a_token_whose_signer_lacks_a_message_digest_is_a_format_failure() {
    let token = Token::of(TOKEN, "tsa").sign_with(|attributes| {
        attributes.retain(|a| children(a)[0] != MESSAGE_DIGEST);
    });
    let fault = FormatFault::MissingMessageDigest;
    assert_eq!(token_findings(&token), [FindingKind::FormatFailure { fault }]);

    let token = Token::of(TOKEN, "tsa").sign_with(|attributes| {
        attributes.retain(|a| children(a)[0] != CONTENT_TYPE);
    });
    let fault = FormatFault::MissingContentType;
    assert_eq!(token_findings(&token), [FindingKind::FormatFailure { fault }]);
}

#[test]
fn a_token_that_references_another_certificate_leaves_the_tsa_unidentified() {
    let digest = |certificate: &str| {
        use sha2::Digest as _;
        tlv(0x04, &sha2::Sha256::digest(common::certificate_der(certificate)))
    };
    let token = Token::of(TOKEN, "tsa").sign_with(|attributes| {
        let is_it = |a: &&mut Vec<u8>| children(a)[0] == SIGNING_CERTIFICATE_V2;
        let reference = attributes.iter_mut().find(is_it).unwrap();
        *reference = common::substitute(reference, &digest("tsa"), &digest("signer-rsa"));
    });
    let unidentified = FindingKind::NoSigningCertificateFound;
    assert_eq!(token_findings(&token), std::slice::from_ref(&unidentified));
    assert_reproduction("tsa-other-certificate-digest", &stamped(&token));

    let certificate = common::certificate_der("tsa");
    let without = common::substitute(&original(TOKEN), &certificate, b"");
    let report = report(&stamped(&without));
    assert_eq!(report.tsa_certificate(), None);
    assert_eq!(stamp_kinds(&report), [unidentified]);
    assert_reproduction("tsa-nocert", &stamped(&without));
}

#[test]
fn a_tsa_certificate_needs_time_stamping_as_its_only_and_critical_purpose() {
    let time_stamping = "1.3.6.1.5.5.7.3.8";
    assert_eq!(purpose(true, &[time_stamping]), PURPOSE);
    assert_eq!(token_findings(&original(TOKEN)), []);

    let failure = FindingKind::NotTimeStampingCertificate;
    assert_eq!(
        failure.sub_indication(),
        Some(SubIndication::ChainConstraintsFailure)
    );
    assert_eq!(
        SubIndication::ChainConstraintsFailure.to_string(),
        "CHAIN_CONSTRAINTS_FAILURE"
    );
    for wrong in [
        purpose(false, &[time_stamping]),
        purpose(true, &[time_stamping, "1.3.6.1.5.5.7.3.4"]),
        purpose(true, &["1.3.6.1.5.5.7.3.4"]),
        Vec::new(),
    ] {
        let found = token_findings(&with_purpose(&wrong));
        assert_eq!(found, std::slice::from_ref(&failure), "{wrong:02x?}");
    }
    let token = Token::of(TOKEN, "tsa-no-purpose").sign();
    assert_eq!(token_findings(&token), [failure]);
    assert_reproduction("tsa-no-purpose", &stamped(&token));
}

#[test]
fn an_expired_tsa_certificate_is_out_of_bounds_now_whatever_the_time_it_claims() {
    let mut token = Token::of("content", "tsa-expired");
    token.info[GEN_TIME] = tlv(0x18, IN_2020);
    let signature = content_stamped(&token.sign());
    let judged = |now: Duration| {
        let content = content();
        let at_now = Context::new(now).detached_content(&content);
        let stamp = validate(&signature, &at_now).content_time_stamps()[0].clone();
        assert_eq!(stamp.gen_time(), Some(IN_2020_SECONDS));
        let out = |f: &&Finding| *f.kind() == FindingKind::OutOfBoundsNoPoe;
        let found: Vec<_> = stamp.findings().iter().filter(out).cloned().collect();
        assert_eq!(stamp_kinds(&stamp).len(), found.len());
        found.iter().map(Finding::judged_at).collect::<Vec<_>>()
    };
    let not_after = common::certificate("tsa-expired").not_after();
    assert_eq!(judged(not_after), []);
    let after = not_after + Duration::from_secs(1);
    assert_eq!(judged(after), [JudgedAt::Now(after)]);
    assert_eq!(judged(NOW), [JudgedAt::Now(NOW)]);
    let name = "cades/bb-detached-rsa-sha256-content-time-stamp-tsa-expired.p7m";
    common::assert_golden(name, &signature);
}

#[test]
fn a_tsa_name_that_is_not_one_of_its_certificate_is_only_a_warning() {
    let mut token = Token::of(TOKEN, "tsa");
    let name = |token: &Token| {
        let is_it = |field: &Vec<u8>| field[0] == TSA;
        token.info.iter().position(is_it).unwrap()
    };
    let at = name(&token);
    token.info[at] = tsa(&common::certificate_der("signer-rsa"));
    let mismatch = FindingKind::TsaNameMismatch;
    let found = report(&stamped(&token.sign()));
    assert_eq!(stamp_kinds(&found), std::slice::from_ref(&mismatch));
    assert_eq!(found.tsa_name(), Some("CN=rades test signer RSA,O=rades test"));
    assert_eq!(mismatch.sub_indication(), None);
    assert_reproduction("tsa-other-name", &stamped(&token.sign()));

    token.info[at] = tlv(TSA, &tlv(0x82, b"tsa.example"));
    let found = report(&stamped(&token.sign()));
    assert_eq!(stamp_kinds(&found), std::slice::from_ref(&mismatch));
    assert_eq!(found.tsa_name(), None);

    token.info[at] = tlv(TSA, b"\x30\x00");
    assert_eq!(token_findings(&token.sign()), [mismatch]);

    token.info.remove(at);
    let found = report(&stamped(&token.sign()));
    assert_eq!(stamp_kinds(&found), []);
    assert_eq!(found.tsa_name(), None);
}

#[test]
fn a_tsa_name_in_another_string_type_than_that_of_its_certificate_is_the_same() {
    let mut token = Token::of(TOKEN, "tsa");
    let field = token.info.iter_mut().find(|field| field[0] == TSA).unwrap();
    let printable = common::replace(field, b"\x0c\x0erades test TSA", b"\x13\x0erades test TSA");
    assert_ne!(*field, printable);
    *field = printable;
    assert_eq!(token_findings(&token.sign()), []);
}

#[test]
fn a_tsa_may_give_an_alternative_name_of_its_certificate() {
    let dns = tlv(0x82, b"tsa.example");
    let value = tlv(0x04, &tlv(0x30, &dns));
    let names = tlv(0x30, &[oid("2.5.29.17"), value].concat());
    let certificate = common::certificate_der("tsa");
    let certificate = common::substitute(&certificate, PURPOSE, &[PURPOSE, &names].concat());
    let mut token = Token::with_certificate(TOKEN, "tsa", certificate);
    assert_eq!(token_findings(&token.sign()), []);
    let at = token.info.iter().position(|field| field[0] == TSA).unwrap();
    token.info[at] = tlv(TSA, &dns);
    assert_eq!(token_findings(&token.sign()), []);
}

#[test]
fn what_is_not_a_token_over_a_time_stamp_is_a_format_failure() {
    let failure = FindingKind::FormatFailure {
        fault: FormatFault::NotTimeStampToken,
    };
    let mut other_content = Token::of(TOKEN, "tsa");
    other_content.content_type = oid(ID_DATA);
    let other_content = other_content.sign();
    let token = original(TOKEN);
    let info = signer_infos(&token)[0].clone();
    let two_signers = with_signer_infos(&token, &[info.clone(), info]);
    for value in [&other_content, &two_signers, &b"\x02\x01x".to_vec()] {
        let report = report(&stamped(value));
        assert_eq!(stamp_kinds(&report), std::slice::from_ref(&failure));
        assert_eq!(report.gen_time(), None);
        assert_eq!(report.tsa_name(), None);
    }
    let identified = report(&stamped(&other_content));
    let tsa = common::certificate("tsa");
    assert_eq!(identified.tsa_certificate(), Some(&tsa));
    assert_reproduction("not-token", &stamped(&other_content));

    let forged = with_field(&other_content, SIGNATURE_VALUE, tlv(0x04, &[1; 384]));
    let found = token_findings(&forged);
    assert_eq!(found, [failure, FindingKind::SigCryptoFailure]);
}

#[test]
fn a_weak_imprint_hash_is_judged_at_the_time_of_the_token() {
    use sha2::Digest as _;
    let signature = common::read("cades/bb-detached-rsa-sha256.p7m");
    let value = children(&signer_infos(&signature)[0])[SIGNATURE_VALUE].clone();
    let digest = tlv(0x04, &sha1::Sha1::digest(common::split(&value).1));
    let mut token = Token::of(TOKEN, "tsa");
    token.info[IMPRINT] = tlv(0x30, &[tlv(0x30, &oid(SHA1)), digest].concat());
    let signature = stamped(&token.sign());
    let weak = report(&signature);
    let [kind] = &stamp_kinds(&weak)[..] else {
        panic!("{:?}", weak.findings())
    };
    assert!(
        matches!(kind, FindingKind::WeakAlgorithm { material: Material::TimeStampImprint, algorithm, .. } if algorithm == "SHA-1"),
        "{kind:?}"
    );
    assert_eq!(judged(&weak, kind), [JudgedAt::TimeStamp(weak.gen_time().unwrap())]);
    assert_reproduction("imprint-sha1", &signature);

    // The last second of the last day of SHA-1; signer-rsa was not yet valid then.
    let mut found_at = |time: &[u8]| {
        token.info[GEN_TIME] = tlv(0x18, time);
        let content = content();
        let report = validate(&stamped(&token.sign()), &context(&content));
        stamp_kinds(&report.signature_time_stamps()[0]).len()
    };
    assert_eq!(found_at(b"20120731235959Z"), 0);
    assert_eq!(found_at(b"20120801000000Z"), 1);
}

#[test]
fn a_weak_reference_of_a_token_is_judged_now() {
    let v1 = content_stamped(&original("content-v1"));
    let report = validate(&v1, &context(&content())).content_time_stamps()[0].clone();
    let [kind] = &stamp_kinds(&report)[..] else {
        panic!("{:?}", report.findings())
    };
    let material = Material::SigningCertificateReference;
    assert!(matches!(kind, FindingKind::WeakAlgorithm { material: m, .. } if *m == material));
    assert_eq!(judged(&report, kind), [JudgedAt::Now(NOW)]);
}

/// The times `kind` is judged at.
fn judged(report: &TimeStampReport, kind: &FindingKind) -> Vec<JudgedAt> {
    let found = report.findings().iter().filter(|f| f.kind() == kind);
    found.map(Finding::judged_at).collect()
}

#[test]
fn the_imprint_algorithm_is_judged_at_the_time_of_the_token_and_the_others_now() {
    let mut token = Token::of(TOKEN, "tsa");
    let algorithm = tlv(0x30, &oid("1.2.3.4"));
    token.info[IMPRINT] = tlv(0x30, &[algorithm, tlv(0x04, &[0; 20])].concat());
    let report = report(&stamped(&token.sign()));
    let imprint = unsupported(Material::TimeStampImprint, "1.2.3.4");
    assert_eq!(stamp_kinds(&report), std::slice::from_ref(&imprint));
    let time = JudgedAt::TimeStamp(report.gen_time().unwrap());
    assert_eq!(judged(&report, &imprint), [time]);

    let mut fields = children(&signer_infos(&original(TOKEN))[0]);
    fields[4] = tlv(0x30, &oid("1.2.3.5"));
    let token = with_signer_infos(&original(TOKEN), &[tlv(0x30, &fields.concat())]);
    let report = self::report(&stamped(&token));
    let value = unsupported(Material::SignatureValue, "1.2.3.5");
    assert_eq!(judged(&report, &value), [JudgedAt::Now(NOW)]);
}
