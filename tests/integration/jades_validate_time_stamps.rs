//! What `Jws::validate` finds of `adoTst` and `sigTst`: each token has a report of its own.

use crate::common;
use crate::jades_validate::{
    NOW, TIME, b64url, certificate_members, kinds, unsupported, validate,
};

use std::time::Duration;

use base64ct::{Base64, Encoding as _};
use common::cms::{children, signer_infos, tlv, with_signer_infos};
use common::token::{GEN_TIME, IMPRINT, SIGNING_CERTIFICATE_V2, Token, original, tsa};
use rades::jades::{Jws, Reference};
use rades::validation::{
    Context, Finding, FindingKind, FormatFault, JudgedAt, Material, SignatureReport, SignedObject,
    TimeStampReport,
};

/// 2026-12-01T00:00:00Z, within the validity of `tsa`.
const DECEMBER: u64 = 1_796_083_200;
/// 2020-06-01T00:00:00Z, within the validity of `signer-expired` and `tsa-expired`.
const IN_2020: u64 = 1_590_969_600;
const ID_DATA: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
/// The attached payload as the signing input has it.
const PAYLOAD: &[u8] = b"aGVsbG8";

/// The `tstContainer` of one entry, which is `token` if it is one.
fn container(token: &[u8]) -> String {
    format!(r#"{{"tstTokens":[{{"val":"{}"}}]}}"#, Base64::encode_string(token))
}

/// A flattened JWS over `hello` by `signer` claiming to sign at `claimed`, with more protected
/// members.
fn signed(signer: &str, claimed: u64, members: &str) -> Vec<u8> {
    let header = format!(
        r#"{{"alg":"RS256","iat":{claimed},{}{members}}}"#,
        certificate_members(signer)
    );
    let protected = b64url(header.as_bytes());
    let payload = b64url(b"hello");
    let value = common::sign_rsa_sha256_with(signer, format!("{protected}.{payload}").as_bytes());
    format!(
        r#"{{"payload":"{payload}","protected":"{protected}","signature":"{}"}}"#,
        b64url(&value)
    )
    .into_bytes()
}

fn content_stamped(token: &[u8]) -> Vec<u8> {
    let member = format!(r#","adoTst":{}"#, container(token));
    signed("signer-rsa", TIME, &member)
}

/// The signature string of the first signature, which is what a `sigTst` covers.
fn signature_string(jws: &[u8]) -> String {
    b64url(Jws::open(jws).unwrap().signatures()[0].signature_value())
}

/// `jws` with the token `token` makes of its signature string in a `sigTst`.
fn time_stamped(jws: &[u8], token: impl FnOnce(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let token = token(signature_string(jws).as_bytes());
    let component = format!(r#"{{"sigTst":{}}}"#, container(&token));
    let header = format!(r#""header":{{"etsiU":["{}"]}},"signature""#, b64url(component.as_bytes()));
    common::replace(jws, br#""signature""#, header.as_bytes())
}

fn bb() -> Vec<u8> {
    signed("signer-rsa", TIME, "")
}

fn sound(data: &[u8]) -> Token {
    Token::over(data, DECEMBER)
}

fn stamped(token: impl FnOnce(&[u8]) -> Vec<u8>) -> Vec<u8> {
    time_stamped(&bb(), token)
}

/// The report of the only signature time stamp, under a signature nothing else is found of.
fn report(jws: &[u8]) -> TimeStampReport {
    let report = validate(jws, &Context::new(NOW));
    assert_eq!(kinds(&report), [], "of the signature");
    let [stamp] = report.signature_time_stamps() else {
        panic!("one time stamp expected")
    };
    stamp.clone()
}

/// The report of the only content time stamp.
fn content_report(jws: &[u8]) -> TimeStampReport {
    let report = validate(jws, &Context::new(NOW));
    assert_eq!(kinds(&report), [], "of the signature");
    let [stamp] = report.content_time_stamps() else {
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

fn hash_failure(object: SignedObject) -> FindingKind {
    FindingKind::HashFailure { object }
}

fn assert_reproduction(name: &str, jws: &[u8]) {
    common::assert_golden(&format!("jades/flattened-rs256-{name}.json"), jws);
}

#[test]
fn a_correct_time_stamp_says_who_stamped_and_when_and_only_lacks_its_chain() {
    let jws = stamped(|value| sound(value).sign());
    let stamp = report(&jws);
    assert_eq!(stamp.gen_time(), Some(Duration::from_secs(DECEMBER)));
    assert_eq!(stamp.tsa_certificate(), Some(&common::certificate("tsa")));
    assert_eq!(stamp.tsa_name(), Some("CN=rades test TSA,O=rades test"));
    assert_eq!(stamp_kinds(&stamp), []);
    assert_reproduction("sigtst", &jws);

    let jws = content_stamped(&sound(PAYLOAD).sign());
    assert_eq!(stamp_kinds(&content_report(&jws)), []);
    assert_reproduction("content-time-stamp", &jws);
}

#[test]
fn a_summary_gives_the_first_signature_time_stamp_that_is_one() {
    let summary = |jws: &[u8]| {
        let opened = Jws::open(jws).unwrap();
        let signature = &opened.signatures()[0];
        let stamp = signature.summary().signature_time_stamp().cloned();
        assert_eq!(validate(jws, &Context::new(NOW)).summary(), &signature.summary());
        stamp
    };
    let stamp = summary(&stamped(|value| sound(value).sign())).unwrap();
    assert_eq!(stamp.certificate(), Some(&common::certificate("tsa")));
    let name = stamp.tsa_name();
    assert_eq!(name.as_deref(), Some("CN=rades test TSA,O=rades test"));
    assert_eq!(summary(&bb()), None);

    // Two `sigTst`: what is not a token, then two tokens.
    let jws = bb();
    let value = signature_string(&jws);
    let first = Token::over(value.as_bytes(), DECEMBER).sign();
    let second = Token::over(value.as_bytes(), DECEMBER + 1).sign();
    let entry = |token: &[u8]| format!(r#"{{"val":"{}"}}"#, Base64::encode_string(token));
    let components = [
        format!(r#"{{"sigTst":{}}}"#, container(b"none")),
        format!(r#"{{"sigTst":{{"tstTokens":[{},{}]}}}}"#, entry(&first), entry(&second)),
    ]
    .map(|component| format!(r#""{}""#, b64url(component.as_bytes())));
    let header = format!(r#""header":{{"etsiU":[{}]}},"signature""#, components.join(","));
    let jws = common::replace(&jws, br#""signature""#, header.as_bytes());
    let stamp = summary(&jws).unwrap();
    assert_eq!(stamp.time(), Duration::from_secs(DECEMBER));
    let report = validate(&jws, &Context::new(NOW));
    let times: Vec<_> = report.signature_time_stamps().iter().map(TimeStampReport::gen_time).collect();
    let at = |seconds| Some(Duration::from_secs(seconds));
    assert_eq!(times, [at(DECEMBER), at(DECEMBER + 1), None]);
}

#[test]
fn a_time_stamp_over_something_else_is_a_hash_failure_of_the_token_only() {
    let jws = stamped(|_| sound(b"other").sign());
    let expected = [hash_failure(SignedObject::SignatureValue)];
    assert_eq!(stamp_kinds(&report(&jws)), expected);
    assert_reproduction("sigtst-foreign", &jws);

    let jws = content_stamped(&sound(b"hello").sign());
    let expected = [hash_failure(SignedObject::Content)];
    assert_eq!(stamp_kinds(&content_report(&jws)), expected);
    assert_reproduction("content-time-stamp-other", &jws);
}

#[test]
fn a_content_time_stamp_covers_an_unencoded_payload_as_it_is() {
    let members = |token: &[u8]| {
        format!(
            r#""alg":"RS256","iat":{TIME},{},"b64":false,"crit":["b64"],"adoTst":{}"#,
            certificate_members("signer-rsa"),
            container(token)
        )
    };
    for (data, expected) in [
        (&b"hello"[..], vec![]),
        (PAYLOAD, vec![hash_failure(SignedObject::Content)]),
    ] {
        let protected = b64url(format!("{{{}}}", members(&sound(data).sign())).as_bytes());
        let value = common::sign_rsa_sha256(format!("{protected}.hello").as_bytes());
        let jws = format!(
            r#"{{"payload":"hello","protected":"{protected}","signature":"{}"}}"#,
            b64url(&value)
        );
        assert_eq!(stamp_kinds(&content_report(jws.as_bytes())), expected);
    }
}

#[test]
fn a_content_time_stamp_covers_the_documents_of_a_sig_d_in_their_order() {
    use sha2::Digest as _;
    let covered = [b64url(b"hello"), b64url(b"world")].concat();
    let hashes = [b"hello", b"world"]
        .map(|document| b64url(&sha2::Sha256::digest(b64url(document))));
    let by_uri = r#"{"mId":"http://uri.etsi.org/19182/ObjectIdByURI","pars":["a","b"]}"#.to_owned();
    let by_hash = format!(
        r#"{{"mId":"http://uri.etsi.org/19182/ObjectIdByURIHash","pars":["a","b"],"hashM":"S256","hashV":["{}","{}"]}}"#,
        hashes[0], hashes[1]
    );
    for (sig_d, input) in [(by_uri, covered.as_str()), (by_hash, "")] {
        let token = sound(covered.as_bytes()).sign();
        let header = format!(
            r#"{{"alg":"RS256","iat":{TIME},{},"sigD":{sig_d},"crit":["sigD"],"adoTst":{}}}"#,
            certificate_members("signer-rsa"),
            container(&token)
        );
        let protected = b64url(header.as_bytes());
        let value = common::sign_rsa_sha256(format!("{protected}.{input}").as_bytes());
        let jws = format!(r#"{{"protected":"{protected}","signature":"{}"}}"#, b64url(&value));
        let references = [Reference::new("a", b"hello"), Reference::new("b", b"world")];
        let context = Context::new(NOW).detached_references(&references);
        let report = validate(jws.as_bytes(), &context);
        assert_eq!(kinds(&report), []);
        assert_eq!(stamp_kinds(&report.content_time_stamps()[0]), []);

        let context = Context::new(NOW).detached_references(&references[..1]);
        let report = validate(jws.as_bytes(), &context);
        let missing = FindingKind::SignedDataNotFound {
            object: SignedObject::Content,
        };
        assert_eq!(stamp_kinds(&report.content_time_stamps()[0]), [missing]);
    }
}

#[test]
fn an_unsigned_ado_tst_is_no_content_time_stamp() {
    let header = format!(r#""header":{{"adoTst":{}}},"signature""#, container(&sound(PAYLOAD).sign()));
    let jws = common::replace(&bb(), br#""signature""#, header.as_bytes());
    let report = validate(&jws, &Context::new(NOW));
    assert_eq!(report.content_time_stamps(), []);
}

#[test]
fn a_forged_token_is_a_crypto_failure_of_the_token_only() {
    let jws = stamped(|value| {
        let token = sound(value).sign();
        let mut fields = children(&signer_infos(&token)[0]);
        fields[5] = tlv(0x04, &[1; 384]);
        with_signer_infos(&token, &[tlv(0x30, &fields.concat())])
    });
    assert_eq!(stamp_kinds(&report(&jws)), [FindingKind::SigCryptoFailure]);
    assert_reproduction("sigtst-token-tampered", &jws);
}

#[test]
fn a_token_that_references_another_certificate_leaves_the_tsa_unidentified() {
    use sha2::Digest as _;
    let digest = |certificate: &str| {
        tlv(0x04, &sha2::Sha256::digest(common::certificate_der(certificate)))
    };
    let unidentified = FindingKind::NoSigningCertificateFound;
    let jws = stamped(|value| {
        sound(value).sign_with(|attributes| {
            let is_it = |a: &&mut Vec<u8>| children(a)[0] == SIGNING_CERTIFICATE_V2;
            let reference = attributes.iter_mut().find(is_it).unwrap();
            *reference = common::substitute(reference, &digest("tsa"), &digest("signer-rsa"));
        })
    });
    assert_eq!(stamp_kinds(&report(&jws)), std::slice::from_ref(&unidentified));
    assert_reproduction("sigtst-tsa-other-certificate-digest", &jws);

    let certificate = common::certificate_der("tsa");
    let jws = stamped(|value| common::substitute(&sound(value).sign(), &certificate, b""));
    let stamp = report(&jws);
    assert_eq!(stamp.tsa_certificate(), None);
    assert_eq!(stamp_kinds(&stamp), [unidentified]);
    assert_reproduction("sigtst-tsa-nocert", &jws);
}

#[test]
fn a_tsa_certificate_without_the_time_stamping_purpose_is_reported() {
    let jws = stamped(|value| {
        let mut token = sound(value);
        let other = Token::of("content", "tsa-no-purpose");
        token.certificate = other.certificate;
        token.key = other.key;
        token.info = token.info.into_iter().filter(|field| field[0] != common::token::TSA).collect();
        token.sign()
    });
    let failure = FindingKind::NotTimeStampingCertificate;
    assert_eq!(stamp_kinds(&report(&jws)), [failure]);
    assert_reproduction("sigtst-tsa-no-purpose", &jws);
}

#[test]
fn an_expired_tsa_certificate_is_out_of_bounds_now() {
    let mut token = Token::of("content", "tsa-expired");
    let claimed = Token::over(PAYLOAD, IN_2020).info;
    token.info[IMPRINT].clone_from(&claimed[IMPRINT]);
    token.info[GEN_TIME].clone_from(&claimed[GEN_TIME]);
    let jws = content_stamped(&token.sign());
    let found = stamp_kinds(&content_report(&jws));
    assert_eq!(found, [FindingKind::OutOfBoundsNoPoe]);
    assert_reproduction("content-time-stamp-tsa-expired", &jws);
}

#[test]
fn a_tsa_name_that_is_not_one_of_its_certificate_is_a_warning() {
    let jws = stamped(|value| {
        let mut token = sound(value);
        let is_it = |field: &&mut Vec<u8>| field[0] == common::token::TSA;
        *token.info.iter_mut().find(is_it).unwrap() = tsa(&common::certificate_der("signer-rsa"));
        token.sign()
    });
    assert_eq!(stamp_kinds(&report(&jws)), [FindingKind::TsaNameMismatch]);
    assert_reproduction("sigtst-tsa-other-name", &jws);
}

#[test]
fn what_is_not_a_token_is_a_format_failure() {
    let failure = FindingKind::FormatFailure {
        fault: FormatFault::NotTimeStampToken,
    };
    let jws = stamped(|value| {
        let mut token = sound(value);
        token.content_type = ID_DATA.to_vec();
        token.sign()
    });
    let stamp = report(&jws);
    assert_eq!(stamp_kinds(&stamp), std::slice::from_ref(&failure));
    assert_eq!(stamp.gen_time(), None);
    assert_reproduction("sigtst-not-token", &jws);

    for ado_tst in [
        r#"{"tstTokens":[{"val":"!"}]}"#,
        r#"{"tstTokens":[{}]}"#,
        r#"{"tstTokens":{}}"#,
        "1",
    ] {
        let jws = signed("signer-rsa", TIME, &format!(r#","adoTst":{ado_tst}"#));
        let found = stamp_kinds(&content_report(&jws));
        assert_eq!(found, std::slice::from_ref(&failure), "{ado_tst}");
    }
    let original = original("content");
    let base64url = format!(r#","adoTst":{{"tstTokens":[{{"val":"{}"}}]}}"#, b64url(&original));
    let jws = signed("signer-rsa", TIME, &base64url);
    assert!(content_report(&jws).gen_time().is_some());
}

#[test]
fn a_weak_or_unknown_imprint_hash_is_judged_at_the_time_of_the_token() {
    use sha2::Digest as _;
    let imprint = |token: &mut Token, oid: &str, digest: &[u8]| {
        let oid = crate::cades_validate::oid(oid);
        let digest = tlv(0x04, digest);
        token.info[IMPRINT] = tlv(0x30, &[tlv(0x30, &oid), digest].concat());
    };
    let jws = stamped(|value| {
        let mut token = sound(value);
        imprint(&mut token, "1.3.14.3.2.26", &sha1::Sha1::digest(value));
        token.sign()
    });
    let stamp = report(&jws);
    let [finding, _] = stamp.findings() else {
        panic!("{:?}", stamp.findings())
    };
    assert!(
        matches!(finding.kind(), FindingKind::WeakAlgorithm { material: Material::TimeStampImprint, algorithm, .. } if algorithm == "SHA-1"),
        "{finding:?}"
    );
    assert_eq!(finding.judged_at(), JudgedAt::TimeStamp(Duration::from_secs(DECEMBER)));
    assert_reproduction("sigtst-imprint-sha1", &jws);

    let jws = stamped(|value| {
        let mut token = sound(value);
        imprint(&mut token, "1.2.3.4", &[0; 20]);
        token.sign()
    });
    let expected = unsupported(Material::TimeStampImprint, "1.2.3.4");
    assert_eq!(stamp_kinds(&report(&jws)), [expected]);
}

/// The findings of the signature that are judged at a `genTime`.
fn at_gen_time(report: &SignatureReport) -> Vec<(FindingKind, JudgedAt)> {
    let findings = report.findings().iter();
    findings
        .filter(|f| matches!(f.judged_at(), JudgedAt::TimeStamp(_)))
        .map(|f| (f.kind().clone(), f.judged_at()))
        .collect()
}

fn judged(kind: FindingKind, seconds: u64) -> [(FindingKind, JudgedAt); 1] {
    [(kind, JudgedAt::TimeStamp(Duration::from_secs(seconds)))]
}

#[test]
fn the_time_stamps_are_judged_together_and_against_the_certificate() {
    let at = |jws: &[u8]| at_gen_time(&validate(jws, &Context::new(NOW)));

    let later = Token::over(PAYLOAD, DECEMBER + 60).sign();
    let jws = time_stamped(&content_stamped(&later), |value| sound(value).sign());
    let order = FindingKind::TimestampOrderFailure {
        signature_gen_time: Duration::from_secs(DECEMBER),
    };
    assert_eq!(at(&jws), judged(order, DECEMBER + 60));
    assert_reproduction("timestamp-order", &jws);

    let member = format!(r#","adoTst":{}"#, container(&sound(PAYLOAD).sign()));
    let jws = signed("signer-expired", IN_2020, &member);
    let expired = FindingKind::ExpiredBeforeContentTimeStamp;
    assert_eq!(at(&jws), judged(expired, DECEMBER));
    assert_reproduction("expired-content-time-stamp", &jws);

    let premature = signed("signer-not-yet-valid", TIME, "");
    let jws = time_stamped(&premature, |value| sound(value).sign());
    let not_yet = FindingKind::NotYetValidAtSignatureTimeStamp;
    assert_eq!(at(&jws), judged(not_yet, DECEMBER));
    assert_reproduction("sigtst-not-yet-valid", &jws);
}

#[test]
fn the_time_stamp_of_a_countersignature_is_reported_on_its_node() {
    let jws = common::read("jades/augment-countersign-flattened-rs256-es256.json");
    let report = validate(&jws, &Context::new(NOW));
    let [child] = report.countersignatures() else {
        panic!("one countersignature expected")
    };
    for node in [&report, child] {
        let [stamp] = node.signature_time_stamps() else {
            panic!("one time stamp expected")
        };
        assert_eq!(stamp_kinds(stamp), []);
        assert!(node.summary().signature_time_stamp().is_some());
    }
}
