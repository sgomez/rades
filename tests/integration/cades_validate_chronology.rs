//! What `validate` finds of the time stamps of a signer taken together and against its
//! certificate, all judged at the `genTime`s.

use crate::cades_validate::{NOW, oid, validate, with_field};
use crate::common;

use std::time::Duration;

use common::cms::{
    attribute, children, resigned_by, signer_infos, tlv, with_signer_infos, with_unsigned,
};
use common::token::{GEN_TIME, IMPRINT, Token};
use rades::cades::{self, Certificates, Content, Options};
use rades::validation::{Context, FindingKind, JudgedAt, SubIndication};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};
use sha2::Digest as _;

const SIGNATURE_TIME_STAMP: &str = "1.2.840.113549.1.9.16.2.14";
const CONTENT_TIME_STAMP: &str = "1.2.840.113549.1.9.16.2.20";
const SIGNATURE_VALUE: usize = 5;
/// The position of `accuracy` in the `TSTInfo` of `content.tsr`, one second.
const ACCURACY: usize = 5;
/// 2026-12-01T00:00:00Z, within the validity of `tsa`.
const DECEMBER: u64 = 1_796_083_200;
/// 2020-06-01T00:00:00Z, within the validity of `signer-expired`.
const IN_2020: u64 = 1_590_969_600;

/// The content of a token: what it stamps, when, and how precise it says it is.
struct Stamp {
    token: Token,
    signer: &'static str,
}

/// A token over `data` made `seconds` after `DECEMBER`.
fn stamp(data: &[u8], seconds: i64) -> Stamp {
    stamp_at(data, DECEMBER.checked_add_signed(seconds).unwrap())
}

fn stamp_at(data: &[u8], time: u64) -> Stamp {
    let mut token = Token::of("content", "tsa");
    let algorithm = children(&token.info[IMPRINT])[0].clone();
    let digest = tlv(0x04, &sha2::Sha256::digest(data));
    token.info[IMPRINT] = tlv(0x30, &[algorithm, digest].concat());
    let time = der::DateTime::from_unix_duration(Duration::from_secs(time)).unwrap();
    let text = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        time.year(),
        time.month(),
        time.day(),
        time.hour(),
        time.minutes(),
        time.seconds()
    );
    token.info[GEN_TIME] = tlv(0x18, text.as_bytes());
    Stamp {
        token,
        signer: "tsa",
    }
}

impl Stamp {
    fn accuracy(mut self, fields: &[u8]) -> Self {
        self.token.info[ACCURACY] = tlv(0x30, fields);
        self
    }

    fn ordering(mut self) -> Self {
        self.token.info.insert(ACCURACY + 1, tlv(0x01, &[0xff]));
        self
    }

    /// Makes another TSA of the test PKI sign it.
    fn by(mut self, signer: &'static str) -> Self {
        let tsa = Token::of("content", signer);
        self.token.certificate = tsa.certificate;
        self.token.key = tsa.key;
        self.signer = signer;
        self
    }

    fn sign(&self) -> Vec<u8> {
        self.token.sign()
    }
}

fn content() -> Vec<u8> {
    common::read("cades/content.txt")
}

/// A detached signature of `signer` claiming to sign at `claimed`, with `token` as its content
/// time stamp.
fn signed(signer: &str, claimed: u64, token: Option<&[u8]>) -> Vec<u8> {
    let chain = vec![common::certificate("intermediate")];
    let options = Options::default().certificates(Certificates::Chain(chain));
    let content = content();
    let pending = cades::sign(
        Content::Detached(&content),
        &common::certificate(signer),
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        SigningTime::from_unix_seconds(claimed).unwrap(),
        &options,
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1(signer, &pending.data_to_sign()[0]);
    let signature = pending.complete(&[value]).unwrap();
    let Some(token) = token else {
        return signature;
    };
    resigned_by(signer, &signature, |attributes| {
        attributes.push(attribute(&oid(CONTENT_TIME_STAMP), token));
    })
}

/// 2026-10-21T12:00:00Z, within the validity of `signer-rsa`.
const CLAIMED: u64 = 1_792_584_000;

fn signature_value(signature: &[u8]) -> Vec<u8> {
    children(&signer_infos(signature)[0])[SIGNATURE_VALUE][4..].to_vec()
}

/// `signature` with the token `stamp` makes of its value as signature time stamp.
fn time_stamped(signature: &[u8], stamp: impl FnOnce(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let token = stamp(&signature_value(signature));
    let attribute = attribute(&oid(SIGNATURE_TIME_STAMP), &token);
    let info = with_unsigned(&signer_infos(signature)[0], &attribute);
    with_signer_infos(signature, &[info])
}

/// A signature of `signer-rsa` with a content time stamp and a signature time stamp.
fn both(content_stamp: &Stamp, signature_stamp: impl FnOnce(&[u8]) -> Stamp) -> Vec<u8> {
    let signature = signed("signer-rsa", CLAIMED, Some(&content_stamp.sign()));
    time_stamped(&signature, |value| signature_stamp(value).sign())
}

/// The findings of the signature that are judged at a `genTime`.
fn at_gen_time(signature: &[u8]) -> Vec<(FindingKind, JudgedAt)> {
    let content = content();
    validate(signature, &Context::new(NOW).detached_content(&content))
        .findings()
        .iter()
        .filter(|f| matches!(f.judged_at(), JudgedAt::TimeStamp(_)))
        .map(|f| (f.kind().clone(), f.judged_at()))
        .collect()
}

fn after_december(seconds: u64) -> Duration {
    Duration::from_secs(DECEMBER + seconds)
}

fn out_of_order(content: u64, signature: u64) -> [(FindingKind, JudgedAt); 1] {
    let kind = FindingKind::TimestampOrderFailure {
        signature_gen_time: after_december(signature),
    };
    [(kind, JudgedAt::TimeStamp(after_december(content)))]
}

#[test]
fn a_content_time_stamp_later_than_a_signature_time_stamp_is_out_of_order() {
    let signature = both(&stamp(&content(), 60), |value| stamp(value, 0));
    assert_eq!(at_gen_time(&signature), out_of_order(60, 0));
    let kind = &out_of_order(60, 0)[0].0;
    assert_eq!(
        kind.sub_indication(),
        Some(SubIndication::TimestampOrderFailure)
    );
    assert_eq!(
        SubIndication::TimestampOrderFailure.to_string(),
        "TIMESTAMP_ORDER_FAILURE"
    );
    common::assert_golden("cades/bt-detached-rsa-sha256-timestamp-order.p7m", &signature);
}

#[test]
fn the_accuracies_of_both_tokens_are_allowed_for() {
    let order = |seconds| {
        let signature = both(&stamp(&content(), seconds), |value| stamp(value, 0));
        at_gen_time(&signature)
    };
    assert_eq!(order(2), []);
    assert_eq!(order(3), out_of_order(3, 0));

    // One second, 500 milliseconds and 600000 microseconds: 2.1 seconds, plus the other's 1.
    let precise = b"\x02\x01\x01\x80\x02\x01\xf4\x81\x03\x09\x27\xc0";
    let fine = |seconds| {
        let content = stamp(&content(), seconds).accuracy(precise);
        at_gen_time(&both(&content, |value| stamp(value, 0)))
    };
    assert_eq!(fine(3), []);
    assert_eq!(fine(4), out_of_order(4, 0));

    let exact = both(&stamp(&content(), 1).accuracy(b""), |value| {
        stamp(value, 0).accuracy(b"")
    });
    assert_eq!(at_gen_time(&exact), out_of_order(1, 0));
}

#[test]
fn one_tsa_that_orders_its_tokens_needs_no_accuracy_margin() {
    let ordered = both(&stamp(&content(), 1).ordering(), |value| {
        stamp(value, 0).ordering()
    });
    assert_eq!(at_gen_time(&ordered), out_of_order(1, 0));

    let one_only = both(&stamp(&content(), 1).ordering(), |value| stamp(value, 0));
    assert_eq!(at_gen_time(&one_only), []);

    let two_tsas = both(&stamp(&content(), 1).ordering().by("tsa-no-purpose"), |value| {
        stamp(value, 0).ordering()
    });
    assert_eq!(at_gen_time(&two_tsas), []);
}

#[test]
fn a_time_stamp_of_something_else_says_nothing_of_the_order_or_the_certificate() {
    let signature = both(&stamp(b"other", 60), |value| stamp(value, 0));
    assert_eq!(at_gen_time(&signature), []);
    let signature = both(&stamp(&content(), 60), |_| stamp(b"other", 0));
    assert_eq!(at_gen_time(&signature), []);
    let forged = both(&stamp(&content(), 60), |value| stamp(value, 0));
    let token = stamp(&signature_value(&forged), 0).sign();
    let forged_token = with_field(&token, SIGNATURE_VALUE, tlv(0x04, &[1; 384]));
    let signature = time_stamped(
        &signed("signer-rsa", CLAIMED, Some(&stamp(&content(), 60).sign())),
        |_| forged_token,
    );
    assert_eq!(at_gen_time(&signature), []);

    let other = stamp_at(b"other", DECEMBER).sign();
    let expired = signed("signer-expired", IN_2020, Some(&other));
    assert_eq!(at_gen_time(&expired), []);
    let premature = time_stamped(&signed("signer-not-yet-valid", CLAIMED, None), |_| other);
    assert_eq!(at_gen_time(&premature), []);
}

#[test]
fn a_certificate_expired_at_a_content_time_stamp_is_judged_at_its_gen_time() {
    let not_after = common::certificate("signer-expired").not_after();
    let judged = |time: Duration| {
        let token = stamp_at(&content(), time.as_secs()).sign();
        at_gen_time(&signed("signer-expired", IN_2020, Some(&token)))
    };
    assert_eq!(judged(not_after), []);
    let after = not_after + Duration::from_secs(1);
    let expired = FindingKind::ExpiredBeforeContentTimeStamp;
    assert_eq!(judged(after), [(expired.clone(), JudgedAt::TimeStamp(after))]);
    assert_eq!(expired.sub_indication(), None);

    let token = stamp(&content(), 0).sign();
    let signature = signed("signer-expired", IN_2020, Some(&token));
    common::assert_golden(
        "cades/bb-detached-rsa-sha256-expired-content-time-stamp.p7m",
        &signature,
    );
}

#[test]
fn a_certificate_not_yet_valid_at_a_signature_time_stamp_is_judged_at_its_gen_time() {
    let not_before = common::certificate("signer-not-yet-valid").not_before();
    let signature = signed("signer-not-yet-valid", CLAIMED, None);
    let judged = |time: Duration| {
        let stamped = time_stamped(&signature, |value| stamp_at(value, time.as_secs()).sign());
        at_gen_time(&stamped)
    };
    assert_eq!(judged(not_before), []);
    let before = not_before.checked_sub(Duration::from_secs(1)).unwrap();
    let premature = FindingKind::NotYetValidAtSignatureTimeStamp;
    assert_eq!(
        judged(before),
        [(premature.clone(), JudgedAt::TimeStamp(before))]
    );
    assert_eq!(premature.sub_indication(), None);

    let stamped = time_stamped(&signature, |value| stamp(value, 0).sign());
    common::assert_golden("cades/bt-detached-rsa-sha256-not-yet-valid.p7m", &stamped);
}
