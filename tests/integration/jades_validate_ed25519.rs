//! What `Jws::validate` finds of an Ed25519 signature and of a key of small order.

use crate::common;
use crate::jades_validate::{
    NOW, TIME, b64url, certificate_members, findings, kinds, validate,
};

use rades::jades::{self, Jws, Options, Payload, Serialization};
use rades::validation::{Context, FindingKind, JudgedAt, ReadAlgorithm, SignedObject};
use rades::{SignatureAlgorithm, SigningTime};

fn signed(serialization: Serialization) -> Vec<u8> {
    let pending = jades::sign(
        Payload::Attached(b"hello"),
        serialization,
        &common::certificate("signer-ed25519"),
        SignatureAlgorithm::Ed25519,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        &Options::default(),
    )
    .unwrap();
    let value = common::sign_ed25519("signer-ed25519", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

#[test]
fn a_correct_ed25519_signature_only_lacks_its_chain() {
    for serialization in [
        Serialization::Compact,
        Serialization::Flattened,
        Serialization::General,
    ] {
        let jws = signed(serialization);
        let report = validate(&jws, &Context::new(NOW));
        assert_eq!(kinds(&report), [], "{serialization:?}");
        assert_eq!(report.summary().algorithm(), &ReadAlgorithm::Ed25519);

        let tampered = common::replace(&jws, b64url(b"hello").as_bytes(), b"amVsbG8");
        let object = SignedObject::SigningInput;
        assert_eq!(
            findings(&tampered),
            [
                FindingKind::HashFailure { object },
                FindingKind::SigCryptoFailure
            ],
            "{serialization:?}"
        );
    }
}

#[test]
fn an_ed25519_key_of_small_order_is_weak_though_its_value_verifies() {
    let members = certificate_members("signer-ed25519-weak");
    let header = format!(r#"{{"alg":"EdDSA","iat":{TIME},{members}}}"#);
    // R the neutral element and S zero: with such a key, this verifies over any bytes.
    let mut value = [0; 64];
    value[0] = 1;
    let jws = format!(
        r#"{{"payload":"{}","protected":"{}","signature":"{}"}}"#,
        b64url(b"hello"),
        b64url(header.as_bytes()),
        b64url(&value)
    )
    .into_bytes();
    common::assert_golden("jades/flattened-ed25519-weak-key.json", &jws);

    let jws = Jws::open(&jws).unwrap();
    let report = jws.validate(&Context::new(NOW));
    let report = &report.signatures()[0];
    assert_eq!(kinds(report), [FindingKind::WeakKey]);
    let weak = report
        .findings()
        .iter()
        .find(|finding| *finding.kind() == FindingKind::WeakKey)
        .unwrap();
    assert_eq!(weak.kind().sub_indication(), None);
    assert_eq!(weak.judged_at(), JudgedAt::Now(NOW));
}
