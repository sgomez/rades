//! `jades::sign` over a detached payload and with `b64:false` (RFC 7797), read back through
//! `Jws::open`.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rades::jades::{self, Jws, Options, Payload, Serialization};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

const PAYLOAD: &[u8] = b"Hello, JAdES!\n";
const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const SERIALIZATIONS: [Serialization; 3] = [
    Serialization::Compact,
    Serialization::Flattened,
    Serialization::General,
];

fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn pending(
    payload: Payload<'_>,
    serialization: Serialization,
    options: &Options,
) -> Result<jades::PendingSignature, Error> {
    jades::sign(
        payload,
        serialization,
        &common::certificate("signer-rsa"),
        RS256,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        options,
    )
}

/// The signing input and the JWS, signed with the RSA test key.
fn signed(
    payload: Payload<'_>,
    serialization: Serialization,
    options: &Options,
) -> (Vec<u8>, Vec<u8>) {
    let pending = pending(payload, serialization, options).unwrap();
    let data = pending.data_to_sign()[0].clone();
    let value = common::sign_rsa_pkcs1("signer-rsa", &data);
    (data.bytes().to_vec(), pending.complete(&[value]).unwrap())
}

fn unencoded() -> Options {
    Options::default().unencoded_payload()
}

#[test]
fn a_detached_payload_is_signed_but_not_carried() {
    for serialization in SERIALIZATIONS {
        let (input, jws) = signed(
            Payload::Detached(PAYLOAD),
            serialization,
            &Options::default(),
        );
        let text = String::from_utf8(jws.clone()).unwrap();
        assert!(!text.contains(&b64url(PAYLOAD)), "{serialization:?}");
        assert!(!text.contains("\"payload\""), "{serialization:?}");
        let input = String::from_utf8(input).unwrap();
        assert!(input.ends_with(&format!(".{}", b64url(PAYLOAD))));
        let jws = Jws::open(&jws).unwrap();
        assert_eq!(jws.payload(), None);
        assert_eq!(jws.serialization(), serialization);
        assert_eq!(jws.signatures().len(), 1);
        assert_eq!(jws.signatures()[0].header_member("crit"), None);
    }
}

#[test]
fn a_compact_detached_payload_leaves_its_part_empty() {
    let (_, jws) = signed(
        Payload::Detached(PAYLOAD),
        Serialization::Compact,
        &Options::default(),
    );
    assert_eq!(String::from_utf8(jws).unwrap().split('.').nth(1), Some(""));
}

#[test]
fn an_unencoded_attached_payload_is_signed_as_its_bytes() {
    let payload = "Hello \"JAdES\" \u{e9}\n".as_bytes();
    for serialization in SERIALIZATIONS {
        let (input, jws) = signed(Payload::Attached(payload), serialization, &unencoded());
        let jws = Jws::open(&jws).unwrap();
        let signature = &jws.signatures()[0];
        let protected = b64url(signature.protected_header());
        assert_eq!(input, [protected.as_bytes(), b".", payload].concat());
        assert_eq!(jws.payload(), Some(payload));
        assert_eq!(signature.header_member("b64"), Some(&b"false"[..]));
        assert_eq!(signature.header_member("crit"), Some(&br#"["b64"]"#[..]));
    }
}

#[test]
fn an_unencoded_compact_payload_is_written_as_it_is() {
    let (_, jws) = signed(
        Payload::Attached(PAYLOAD),
        Serialization::Compact,
        &unencoded(),
    );
    let text = String::from_utf8(jws).unwrap();
    assert_eq!(text.split('.').nth(1), Some("Hello, JAdES!\n"));
}

#[test]
fn an_unencoded_detached_payload_is_signed_but_not_carried() {
    for serialization in SERIALIZATIONS {
        let (input, jws) = signed(Payload::Detached(PAYLOAD), serialization, &unencoded());
        assert!(input.ends_with(&[b".", PAYLOAD].concat()));
        let text = String::from_utf8(jws.clone()).unwrap();
        assert!(!text.contains("JAdES!"), "{serialization:?}");
        let jws = Jws::open(&jws).unwrap();
        assert_eq!(jws.payload(), None);
        let signature = &jws.signatures()[0];
        assert_eq!(signature.header_member("b64"), Some(&b"false"[..]));
        assert_eq!(signature.header_member("crit"), Some(&br#"["b64"]"#[..]));
    }
}

#[test]
fn a_period_in_an_unencoded_compact_payload_is_refused() {
    let error = pending(
        Payload::Attached(b"a.b"),
        Serialization::Compact,
        &unencoded(),
    );
    assert!(matches!(error, Err(Error::UnencodedPayloadWithPeriod)));
}

#[test]
fn a_period_is_fine_where_the_payload_is_not_in_the_compact_form() {
    for (payload, serialization) in [
        (Payload::Attached(b"a.b"), Serialization::Flattened),
        (Payload::Attached(b"a.b"), Serialization::General),
        (Payload::Detached(b"a.b"), Serialization::Compact),
    ] {
        pending(payload, serialization, &unencoded()).unwrap();
    }
}

#[test]
fn bytes_that_are_not_utf8_in_an_unencoded_attached_payload_are_refused() {
    for serialization in SERIALIZATIONS {
        let error = pending(
            Payload::Attached(&[0xff, 0xfe]),
            serialization,
            &unencoded(),
        );
        assert!(
            matches!(error, Err(Error::UnencodedPayloadNotUtf8)),
            "{serialization:?}"
        );
    }
}

#[test]
fn bytes_that_are_not_utf8_are_fine_encoded_or_detached() {
    pending(
        Payload::Attached(&[0xff, 0xfe]),
        Serialization::Compact,
        &Options::default(),
    )
    .unwrap();
    pending(
        Payload::Detached(&[0xff, 0xfe]),
        Serialization::General,
        &unencoded(),
    )
    .unwrap();
}
