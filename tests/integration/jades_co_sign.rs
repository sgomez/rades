//! `Jws::co_sign` (O-04): a second signature over the same payload, in general JSON, every byte
//! of the earlier ones kept.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rades::jades::{self, Defect, Jws, Mechanism, Options, Payload, Reference, Serialization};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

const PAYLOAD: &[u8] = b"Hello, JAdES!\n";
const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ES256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);

fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(TIME).unwrap()
}

fn first(payload: Payload<'_>, serialization: Serialization, options: &Options) -> Vec<u8> {
    let pending = jades::sign(
        payload,
        serialization,
        &common::certificate("signer-rsa"),
        RS256,
        time(),
        options,
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

/// The co-signature's signing input, and the JWS it completes.
fn co_signed(jws: &[u8], content: &[&[u8]], options: &Options) -> (Vec<u8>, Vec<u8>) {
    let pending = Jws::open(jws)
        .unwrap()
        .co_sign(
            content,
            &common::certificate("signer-ecdsa"),
            ES256,
            time(),
            options,
        )
        .unwrap();
    let data = pending.data_to_sign()[0].clone();
    let value = common::sign_ecdsa("signer-ecdsa", &data);
    (data.bytes().to_vec(), pending.complete(&[value]).unwrap())
}

/// The `protected` and `signature` strings of the last signature of a general JWS.
fn last_entry(jws: &[u8]) -> (String, String) {
    let opened = Jws::open(jws).unwrap();
    let last = opened.signatures().last().unwrap();
    (
        b64url(last.protected_header()),
        b64url(last.signature_value()),
    )
}

#[test]
fn a_compact_jws_becomes_general_with_its_parts_kept() {
    let jws = first(
        Payload::Attached(PAYLOAD),
        Serialization::Compact,
        &Options::default(),
    );
    let text = String::from_utf8(jws.clone()).unwrap();
    let [protected, payload, signature] = text.split('.').collect::<Vec<_>>()[..] else {
        panic!("not compact");
    };
    let (input, co_signed) = co_signed(&jws, &[], &Options::default());
    let (new_protected, new_signature) = last_entry(&co_signed);
    assert_eq!(
        String::from_utf8(co_signed.clone()).unwrap(),
        format!(
            r#"{{"payload":"{payload}","signatures":[{{"protected":"{protected}","signature":"{signature}"}},{{"protected":"{new_protected}","signature":"{new_signature}"}}]}}"#
        )
    );
    assert_eq!(input, format!("{new_protected}.{payload}").into_bytes());
    let opened = Jws::open(&co_signed).unwrap();
    assert_eq!(opened.serialization(), Serialization::General);
    assert_eq!(opened.payload(), Some(PAYLOAD));
    assert_eq!(opened.signatures()[1].alg(), Some("ES256"));
    assert!(opened.signatures().iter().all(|s| s.defects().is_empty()));
}

#[test]
fn a_flattened_jws_becomes_general_with_its_members_as_found() {
    let jws = first(
        Payload::Attached(PAYLOAD),
        Serialization::Flattened,
        &Options::default(),
    );
    let text = String::from_utf8(jws).unwrap();
    let body = text
        .strip_prefix(r#"{"payload":"#)
        .unwrap()
        .strip_suffix('}')
        .unwrap();
    let (payload, signature) = body.split_once(r#","protected":"#).unwrap();
    let (protected, signature) = signature.split_once(r#","signature":"#).unwrap();
    let foreign = format!(
        "{{ \"x-note\" : {{ \"a\" : [1, 2] }},\n  \"signature\" :{signature}, \"payload\": {payload},\r\n\"header\" : {{\"x-\\u0041\":true}} , \"protected\":{protected} }}"
    );
    let (_, co_signed) = co_signed(foreign.as_bytes(), &[], &Options::default());
    let (new_protected, new_signature) = last_entry(&co_signed);
    assert_eq!(
        String::from_utf8(co_signed.clone()).unwrap(),
        format!(
            "{{\"payload\": {payload},\"signatures\":[{{\"signature\" :{signature},\"header\" : {{\"x-\\u0041\":true}},\"protected\":{protected}}},{{\"protected\":\"{new_protected}\",\"signature\":\"{new_signature}\"}}],\"x-note\" : {{ \"a\" : [1, 2] }}}}"
        )
    );
    let opened = Jws::open(&co_signed).unwrap();
    assert_eq!(opened.signatures().len(), 2);
    assert_eq!(
        opened.signatures()[0].unprotected_header(),
        Some(&br#"{"x-\u0041":true}"#[..])
    );
}

#[test]
fn a_general_jws_gains_a_last_signature_and_keeps_every_byte() {
    let jws = first(
        Payload::Attached(PAYLOAD),
        Serialization::General,
        &Options::default(),
    );
    let text = String::from_utf8(jws).unwrap();
    let foreign = text.replacen("}]}", "} ] ,\"x-top\":null}\n", 1);
    let (_, once) = co_signed(foreign.as_bytes(), &[], &Options::default());
    let (_, twice) = co_signed(&once, &[], &Options::default());
    let (new_protected, new_signature) = last_entry(&twice);
    let added = format!(r#",{{"protected":"{new_protected}","signature":"{new_signature}"}}"#);
    let at = foreign.find(" ] ,").unwrap() + 1;
    let once = String::from_utf8(once).unwrap();
    assert_eq!(once, format!("{}{added}{}", &foreign[..at], &foreign[at..]));
    let at = once.rfind("] ,").unwrap();
    assert_eq!(
        String::from_utf8(twice.clone()).unwrap(),
        format!("{}{added}{}", &once[..at], &once[at..])
    );
    assert_eq!(Jws::open(&twice).unwrap().signatures().len(), 3);
}

#[test]
fn a_detached_payload_is_given_again_and_left_out() {
    for serialization in [Serialization::Compact, Serialization::Flattened] {
        let jws = first(
            Payload::Detached(PAYLOAD),
            serialization,
            &Options::default(),
        );
        let (input, co_signed) = co_signed(&jws, &[PAYLOAD], &Options::default());
        let (new_protected, _) = last_entry(&co_signed);
        assert_eq!(
            input,
            format!("{new_protected}.{}", b64url(PAYLOAD)).into_bytes()
        );
        let opened = Jws::open(&co_signed).unwrap();
        assert_eq!(opened.payload(), None);
        assert!(!String::from_utf8(co_signed).unwrap().contains("payload"));
    }
}

#[test]
fn the_content_given_must_be_as_many_documents_as_the_jws_signs() {
    let attached = first(
        Payload::Attached(PAYLOAD),
        Serialization::General,
        &Options::default(),
    );
    let detached = first(
        Payload::Detached(PAYLOAD),
        Serialization::General,
        &Options::default(),
    );
    let references = [Reference::new("a.txt", PAYLOAD), Reference::new("b", b"b")];
    let sig_d = first(
        Payload::References {
            mechanism: Mechanism::ObjectIdByUri,
            references: &references,
        },
        Serialization::General,
        &Options::default(),
    );
    for (jws, content, expected) in [
        (&attached, &[PAYLOAD][..], 0),
        (&detached, &[][..], 1),
        (&detached, &[PAYLOAD, PAYLOAD][..], 1),
        (&sig_d, &[PAYLOAD][..], 2),
    ] {
        let error = Jws::open(jws)
            .unwrap()
            .co_sign(
                content,
                &common::certificate("signer-ecdsa"),
                ES256,
                time(),
                &Options::default(),
            )
            .unwrap_err();
        assert_eq!(
            error,
            Error::DetachedContentCount {
                expected,
                actual: content.len()
            }
        );
    }
}

#[test]
fn the_co_signature_reuses_an_unencoded_payload() {
    let unencoded = Options::default().unencoded_payload();
    for payload in [Payload::Attached(PAYLOAD), Payload::Detached(PAYLOAD)] {
        let jws = first(payload, Serialization::Flattened, &unencoded);
        let content: &[&[u8]] = match payload {
            Payload::Detached(bytes) => &[bytes],
            _ => &[],
        };
        let (input, co_signed) = co_signed(&jws, content, &Options::default());
        let (new_protected, _) = last_entry(&co_signed);
        assert_eq!(input, [new_protected.as_bytes(), b".", PAYLOAD].concat());
        let opened = Jws::open(&co_signed).unwrap();
        let last = opened.signatures().last().unwrap();
        assert_eq!(last.header_member("b64"), Some(&b"false"[..]));
        assert_eq!(last.header_member("crit"), Some(&br#"["b64"]"#[..]));
    }
}

#[test]
fn an_unencoded_co_signature_of_an_encoded_payload_is_refused() {
    let jws = first(
        Payload::Attached(PAYLOAD),
        Serialization::General,
        &Options::default(),
    );
    let error = Jws::open(&jws)
        .unwrap()
        .co_sign(
            &[],
            &common::certificate("signer-ecdsa"),
            ES256,
            time(),
            &Options::default().unencoded_payload(),
        )
        .unwrap_err();
    assert_eq!(error, Error::UnencodedPayloadMismatch);
}

fn sig_d_jws(mechanism: Mechanism, options: &Options) -> Vec<u8> {
    let references = [
        Reference::new("first.txt", PAYLOAD),
        Reference::new("second.bin", b"\x00\xff"),
    ];
    first(
        Payload::References {
            mechanism,
            references: &references,
        },
        Serialization::Flattened,
        options,
    )
}

#[test]
fn a_sig_d_co_signature_copies_the_mechanism_and_uris() {
    for unencoded in [false, true] {
        for mechanism in [Mechanism::ObjectIdByUri, Mechanism::ObjectIdByUriHash] {
            let options = if unencoded {
                Options::default().unencoded_payload()
            } else {
                Options::default()
            };
            let jws = sig_d_jws(mechanism, &options);
            let content: [&[u8]; 2] = [PAYLOAD, b"\x00\xff"];
            let (input, co_signed) = co_signed(&jws, &content, &Options::default());
            let opened = Jws::open(&co_signed).unwrap();
            let [earlier, last] = opened.signatures() else {
                panic!("not two signatures");
            };
            assert_eq!(last.sig_d(), earlier.sig_d(), "{mechanism:?}");
            assert_eq!(last.header_member("b64").is_some(), unencoded);
            let (new_protected, _) = last_entry(&co_signed);
            let signed: Vec<u8> = match (mechanism, unencoded) {
                (Mechanism::ObjectIdByUriHash, _) => Vec::new(),
                (_, false) => format!("{}{}", b64url(content[0]), b64url(content[1])).into_bytes(),
                (_, true) => content.concat(),
            };
            assert_eq!(input, [new_protected.as_bytes(), b".", &signed].concat());
        }
    }
}

#[test]
fn documents_that_do_not_match_their_hashes_are_refused_before_signing() {
    for unencoded in [false, true] {
        let options = if unencoded {
            Options::default().unencoded_payload()
        } else {
            Options::default()
        };
        let jws = Jws::open(&sig_d_jws(Mechanism::ObjectIdByUriHash, &options)).unwrap();
        let error = jws
            .co_sign(
                &[PAYLOAD, b"\x00\xfe"],
                &common::certificate("signer-ecdsa"),
                ES256,
                time(),
                &Options::default(),
            )
            .unwrap_err();
        assert_eq!(error, Error::SigDHashMismatch { index: 1 });
    }
}

#[test]
fn sha384_and_sha512_hashes_are_checked_too() {
    for (digest, name) in [
        (DigestAlgorithm::Sha384, "S384"),
        (DigestAlgorithm::Sha512, "S512"),
    ] {
        let references = [
            Reference::new("first.txt", PAYLOAD),
            Reference::new("second.bin", b"\x00\xff"),
        ];
        let pending = jades::sign(
            Payload::References {
                mechanism: Mechanism::ObjectIdByUriHash,
                references: &references,
            },
            Serialization::Flattened,
            &common::certificate("signer-rsa"),
            SignatureAlgorithm::RsaPkcs1v15(digest),
            time(),
            &Options::default(),
        )
        .unwrap();
        let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
        let jws = pending.complete(&[value]).unwrap();
        let opened = Jws::open(&jws).unwrap();
        assert_eq!(opened.signatures()[0].sig_d().unwrap().hash_method(), Some(name));
        let error = co_sign_error(&jws, &[PAYLOAD, b"\x00\xfe"]);
        assert_eq!(error, Error::SigDHashMismatch { index: 1 }, "{name}");
        co_signed(&jws, &[PAYLOAD, b"\x00\xff"], &Options::default());
    }
}

/// A flattened JWS with this protected header, its signature value a placeholder.
fn with_header(header: &str) -> Vec<u8> {
    format!(
        r#"{{"protected":"{}","signature":"AAAA"}}"#,
        b64url(header.as_bytes())
    )
    .into_bytes()
}

fn co_sign_error(jws: &[u8], content: &[&[u8]]) -> Error {
    Jws::open(jws)
        .unwrap()
        .co_sign(
            content,
            &common::certificate("signer-ecdsa"),
            ES256,
            time(),
            &Options::default(),
        )
        .unwrap_err()
}

#[test]
fn a_signature_with_a_defect_is_not_co_signed() {
    let general = first(
        Payload::Attached(PAYLOAD),
        Serialization::General,
        &Options::default(),
    );
    let defective = r#"{"protected":"eyJhbGciOiJSUzI1NiJ9","signature":"AAAA"}"#;
    let jws = String::from_utf8(general)
        .unwrap()
        .replacen("}]}", &format!("}},{defective}]}}"), 1);
    assert_eq!(
        co_sign_error(jws.as_bytes(), &[]),
        Error::DefectiveSignature {
            signature: 1,
            defect: Defect::NoSigningTime,
        }
    );
}

#[test]
fn an_http_headers_sig_d_is_not_co_signed() {
    let jws = with_header(
        r#"{"alg":"RS256","iat":1792584000,"x5t#S256":"AAAA","crit":["sigD"],"sigD":{"mId":"http://uri.etsi.org/19182/HttpHeaders","pars":["(request-target)"]}}"#,
    );
    assert_eq!(
        co_sign_error(&jws, &[b"x"]),
        Error::HttpHeadersSigD { signature: 0 }
    );
}

#[test]
fn a_sig_d_rades_does_not_read_is_not_co_signed() {
    let jws = with_header(
        r#"{"alg":"RS256","iat":1792584000,"x5t#S256":"AAAA","crit":["sigD"],"sigD":{"mId":"http://uri.etsi.org/19182/ObjectIdByURIHash","pars":["a"],"hashM":"S1","hashV":["AAAA"]}}"#,
    );
    assert_eq!(co_sign_error(&jws, &[b"x"]), Error::UnreadableSigD);
    let jws = with_header(
        r#"{"alg":"RS256","iat":1792584000,"x5t#S256":"AAAA","crit":["sigD"],"sigD":{"mId":"urn:other","pars":["a"]}}"#,
    );
    assert_eq!(co_sign_error(&jws, &[b"x"]), Error::UnreadableSigD);
}

#[test]
fn the_co_signature_takes_the_header_options() {
    let jws = first(
        Payload::Attached(PAYLOAD),
        Serialization::Compact,
        &Options::default(),
    );
    let options = Options::default()
        .key_identifier()
        .x5t_o(DigestAlgorithm::Sha512)
        .content_type("text/plain");
    let (_, co_signed) = co_signed(&jws, &[], &options);
    let opened = Jws::open(&co_signed).unwrap();
    let [earlier, last] = opened.signatures() else {
        panic!("not two signatures");
    };
    assert_eq!(earlier.kid(), None);
    assert!(last.kid().is_some());
    assert_eq!(last.x5t_o().unwrap().digest_method(), "sha-512");
    assert_eq!(last.content_type(), Some("text/plain"));
    let sig_d = Jws::open(&sig_d_jws(Mechanism::ObjectIdByUri, &Options::default())).unwrap();
    let error = sig_d
        .co_sign(
            &[PAYLOAD, b"\x00\xff"],
            &common::certificate("signer-ecdsa"),
            ES256,
            time(),
            &Options::default().content_type("text/plain"),
        )
        .unwrap_err();
    assert_eq!(error, Error::ContentTypeWithSigD);
}
