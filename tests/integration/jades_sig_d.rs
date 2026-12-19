//! `jades::sign` over several documents with `sigD`, by `ObjectIdByURI` and by
//! `ObjectIdByURIHash`, read back through `Jws::open`.

use crate::common;

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use rades::jades::{self, Jws, Mechanism, Options, Payload, Reference, Serialization};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};
use sha2::Digest as _;

const FIRST: &[u8] = b"Hello, JAdES!\n";
const SECOND: &[u8] = b"Second \xe9 document\n";
const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const SERIALIZATIONS: [Serialization; 3] = [
    Serialization::Compact,
    Serialization::Flattened,
    Serialization::General,
];
const BY_URI: &str = "http://uri.etsi.org/19182/ObjectIdByURI";
const BY_HASH: &str = "http://uri.etsi.org/19182/ObjectIdByURIHash";

fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn references() -> [Reference<'static>; 2] {
    [
        Reference::new("first.txt", FIRST),
        Reference::new("dir/second \"quoted\".bin", SECOND),
    ]
}

fn signed(
    mechanism: Mechanism,
    serialization: Serialization,
    options: &Options,
) -> (Vec<u8>, Vec<u8>) {
    let references = references();
    let pending = jades::sign(
        Payload::References {
            mechanism,
            references: &references,
        },
        serialization,
        &common::certificate("signer-rsa"),
        RS256,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        options,
    )
    .unwrap();
    let data = pending.data_to_sign()[0].clone();
    let value = common::sign_rsa_pkcs1("signer-rsa", &data);
    (data.bytes().to_vec(), pending.complete(&[value]).unwrap())
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    sha2::Sha256::digest(bytes).to_vec()
}

#[test]
fn object_id_by_uri_signs_the_documents_encoded_one_after_another() {
    for serialization in SERIALIZATIONS {
        let (input, jws) = signed(Mechanism::ObjectIdByUri, serialization, &Options::default());
        let jws = Jws::open(&jws).unwrap();
        assert_eq!(jws.payload(), None, "{serialization:?}");
        let signature = &jws.signatures()[0];
        let protected = b64url(signature.protected_header());
        assert_eq!(
            input,
            format!("{protected}.{}{}", b64url(FIRST), b64url(SECOND)).into_bytes()
        );
        assert_eq!(signature.header_member("crit"), Some(&br#"["sigD"]"#[..]));
        assert_eq!(
            signature.header_member("sigD"),
            Some(
                format!(r#"{{"mId":"{BY_URI}","pars":["first.txt","dir/second \"quoted\".bin"]}}"#)
                    .as_bytes()
            )
        );
        assert_eq!(signature.defects(), []);
        let sig_d = signature.sig_d().unwrap();
        assert_eq!(sig_d.mechanism(), Mechanism::ObjectIdByUri);
        assert_eq!(
            sig_d.uris(),
            ["first.txt", "dir/second \"quoted\".bin"].map(String::from)
        );
        assert_eq!(sig_d.hash_method(), None);
        assert_eq!(sig_d.hash_values(), [] as [Vec<u8>; 0]);
    }
}

#[test]
fn object_id_by_uri_hash_signs_an_empty_payload_and_names_each_hash() {
    for serialization in SERIALIZATIONS {
        let (input, jws) = signed(
            Mechanism::ObjectIdByUriHash,
            serialization,
            &Options::default(),
        );
        let jws = Jws::open(&jws).unwrap();
        assert_eq!(jws.payload(), None, "{serialization:?}");
        let signature = &jws.signatures()[0];
        let protected = b64url(signature.protected_header());
        assert_eq!(input, format!("{protected}.").into_bytes());
        let hashes = [
            sha256(b64url(FIRST).as_bytes()),
            sha256(b64url(SECOND).as_bytes()),
        ];
        assert_eq!(
            signature.header_member("sigD"),
            Some(
                format!(
                    r#"{{"mId":"{BY_HASH}","pars":["first.txt","dir/second \"quoted\".bin"],"hashM":"S256","hashV":["{}","{}"]}}"#,
                    b64url(&hashes[0]),
                    b64url(&hashes[1])
                )
                .as_bytes()
            )
        );
        let sig_d = signature.sig_d().unwrap();
        assert_eq!(sig_d.mechanism(), Mechanism::ObjectIdByUriHash);
        assert_eq!(sig_d.hash_method(), Some("S256"));
        assert_eq!(sig_d.hash_values(), hashes);
    }
}

#[test]
fn an_unencoded_payload_is_signed_and_hashed_as_the_documents_bytes() {
    let options = Options::default().unencoded_payload();
    let (input, jws) = signed(Mechanism::ObjectIdByUri, Serialization::General, &options);
    let jws = Jws::open(&jws).unwrap();
    let signature = &jws.signatures()[0];
    let protected = b64url(signature.protected_header());
    assert_eq!(input, [protected.as_bytes(), b".", FIRST, SECOND].concat());
    assert_eq!(
        signature.header_member("crit"),
        Some(&br#"["b64","sigD"]"#[..])
    );
    let (_, jws) = signed(
        Mechanism::ObjectIdByUriHash,
        Serialization::Flattened,
        &options,
    );
    let sig_d = Jws::open(&jws).unwrap().signatures()[0].sig_d().unwrap();
    assert_eq!(sig_d.hash_values(), [sha256(FIRST), sha256(SECOND)]);
}

#[test]
fn ed25519_hashes_the_documents_with_sha512() {
    let references = references();
    let pending = jades::sign(
        Payload::References {
            mechanism: Mechanism::ObjectIdByUriHash,
            references: &references,
        },
        Serialization::Flattened,
        &common::certificate("signer-ed25519"),
        SignatureAlgorithm::Ed25519,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        &Options::default(),
    )
    .unwrap();
    let value = common::sign_ed25519("signer-ed25519", &pending.data_to_sign()[0]);
    let jws = Jws::open(&pending.complete(&[value]).unwrap()).unwrap();
    let sig_d = jws.signatures()[0].sig_d().unwrap();
    assert_eq!(sig_d.hash_method(), Some("S512"));
    assert_eq!(
        sig_d.hash_values()[0],
        sha2::Sha512::digest(b64url(FIRST).as_bytes()).to_vec()
    );
}

#[test]
fn a_sig_d_without_references_is_refused() {
    let error = jades::sign(
        Payload::References {
            mechanism: Mechanism::ObjectIdByUri,
            references: &[],
        },
        Serialization::General,
        &common::certificate("signer-rsa"),
        RS256,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        &Options::default(),
    );
    assert!(matches!(error, Err(Error::SigDWithoutReferences)));
}

fn open_with_sig_d(sig_d: &str) -> Jws {
    let header = format!(r#"{{"alg":"RS256","crit":["sigD"],"sigD":{sig_d}}}"#);
    let jws = format!(
        r#"{{"protected":"{}","signature":"AAAA"}}"#,
        b64url(header.as_bytes())
    );
    Jws::open(jws.as_bytes()).unwrap()
}

#[test]
fn hash_v_is_read_in_either_base64_alphabet() {
    let digest: Vec<u8> = (0xf8..=0xff).collect();
    let standard = Base64::encode_string(&digest);
    let url = b64url(&digest);
    assert_ne!(standard, url);
    for text in [&standard, &url] {
        let jws = open_with_sig_d(&format!(
            r#"{{"mId":"{BY_HASH}","pars":["a"],"hashM":"S256","hashV":["{text}"]}}"#
        ));
        let sig_d = jws.signatures()[0].sig_d().unwrap();
        assert_eq!(sig_d.hash_values(), std::slice::from_ref(&digest), "{text}");
    }
}

#[test]
fn hash_v_that_is_not_strict_base64_is_not_typed() {
    for text in ["AB", "AB=", "A", "a b", "AQ==x", ""] {
        let jws = open_with_sig_d(&format!(
            r#"{{"mId":"{BY_HASH}","pars":["a"],"hashM":"S256","hashV":["{text}"]}}"#
        ));
        let signature = &jws.signatures()[0];
        assert!(signature.sig_d().is_none(), "{text:?}");
        assert!(signature.header_member("sigD").is_some());
    }
}

#[test]
fn a_sig_d_that_is_not_typed_stays_raw() {
    for sig_d in [
        r#"{"mId":"http://uri.etsi.org/19182/HttpHeaders","pars":["(request-target)"]}"#,
        r#"{"mId":"urn:other","pars":["a"]}"#,
        r#"{"mId":"http://uri.etsi.org/19182/ObjectIdByURI"}"#,
        r#"{"mId":"http://uri.etsi.org/19182/ObjectIdByURI","pars":[1]}"#,
        r#"{"mId":"http://uri.etsi.org/19182/ObjectIdByURIHash","pars":["a","b"],"hashM":"S256","hashV":["AQID"]}"#,
        r#"{"mId":"http://uri.etsi.org/19182/ObjectIdByURIHash","pars":["a"],"hashV":["AQID"]}"#,
        "[]",
    ] {
        let jws = open_with_sig_d(sig_d);
        let signature = &jws.signatures()[0];
        assert!(signature.sig_d().is_none(), "{sig_d}");
        assert_eq!(signature.header_member("sigD"), Some(sig_d.as_bytes()));
    }
}

#[test]
fn content_types_are_read_when_present() {
    let jws = open_with_sig_d(&format!(
        r#"{{"mId":"{BY_URI}","pars":["a","b"],"ctys":["text/plain","octet-stream"]}}"#
    ));
    let sig_d = jws.signatures()[0].sig_d().unwrap();
    assert_eq!(
        sig_d.content_types(),
        ["text/plain", "octet-stream"].map(String::from)
    );
}
