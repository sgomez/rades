//! `jades::Jws::open` over JWS built by hand: escapes, non-ASCII, numbers, whitespace, the
//! typed facts, `etsiU` components and the forms of each serialization.

use crate::common;

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use rades::jades::{ClaimedTime, Encoding, Jws, Serialization};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// A compact JWS of the protected header `header` over `payload`.
fn compact(header: &str, payload: &[u8]) -> Vec<u8> {
    format!(
        "{}.{}.{}",
        b64url(header.as_bytes()),
        b64url(payload),
        b64url(b"value")
    )
    .into_bytes()
}

/// A flattened JWS of the protected header `header` and the unprotected `unprotected`.
fn flattened(header: &str, unprotected: &str) -> Vec<u8> {
    format!(
        r#"{{"payload":"{}","protected":"{}","header":{unprotected},"signature":"{}"}}"#,
        b64url(b"data"),
        b64url(header.as_bytes()),
        b64url(b"value")
    )
    .into_bytes()
}

fn time(seconds: u64) -> SigningTime {
    SigningTime::from_unix_seconds(seconds).unwrap()
}

#[test]
fn escapes_decode_and_the_member_stays_as_written() {
    let kid = r#""a\"b\\c\/d\u00e9\ud83d\ude00\n\t\b\f\r\u0001""#;
    let jws = Jws::open(&compact(&format!(r#"{{"alg":"RS256","kid":{kid}}}"#), b"x")).unwrap();
    let signature = &jws.signatures()[0];
    assert_eq!(
        signature.kid(),
        Some("a\"b\\c/d\u{e9}\u{1f600}\n\t\u{8}\u{c}\r\u{1}")
    );
    assert_eq!(signature.header_member("kid"), Some(kid.as_bytes()));
}

#[test]
fn non_ascii_reads_as_written() {
    let header = r#"{"alg":"ES256","cty":"texto/ñandú","kid":"日本"}"#;
    let jws = Jws::open(&compact(header, "€".as_bytes())).unwrap();
    let signature = &jws.signatures()[0];
    assert_eq!(signature.content_type(), Some("texto/ñandú"));
    assert_eq!(signature.kid(), Some("日本"));
    assert_eq!(signature.protected_header(), header.as_bytes());
    assert_eq!(jws.payload(), Some("€".as_bytes()));
}

#[test]
fn numbers_read_in_every_position() {
    let header =
        r#"{"alg":"RS256","iat":1792584000,"n":[0,-0,1.5,-2.25e+3,4E-2,1e9],"o":{"a":-7}}"#;
    let component = r#"{"x":[1,-0.5e+3,{"y":0.0}]}"#;
    let bytes = format!(
        r#"{{"extra":-1.5E-3,"payload":"","protected":"{}","header":{{"etsiU":[{component}],"z":12}},"signature":""}}"#,
        b64url(header.as_bytes()),
    );
    let jws = Jws::open(bytes.as_bytes()).unwrap();
    let signature = &jws.signatures()[0];
    assert_eq!(
        signature.header_member("n"),
        Some(&b"[0,-0,1.5,-2.25e+3,4E-2,1e9]"[..])
    );
    assert_eq!(signature.header_member("o"), Some(&br#"{"a":-7}"#[..]));
    assert_eq!(signature.header_member("z"), Some(&b"12"[..]));
    assert_eq!(signature.components()[0].json(), component.as_bytes());
    assert_eq!(
        signature.signing_time(),
        Some(ClaimedTime::Iat(time(1_792_584_000)))
    );
}

#[test]
fn a_numeric_date_drops_its_fraction_and_reads_nothing_else() {
    for (iat, expected) in [
        ("1792584000", Some(1_792_584_000)),
        ("1792584000.75", Some(1_792_584_000)),
        ("0", Some(0)),
        ("-1", None),
        ("1.792584e9", None),
        ("\"1792584000\"", None),
        ("99999999999999999999999999", None),
    ] {
        let header = format!(r#"{{"alg":"RS256","iat":{iat},"exp":{iat},"nbf":{iat}}}"#);
        let jws = Jws::open(&compact(&header, b"x")).unwrap();
        let signature = &jws.signatures()[0];
        assert_eq!(signature.expires(), expected, "{iat}");
        assert_eq!(signature.not_before(), expected, "{iat}");
        assert_eq!(
            signature.signing_time().map(ClaimedTime::time),
            expected.map(time),
            "{iat}"
        );
    }
}

#[test]
fn whitespace_and_crlf_inside_headers_and_components_are_read() {
    let header = "\r\n {\r\n\t\"alg\" : \"PS384\" ,\r\n \"iat\":\t1792584000 }\r\n";
    let encoded = b64url(b"{ \"sigTst\" :\r\n {\"tstTokens\": [ ] } }");
    let bytes = format!(
        "\r\n{{ \"payload\" : \"{}\" ,\r\n\t\"protected\":\"{}\",\r\n \"header\" : {{ \"etsiU\" : [ \"{encoded}\" ,\r\n {{ \"x\" : 1 }} ] }} , \"signature\" : \"{}\" }}\r\n",
        b64url(b"data"),
        b64url(header.as_bytes()),
        b64url(b"value")
    );
    let jws = Jws::open(bytes.as_bytes()).unwrap();
    let signature = &jws.signatures()[0];
    assert_eq!(
        signature.algorithm(),
        Some(SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha384))
    );
    let components = signature.components();
    assert_eq!(components[0].encoding(), Encoding::Base64Url);
    assert_eq!(components[0].name(), Some("sigTst"));
    assert_eq!(components[1].encoding(), Encoding::Clear);
    assert_eq!(components[1].json(), br#"{ "x" : 1 }"#);
    assert_eq!(components[1].name(), Some("x"));
}

#[test]
fn cr_and_lf_after_a_compact_jws_are_accepted() {
    for tail in ["\n", "\r\n", "\r\n\r\n", "\r"] {
        let mut bytes = compact(r#"{"alg":"RS256"}"#, b"x");
        bytes.extend(tail.as_bytes());
        let jws = Jws::open(&bytes).unwrap();
        assert_eq!(jws.signatures()[0].signature_value(), b"value");
    }
}

#[test]
fn sig_t_is_read_when_iat_is_absent() {
    let header = r#"{"alg":"RS256","sigT":"2019-11-19T17:28:15Z","crit":["sigT"]}"#;
    let jws = Jws::open(&compact(header, b"x")).unwrap();
    assert_eq!(
        jws.signatures()[0].signing_time(),
        Some(ClaimedTime::SigT(time(1_574_184_495)))
    );
    let both = r#"{"alg":"RS256","iat":1792584000,"sigT":"2019-11-19T17:28:15Z"}"#;
    let jws = Jws::open(&compact(both, b"x")).unwrap();
    assert_eq!(
        jws.signatures()[0].signing_time(),
        Some(ClaimedTime::Iat(time(1_792_584_000)))
    );
}

#[test]
fn certificate_digests_read_in_either_base64_alphabet() {
    let digest = [0xfb_u8; 32];
    let header = format!(
        r#"{{"alg":"RS256","x5t#o":{{"digAlg":"http://www.w3.org/2001/04/xmlenc#sha512","digVal":"{}"}},"sigX5ts":[{{"digAlg":"a","digVal":"{}"}},{{"digAlg":"b","digVal":"{}"}}]}}"#,
        Base64::encode_string(&digest),
        b64url(&digest),
        Base64::encode_string(&digest),
    );
    let jws = Jws::open(&compact(&header, b"x")).unwrap();
    let signature = &jws.signatures()[0];
    let x5t_o = signature.x5t_o().unwrap();
    assert_eq!(
        x5t_o.digest_method(),
        "http://www.w3.org/2001/04/xmlenc#sha512"
    );
    assert_eq!(x5t_o.digest(), digest);
    let methods: Vec<_> = signature
        .sig_x5ts()
        .iter()
        .map(|d| (d.digest_method().to_owned(), d.digest().to_vec()))
        .collect();
    assert_eq!(
        methods,
        [
            ("a".to_owned(), digest.to_vec()),
            ("b".to_owned(), digest.to_vec())
        ]
    );
}

#[test]
fn a_digest_in_neither_alphabet_is_not_read() {
    let header = r#"{"alg":"RS256","x5t#o":{"digAlg":"a","digVal":"+_"},"x5t#S256":"a+b"}"#;
    let jws = Jws::open(&compact(header, b"x")).unwrap();
    let signature = &jws.signatures()[0];
    assert_eq!(signature.x5t_o(), None);
    assert_eq!(signature.x5t_s256(), None);
    assert_eq!(
        signature.header_member("x5t#o"),
        Some(&br#"{"digAlg":"a","digVal":"+_"}"#[..])
    );
}

#[test]
fn ed_dsa_and_ed25519_are_both_read() {
    for alg in ["EdDSA", "Ed25519"] {
        let jws = Jws::open(&compact(&format!(r#"{{"alg":"{alg}"}}"#), b"x")).unwrap();
        assert_eq!(jws.signatures()[0].alg(), Some(alg));
        assert_eq!(
            jws.signatures()[0].algorithm(),
            Some(SignatureAlgorithm::Ed25519)
        );
    }
}

#[test]
fn exp_and_nbf_in_crit_are_understood() {
    let header = r#"{"alg":"RS256","exp":1792584100,"nbf":1792583900,"crit":["exp","nbf"]}"#;
    let jws = Jws::open(&compact(header, b"x")).unwrap();
    let signature = &jws.signatures()[0];
    assert_eq!(signature.expires(), Some(1_792_584_100));
    assert_eq!(signature.not_before(), Some(1_792_583_900));
}

#[test]
fn the_unprotected_header_and_its_components_come_back_raw() {
    let unprotected = r#"{"etsiU":[{"sigTst":{}}],"x5u":"https://example.invalid/c"}"#;
    let jws = Jws::open(&flattened(r#"{"alg":"RS256"}"#, unprotected)).unwrap();
    let signature = &jws.signatures()[0];
    assert_eq!(signature.unprotected_header(), Some(unprotected.as_bytes()));
    assert_eq!(
        signature.header_member("x5u"),
        Some(&br#""https://example.invalid/c""#[..])
    );
    assert_eq!(signature.protected_header(), br#"{"alg":"RS256"}"#);
}

#[test]
fn a_non_array_etsi_u_has_no_components() {
    let jws = Jws::open(&flattened(r#"{"alg":"RS256"}"#, r#"{"etsiU":{"a":1}}"#)).unwrap();
    assert_eq!(jws.signatures()[0].components(), []);
}

#[test]
fn a_detached_payload_opens_without_the_content() {
    let header = b64url(br#"{"alg":"RS256"}"#);
    let jws = Jws::open(format!("{header}..{}", b64url(b"v")).as_bytes()).unwrap();
    assert_eq!(jws.serialization(), Serialization::Compact);
    assert_eq!(jws.payload(), None);
    let flattened = format!(
        r#"{{"protected":"{header}","signature":"{}"}}"#,
        b64url(b"v")
    );
    let jws = Jws::open(flattened.as_bytes()).unwrap();
    assert_eq!(jws.serialization(), Serialization::Flattened);
    assert_eq!(jws.payload(), None);
    let general = format!(
        r#"{{"signatures":[{{"protected":"{header}","signature":""}},{{"header":{{"alg":"ES256"}},"signature":""}}]}}"#
    );
    let jws = Jws::open(general.as_bytes()).unwrap();
    assert_eq!(jws.serialization(), Serialization::General);
    assert_eq!(jws.payload(), None);
    let algs: Vec<_> = jws.signatures().iter().map(|s| s.alg()).collect();
    assert_eq!(algs, [Some("RS256"), Some("ES256")]);
    assert_eq!(jws.signatures()[1].protected_header(), b"");
}

#[test]
fn an_unencoded_payload_reads_as_its_own_bytes() {
    let header = r#"{"alg":"RS256","b64":false,"crit":["b64"]}"#;
    let bytes = format!("{}.$ payload!.{}", b64url(header.as_bytes()), b64url(b"v"));
    let jws = Jws::open(bytes.as_bytes()).unwrap();
    assert_eq!(jws.payload(), Some(&b"$ payload!"[..]));
}

#[test]
fn an_x5c_with_anything_but_certificates_gives_none() {
    let header = format!(
        r#"{{"alg":"RS256","x5c":["{}"]}}"#,
        Base64::encode_string(b"not a certificate")
    );
    let jws = Jws::open(&compact(&header, b"x")).unwrap();
    assert_eq!(jws.signatures()[0].certificates(), []);
}

#[test]
fn an_unsigned_x5c_is_read() {
    let der = common::certificate_der("signer-ecdsa");
    let unprotected = format!(r#"{{"x5c":["{}"]}}"#, Base64::encode_string(&der));
    let jws = Jws::open(&flattened(r#"{"alg":"ES256"}"#, &unprotected)).unwrap();
    assert_eq!(
        jws.signatures()[0].certificates(),
        [rades::Certificate::from_der(&der).unwrap()]
    );
}
