//! JWS made to fool, exhaust or crash `jades::Jws::open`: each refusal, truncations, deep
//! nesting, huge numbers and strings.

use crate::common;

use std::fmt::Write as _;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rades::Error;
use rades::jades::Jws;

fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn compact(header: &[u8]) -> Vec<u8> {
    format!("{}.{}.{}", b64url(header), b64url(b"x"), b64url(b"v")).into_bytes()
}

fn flattened(header: &str, unprotected: &str) -> Vec<u8> {
    format!(
        r#"{{"payload":"{}","protected":"{}","header":{unprotected},"signature":"{}"}}"#,
        b64url(b"x"),
        b64url(header.as_bytes()),
        b64url(b"v")
    )
    .into_bytes()
}

fn error(bytes: &[u8]) -> Error {
    Jws::open(bytes).expect_err("the jws opened")
}

fn json(offset: usize, reason: &'static str) -> Error {
    Error::Json { offset, reason }
}

fn malformed(reason: &'static str) -> Error {
    Error::MalformedJws { reason }
}

#[test]
fn an_unknown_critical_name_is_refused() {
    let header = br#"{"alg":"RS256","crit":["sigT","b64","exp","nbf","sigD","urn:x"],"urn:x":1}"#;
    assert_eq!(
        error(&compact(header)),
        Error::UnknownCritical {
            name: "urn:x".to_owned()
        }
    );
}

#[test]
fn a_duplicate_member_is_refused_wherever_it_is() {
    assert_eq!(
        error(&compact(br#"{"alg":"RS256","alg":"RS256"}"#)),
        json(15, "duplicate member")
    );
    let escaped = br#"{"alg":"RS256","\u0061lg":"RS256"}"#;
    assert_eq!(error(&compact(escaped)), json(15, "duplicate member"));
    let outer = br#"{"payload":"eA","payload":"eA","signature":""}"#;
    assert_eq!(error(outer), json(16, "duplicate member"));
    let unprotected = flattened(r#"{"alg":"RS256"}"#, r#"{"kid":"a","kid":"b"}"#);
    let at = unprotected
        .windows(9)
        .position(|w| w == br#""kid":"b""#)
        .unwrap();
    assert_eq!(error(&unprotected), json(at, "duplicate member"));
    let component = b64url(br#"{"a":{"b":1,"b":2}}"#);
    let bytes = flattened(
        r#"{"alg":"RS256"}"#,
        &format!(r#"{{"etsiU":["{component}"]}}"#),
    );
    assert_eq!(error(&bytes), json(12, "duplicate member"));
}

#[test]
fn a_name_in_both_headers_is_refused() {
    let bytes = flattened(r#"{"alg":"RS256","kid":"a"}"#, r#"{"x":1,"kid":"a"}"#);
    assert_eq!(
        error(&bytes),
        Error::RepeatedHeaderParameter {
            name: "kid".to_owned()
        }
    );
}

#[test]
fn invalid_json_is_refused_with_its_offset_and_reason() {
    for (header, offset, reason) in [
        (&br#"{"alg":}"#[..], 7, "expected a value"),
        (br#"{"alg" "RS256"}"#, 7, "expected `:`"),
        (br#"{"alg":"RS256",}"#, 15, "expected a member name"),
        (br#"{"alg":"RS256""#, 14, "expected `,` or `}`"),
        (br#"{"a":[1 2]}"#, 8, "expected `,` or `]`"),
        (br#"{"a":01}"#, 6, "expected `,` or `}`"),
        (br#"{"a":1.}"#, 7, "expected a digit"),
        (br#"{"a":1e}"#, 7, "expected a digit"),
        (br#"{"a":-}"#, 6, "expected a digit"),
        (br#"{"a":tru}"#, 5, "expected a value"),
        (br#"{"a":"\x"}"#, 6, "invalid escape"),
        (br#"{"a":"\u12g4"}"#, 8, "invalid escape"),
        (br#"{"a":"\ud800"}"#, 6, "lone surrogate"),
        (br#"{"a":"\ud800\u0041"}"#, 6, "lone surrogate"),
        (br#"{"a":"\udc00"}"#, 6, "lone surrogate"),
        (b"{\"a\":\"\t\"}", 6, "control character in a string"),
        (br"{'a':1}", 1, "expected a member name"),
        (br#"{"a":NaN}"#, 5, "expected a value"),
        (b"{\"a\":1}{}", 7, "bytes after the value"),
        (b"{\"a\":1} x", 8, "bytes after the value"),
        (b"", 0, "expected a value"),
    ] {
        assert_eq!(
            error(&compact(header)),
            json(offset, reason),
            "{}",
            String::from_utf8_lossy(header)
        );
    }
}

#[test]
fn invalid_utf_8_is_refused() {
    assert_eq!(
        error(&compact(b"{\"alg\":\"\xff\"}")),
        json(8, "invalid utf-8")
    );
    let mut outer = br#"{"payload":"eA","x":""#.to_vec();
    outer.extend(b"\xc3\x28\"}");
    assert_eq!(error(&outer), json(21, "invalid utf-8"));
    for header in ["-w", "_w"] {
        let bytes = format!("{header}.eA.dg");
        assert_eq!(
            error(bytes.as_bytes()),
            json(0, "invalid utf-8"),
            "{header}"
        );
    }
}

#[test]
fn a_byte_order_mark_is_refused() {
    let mut bytes = b"\xEF\xBB\xBF".to_vec();
    bytes.extend(flattened(r#"{"alg":"RS256"}"#, "{}"));
    assert_eq!(error(&bytes), json(0, "byte order mark"));
    assert_eq!(
        error(&compact(b"\xEF\xBB\xBF{\"alg\":\"RS256\"}")),
        json(0, "byte order mark")
    );
}

#[test]
fn bytes_around_the_jws_are_refused() {
    let mut json_jws = flattened(r#"{"alg":"RS256"}"#, "{}");
    json_jws.extend(b"x");
    assert_eq!(
        error(&json_jws),
        json(json_jws.len() - 1, "bytes after the value")
    );
    let mut trailing = compact(br#"{"alg":"RS256"}"#);
    trailing.extend(b" ");
    assert_eq!(
        error(&trailing),
        Error::InvalidBase64Url { part: "signature" }
    );
    let mut leading = b" ".to_vec();
    leading.extend(compact(br#"{"alg":"RS256"}"#));
    assert_eq!(error(&leading), json(1, "expected a value"));
}

#[test]
fn base64url_that_is_not_strict_is_refused() {
    let header = b64url(br#"{"alg":"RS256"}"#);
    for (bytes, part) in [
        (format!("{header}=.eA.dg"), "protected"),
        (format!("{header}.eA==.dg"), "payload"),
        (format!("{header}.eB.dg"), "payload"),
        (format!("{header}.e+.dg"), "payload"),
        (format!("{header}.eA.d/"), "signature"),
        (format!("{header}.eA.dg="), "signature"),
        (format!("{header}.eA.d"), "signature"),
        (format!("{header}x.eA.dg"), "protected"),
    ] {
        assert_eq!(
            error(bytes.as_bytes()),
            Error::InvalidBase64Url { part },
            "{bytes}"
        );
    }
}

#[test]
fn a_bad_etsi_u_component_is_refused() {
    let header = r#"{"alg":"RS256"}"#;
    assert_eq!(
        error(&flattened(header, r#"{"etsiU":["e+"]}"#)),
        Error::InvalidBase64Url {
            part: "etsiU component"
        }
    );
    let broken = b64url(br#"{"sigTst":"#);
    assert_eq!(
        error(&flattened(header, &format!(r#"{{"etsiU":["{broken}"]}}"#))),
        json(10, "expected a value")
    );
    assert_eq!(
        error(&flattened(header, r#"{"etsiU":[1]}"#)),
        malformed("etsiU component is neither a string nor an object")
    );
}

#[test]
fn a_payload_that_is_not_a_string_is_refused() {
    let header = b64url(br#"{"alg":"RS256"}"#);
    for payload in ["1", "null", r#"{"a":1}"#, r#"["eA"]"#] {
        let bytes = format!(r#"{{"payload":{payload},"protected":"{header}","signature":""}}"#);
        assert_eq!(
            error(bytes.as_bytes()),
            Error::NonStringPayload,
            "{payload}"
        );
    }
}

#[test]
fn what_is_not_a_jws_is_refused() {
    let header = b64url(br#"{"alg":"RS256"}"#);
    let entry = format!(r#"{{"protected":"{header}","signature":""}}"#);
    for (bytes, reason) in [
        (format!("{header}.eA"), "compact jws has not three parts"),
        (
            format!("{header}.eA.dg.dg.dg"),
            "compact jws has not three parts",
        ),
        ("[]".to_owned(), "json jws is not an object"),
        (r#"{"payload":"eA"}"#.to_owned(), "signature has no value"),
        (
            r#"{"signature":1}"#.to_owned(),
            "signature value is not a string",
        ),
        (
            r#"{"protected":1,"signature":""}"#.to_owned(),
            "protected is not a string",
        ),
        (
            r#"{"header":[],"signature":""}"#.to_owned(),
            "header is not an object",
        ),
        (
            r#"{"signatures":{}}"#.to_owned(),
            "signatures is not an array",
        ),
        (r#"{"signatures":[]}"#.to_owned(), "signatures is empty"),
        (
            r#"{"signatures":[1]}"#.to_owned(),
            "signature is not an object",
        ),
        (
            format!(r#"{{"signatures":[{entry}],"signature":""}}"#),
            "general jws with members of a flattened one",
        ),
        (
            format!(r#"{{"protected":"{}","signature":""}}"#, b64url(b"[]")),
            "header is not a json object",
        ),
    ] {
        assert_eq!(error(bytes.as_bytes()), malformed(reason), "{bytes}");
    }
}

#[test]
fn signatures_that_disagree_on_b64_are_refused() {
    let encoded = b64url(br#"{"alg":"RS256"}"#);
    let unencoded = b64url(br#"{"alg":"RS256","b64":false,"crit":["b64"]}"#);
    let bytes = format!(
        r#"{{"payload":"eA","signatures":[{{"protected":"{encoded}","signature":""}},{{"protected":"{unencoded}","signature":""}}]}}"#
    );
    assert_eq!(
        error(bytes.as_bytes()),
        malformed("signatures disagree on b64")
    );
}

/// Every golden vector of #397 and a JWS with every kind of member, cut at every byte.
#[test]
fn a_truncated_jws_is_an_error_never_a_panic() {
    let mut sources = vec![
        common::read("jades/flattened-es256.json"),
        common::read("jades/general-rs256.json"),
        flattened(
            r#"{"alg":"RS256","n":[1.5e3,true,false,null,"\u00e9"]}"#,
            &format!(r#"{{"etsiU":[{{"a":{{}}}},"{}"]}}"#, b64url(br#"{"b":[]}"#)),
        ),
    ];
    for source in &sources {
        for end in 0..source.len() {
            assert!(Jws::open(&source[..end]).is_err(), "cut at {end}");
        }
    }
    sources.push(common::read("jades/compact-es256.jws"));
    let compact = sources.last().unwrap();
    for end in 0..compact.len() {
        let _ = Jws::open(&compact[..end]);
    }
}

#[test]
fn deep_nesting_is_an_error_never_a_panic() {
    for depth in [65, 100_000] {
        let deep = format!(r#"{{"alg":{}1{}}}"#, "[".repeat(depth), "]".repeat(depth));
        assert_eq!(
            error(&compact(deep.as_bytes())),
            json(7 + 63, "nested too deep"),
            "{depth}"
        );
        let objects = format!("{}1{}", r#"{"a":"#.repeat(depth), "}".repeat(depth));
        assert_eq!(error(objects.as_bytes()), json(5 * 64, "nested too deep"));
    }
    let deepest = format!(
        r#"{{"alg":"RS256","a":{}1{}}}"#,
        "[".repeat(63),
        "]".repeat(63)
    );
    assert!(Jws::open(&compact(deepest.as_bytes())).is_ok());
}

#[test]
fn huge_numbers_and_strings_open() {
    let digits = "9".repeat(100_000);
    let text = "é".repeat(500_000);
    let header = format!(
        r#"{{"alg":"RS256","iat":{digits},"exp":1e999999999,"nbf":-{digits}.{digits},"kid":"{text}"}}"#
    );
    let jws = Jws::open(&compact(header.as_bytes())).unwrap();
    let signature = &jws.signatures()[0];
    assert_eq!(signature.signing_time(), None);
    assert_eq!(signature.expires(), None);
    assert_eq!(signature.not_before(), None);
    assert_eq!(signature.kid(), Some(text.as_str()));
}

#[test]
fn many_members_are_checked_for_duplicates_in_linear_time() {
    let members = (0..200_000).fold(String::new(), |mut members, i| {
        write!(members, r#","m{i}":0"#).unwrap();
        members
    });
    let header = format!(r#"{{"alg":"RS256"{members},"m0":0}}"#);
    let at = header.len() - r#""m0":0}"#.len();
    assert_eq!(
        error(&compact(header.as_bytes())),
        json(at, "duplicate member")
    );
}
