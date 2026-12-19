//! Tests of the JSON engine.

use super::insert::{insert_element, insert_member, string};
use super::{JsonError, Kind, base64, base64url, parse, to_base64url};

fn refused(text: &[u8]) -> JsonError {
    parse(text).expect_err(&String::from_utf8_lossy(text))
}

fn reason(text: &[u8]) -> &'static str {
    match refused(text) {
        JsonError::Malformed { reason, .. } => reason,
        other => panic!("{other}"),
    }
}

#[test]
fn every_value_keeps_its_span() {
    let text = br#" {"a" : [1, -2.5e+3, true, null], "b":"x"} "#;
    let value = parse(text).unwrap();
    assert_eq!(value.raw(text), &text[1..text.len() - 1]);
    let a = value.get("a").unwrap();
    assert_eq!(a.raw(text), b"[1, -2.5e+3, true, null]");
    let elements = a.as_array().unwrap();
    assert_eq!(elements[1].raw(text), b"-2.5e+3");
    assert_eq!(elements[0].as_u64(text), Some(1));
    assert_eq!(elements[1].as_u64(text), None);
    assert_eq!(elements[2].as_bool(), Some(true));
    assert_eq!(elements[3].kind, Kind::Null);
    assert_eq!(value.get("b").unwrap().as_str(), Some("x"));
}

#[test]
fn escapes_are_decoded() {
    let value = parse(br#""\"\\\/\b\f\n\r\t\u00e9\ud83d\ude00""#).unwrap();
    assert_eq!(value.as_str(), Some("\"\\/\u{8}\u{c}\n\r\té😀"));
    assert_eq!(parse("\"ñ€\"".as_bytes()).unwrap().as_str(), Some("ñ€"));
}

#[test]
fn a_repeated_member_is_refused() {
    assert_eq!(
        refused(br#"{"sigT":"a","sigT":"b"}"#),
        JsonError::DuplicateMember {
            offset: 12,
            name: "sigT".to_owned()
        }
    );
    assert!(matches!(
        refused(br#"{"a":1,"\u0061":2}"#),
        JsonError::DuplicateMember { .. }
    ));
    assert!(parse(br#"{"a":{"a":1},"b":{"a":2}}"#).is_ok());
}

#[test]
fn what_rfc_8259_forbids_is_refused() {
    assert_eq!(reason(b"\xEF\xBB\xBF{}"), "byte order mark");
    assert_eq!(reason(b"\"\xC3\x28\""), "invalid utf-8");
    assert_eq!(reason(b"{} x"), "bytes after the value");
    assert_eq!(reason(b"{}\n{}"), "bytes after the value");
    assert_eq!(reason(b""), "unexpected end");
    assert_eq!(reason(b"01"), "leading zero");
    assert_eq!(reason(b"1."), "expected a digit");
    assert_eq!(reason(b"1e"), "expected a digit");
    assert_eq!(reason(b"-"), "expected a digit");
    assert_eq!(reason(b"+1"), "expected a value");
    assert_eq!(reason(b"tru"), "expected a value");
    assert_eq!(reason(b"\"a\tb\""), "control character in a string");
    assert_eq!(reason(b"\"a"), "unterminated string");
    assert_eq!(reason(br#""\x""#), "invalid escape");
    assert_eq!(reason(br#""\u12g4""#), "invalid escape");
    assert_eq!(reason(br#""\ud800""#), "lone surrogate");
    assert_eq!(reason(br#""\udc00""#), "lone surrogate");
    assert_eq!(reason(br#""\ud800\u0041""#), "lone surrogate");
    assert_eq!(reason(b"[1,]"), "expected a value");
    assert_eq!(reason(b"[1 2]"), "expected a comma or a closing bracket");
    assert_eq!(reason(br#"{"a":1,}"#), "expected a member name");
    assert_eq!(reason(br#"{"a" 1}"#), "expected a colon");
    assert_eq!(reason(br"{'a':1}"), "expected a member name");
}

#[test]
fn whitespace_around_the_value_is_json() {
    assert!(parse(b"\r\n\t {\r\n \"a\" :\t[ ] }\r\n").is_ok());
}

#[test]
fn nesting_is_bounded() {
    let deep = format!("{}{}", "[".repeat(129), "]".repeat(129));
    assert!(matches!(
        refused(deep.as_bytes()),
        JsonError::TooDeep { .. }
    ));
    let fine = format!("{}{}", "[".repeat(128), "]".repeat(128));
    assert!(parse(fine.as_bytes()).is_ok());
}

#[test]
fn an_element_goes_after_the_last_one() {
    let text = b"{\"etsiU\": [\n  \"a\" ,\n  \"b\"\n]}";
    let value = parse(text).unwrap();
    let out = insert_element(text, value.get("etsiU").unwrap(), "\"c\"").unwrap();
    assert_eq!(out, b"{\"etsiU\": [\n  \"a\" ,\n  \"b\",\"c\"\n]}");
    assert!(parse(&out).is_ok());

    let empty = b"[ ]";
    let out = insert_element(empty, &parse(empty).unwrap(), "1").unwrap();
    assert_eq!(out, b"[1 ]");
    assert!(insert_element(empty, &parse(b"{}").unwrap(), "1").is_none());
}

#[test]
fn a_member_goes_after_the_last_one() {
    let text = br#"{"protected":"x", "signature":"y" }"#;
    let value = parse(text).unwrap();
    let out = insert_member(text, &value, "header", r#"{"etsiU":[]}"#).unwrap();
    assert_eq!(
        out,
        br#"{"protected":"x", "signature":"y","header":{"etsiU":[]} }"#
    );
    assert_eq!(
        parse(&out).unwrap().get("header").unwrap().raw(&out),
        br#"{"etsiU":[]}"#
    );
    let out = insert_member(b"{}", &parse(b"{}").unwrap(), "a\"b", "1").unwrap();
    assert_eq!(out, br#"{"a\"b":1}"#);
}

#[test]
fn a_written_string_reads_back() {
    let text = "quote \" slash \\ line \n tab \t bell \u{7} é";
    assert_eq!(parse(string(text).as_bytes()).unwrap().as_str(), Some(text));
}

#[test]
fn base64url_is_strict() {
    assert_eq!(base64url("AQID").unwrap(), [1, 2, 3]);
    assert_eq!(base64url("AQ").unwrap(), [1]);
    assert!(base64url("AR").is_none(), "non-canonical trailing bits");
    assert!(base64url("AQ==").is_none(), "padding");
    assert!(base64url("+/8").is_none(), "standard alphabet");
    assert!(base64url("A").is_none());
    assert_eq!(base64url("-_8").unwrap(), [0xFB, 0xFF]);
    assert_eq!(to_base64url(&[0xFB, 0xFF]), "-_8");
    assert_eq!(base64("+/8=").unwrap(), [0xFB, 0xFF]);
    assert!(base64("-_8=").is_none());
}
