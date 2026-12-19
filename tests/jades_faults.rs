//! What RFC 7515 forbids refuses a JWS; what only TS 119 182-1 forbids is a defect.

mod common;

use common::jades::{VALUE, b64url, compact, entry, flattened, general, protected};
use rades::Error;
use rades::jades::{Defect, JsonError, Jws};

fn refused(bytes: &[u8]) -> Error {
    Jws::open(bytes).expect_err(&String::from_utf8_lossy(bytes))
}

fn defects(header: &str) -> Vec<Defect> {
    flattened_defects(header, None)
}

fn flattened_defects(header: &str, unprotected: Option<&str>) -> Vec<Defect> {
    let jws = Jws::open(&flattened(header, unprotected, b"c")).unwrap();
    jws.signatures()[0].defects().to_vec()
}

fn without_iat(extra: &str) -> String {
    protected(extra).replace(r#","iat":1700000000"#, "")
}

#[test]
fn a_repeated_header_is_refused() {
    let header = protected(r#","sigT":"a","sigT":"b""#);
    assert!(matches!(
        refused(&compact(&header, b"c")),
        Error::Json(JsonError::DuplicateMember { name, .. }) if name == "sigT"
    ));
}

#[test]
fn a_header_both_protected_and_unprotected_is_refused() {
    let bytes = flattened(&protected(""), Some(r#"{"iat":1}"#), b"c");
    assert_eq!(refused(&bytes), Error::JwsHeaderOverlap("iat".to_owned()));
}

#[test]
fn an_unknown_critical_header_is_refused() {
    let header = protected(r#","exp":1,"crit":["exp"]"#);
    assert_eq!(
        refused(&compact(&header, b"c")),
        Error::UnknownCriticalHeader("exp".to_owned())
    );
}

#[test]
fn crit_and_b64_must_be_protected() {
    let bytes = flattened(&protected(""), Some(r#"{"crit":["sigT"]}"#), b"c");
    assert_eq!(
        refused(&bytes),
        Error::NotJws("crit or b64 is not protected")
    );
}

#[test]
fn an_unencoded_payload_must_be_critical() {
    let header = protected(r#","b64":false"#);
    assert_eq!(
        refused(&compact(&header, b"c")),
        Error::NotJws("b64 is false and not in crit")
    );
}

#[test]
fn signatures_disagreeing_on_b64_are_refused() {
    let unencoded = protected(r#","b64":false,"crit":["b64"]"#);
    let bytes = general(
        &[entry(&protected(""), None), entry(&unencoded, None)],
        b"c",
    );
    assert_eq!(
        refused(&bytes),
        Error::NotJws("the signatures disagree on b64")
    );
}

#[test]
fn base64url_is_strict_in_every_part() {
    let header = b64url(protected("").as_bytes());
    let value = b64url(VALUE);
    for (text, part) in [
        (format!("{header}=.YQ.{value}"), "protected header"),
        (format!("{header}.YR.{value}"), "payload"),
        (format!("{header}.YQ.{value}+"), "signature"),
    ] {
        assert_eq!(
            refused(text.as_bytes()),
            Error::JwsBase64Url(part),
            "{text}"
        );
    }
    let bytes = flattened(&protected(""), Some(r#"{"etsiU":["YQ=="]}"#), b"c");
    assert_eq!(refused(&bytes), Error::JwsBase64Url("an etsiU component"));
}

#[test]
fn json_that_rfc_8259_refuses_refuses_the_jws() {
    let good = flattened(&protected(""), None, b"c");
    let mut bom = b"\xEF\xBB\xBF".to_vec();
    bom.extend_from_slice(&good);
    let mut trailing = good.clone();
    trailing.extend_from_slice(b" x");
    for bytes in [bom, trailing, b"{\"payload\":\"\xFF\"}".to_vec()] {
        assert!(matches!(refused(&bytes), Error::Json(_)));
    }
}

#[test]
fn structural_faults_of_rfc_7515_are_refused() {
    let value = b64url(VALUE);
    let header = b64url(protected("").as_bytes());
    for (text, reason) in [
        ("a.b".to_owned(), "not three parts joined by dots"),
        (
            r#"{"payload":["x"],"signature":"AA"}"#.to_owned(),
            "payload is not a string",
        ),
        (
            r#"{"payload":"","signature":"AA"}"#.to_owned(),
            "a signature has neither protected nor header",
        ),
        (
            format!(r#"{{"payload":"","signatures":[],"signature":"{value}"}}"#),
            "both signatures and signature",
        ),
        (
            format!(r#"{{"protected":"{header}"}}"#),
            "a signature has no signature member",
        ),
        (
            format!(r#"{{"header":[],"signature":"{value}"}}"#),
            "header is not an object",
        ),
        (
            format!(
                r#"{{"protected":"{}","signature":"{value}"}}"#,
                b64url(b"[]")
            ),
            "the protected header is not an object",
        ),
        (
            format!(
                r#"{{"protected":"{}","signature":"{value}"}}"#,
                b64url(b"{}")
            ),
            "a signature has no alg",
        ),
    ] {
        assert_eq!(refused(text.as_bytes()), Error::NotJws(reason), "{text}");
    }
}

#[test]
fn countersignatures_nest_to_a_bound() {
    let nest = |depth: usize| {
        let mut jws = format!("{{{}}}", entry(&protected(""), None));
        for _ in 0..depth {
            let header = format!(r#"{{"etsiU":[{{"cSig":{jws}}}]}}"#);
            jws = format!("{{{}}}", entry(&protected(""), Some(&header)));
        }
        jws.into_bytes()
    };
    let deepest = Jws::open(&nest(8)).unwrap();
    assert_eq!(deepest.signatures()[0].countersignatures().len(), 1);
    assert_eq!(refused(&nest(9)), Error::CountersignatureTooDeep);
}

#[test]
fn crit_faults_are_defects() {
    for (extra, defect) in [
        (r#","crit":"sigT""#, Defect::CritNotArray),
        (r#","crit":[]"#, Defect::CritEmpty),
        (r#","crit":[["sigT"]]"#, Defect::CritEntryNotString),
        (
            r#","sigPl":{},"crit":["sigPl","sigPl"]"#,
            Defect::CritRepeated("sigPl".to_owned()),
        ),
        (
            r#","crit":["alg"]"#,
            Defect::CritRegistered("alg".to_owned()),
        ),
        (
            r#","crit":["sigPl"]"#,
            Defect::CritAbsent("sigPl".to_owned()),
        ),
        (
            r#","crit":["etsiU"]"#,
            Defect::CritAbsent("etsiU".to_owned()),
        ),
        (r#","b64":true"#, Defect::NotCritical("b64".to_owned())),
        (
            r#","sigD":{"mId":"http://uri.etsi.org/19182/ObjectIdByURI","pars":["a"]}"#,
            Defect::NotCritical("sigD".to_owned()),
        ),
    ] {
        assert_eq!(defects(&protected(extra)), [defect], "{extra}");
    }
}

#[test]
fn etsiu_named_by_crit_is_no_defect_when_present() {
    let header = protected(r#","crit":["etsiU"]"#);
    let unprotected = format!(r#"{{"etsiU":["{}"]}}"#, b64url(br#"{"xVals":[]}"#));
    assert_eq!(flattened_defects(&header, Some(&unprotected)), []);
}

#[test]
fn signing_time_faults_are_defects() {
    assert_eq!(defects(&without_iat("")), [Defect::NoSigningTime]);
    let both = protected(r#","sigT":"2024-01-01T00:00:00Z""#);
    let jws = Jws::open(&flattened(&both, None, b"c")).unwrap();
    assert_eq!(jws.signatures()[0].defects(), [Defect::IatAndSigT]);
    assert_eq!(jws.signatures()[0].claimed_time(), None);
}

#[test]
fn several_certificate_references_are_a_defect() {
    let header = protected(r#","x5t#o":{"digAlg":"S256","digVal":"AQID"}"#);
    assert_eq!(defects(&header), [Defect::SeveralCertificateReferences]);
}

#[test]
fn a_signed_header_left_unprotected_is_a_defect() {
    let found = flattened_defects(&protected(""), Some(r#"{"sigPl":{}}"#));
    assert_eq!(found, [Defect::Unprotected("sigPl".to_owned())]);
}

#[test]
fn a_malformed_known_header_is_a_defect_and_stays_raw() {
    let header = protected("").replace(r#""x5c":["#, r#""x5c":"x","was":["#);
    let jws = Jws::open(&compact(&header, b"c")).unwrap();
    let signature = &jws.signatures()[0];
    assert_eq!(
        signature.defects(),
        [Defect::Malformed {
            header: "x5c".to_owned(),
            reason: "not an array of base64 certificates"
        }]
    );
    assert_eq!(signature.header("x5c"), Some(&br#""x""#[..]));
    assert_eq!(signature.certificates(), [] as [Vec<u8>; 0]);
}

#[test]
fn etsiu_faults_are_defects() {
    let b64 = b64url(br#"{"xVals":[]}"#);
    for (unprotected, expected) in [
        (r#"{"etsiU":"x"}"#.to_owned(), vec![Defect::EtsiUNotArray]),
        (r#"{"etsiU":[]}"#.to_owned(), vec![Defect::EtsiUEmpty]),
        (
            format!(r#"{{"etsiU":["{b64}",{{"rVals":[]}}]}}"#),
            vec![Defect::EtsiUMixed],
        ),
        (
            r#"{"etsiU":[1]}"#.to_owned(),
            vec![Defect::Component {
                index: 0,
                reason: "not a string or an object",
            }],
        ),
        (
            r#"{"etsiU":[{"a":1,"b":2}]}"#.to_owned(),
            vec![Defect::Component {
                index: 0,
                reason: "not an object of one member",
            }],
        ),
        (
            r#"{"etsiU":[{"sigTst":{"tstTokens":[]}}]}"#.to_owned(),
            vec![Defect::Component {
                index: 0,
                reason: "tstTokens is missing or empty",
            }],
        ),
    ] {
        assert_eq!(
            flattened_defects(&protected(""), Some(&unprotected)),
            expected,
            "{unprotected}"
        );
    }
}

#[test]
fn a_defective_etsiu_keeps_its_components() {
    let header = r#"{"etsiU":[{"a":1,"b":2}]}"#;
    let jws = Jws::open(&flattened(&protected(""), Some(header), b"c")).unwrap();
    let component = &jws.signatures()[0].etsi_u()[0];
    assert_eq!(component.name(), None);
    assert_eq!(component.raw(), br#"{"a":1,"b":2}"#);
}

#[test]
fn defects_read_as_messages() {
    assert_eq!(
        Defect::CritAbsent("sigPl".to_owned()).to_string(),
        "crit names sigPl, which the jws does not have"
    );
    assert_eq!(
        Error::UnknownCriticalHeader("exp".to_owned()).to_string(),
        "critical header exp is not understood"
    );
}
