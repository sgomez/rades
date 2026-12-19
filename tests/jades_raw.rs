//! What rades neither makes nor understands opens and comes back raw: `HttpHeaders` `sigD`,
//! `x5u` and the components above B-T.

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rades::jades::{Encoding, Jws};

fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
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

const REFERENCE: &str = r#""x5t#S256":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc""#;

#[test]
fn http_headers_sig_d_and_x5u_open_raw() {
    let sig_d =
        r#"{"mId":"http://uri.etsi.org/19182/HttpHeaders","pars":["(request-target)","digest"]}"#;
    let x5u = r#""https://example.invalid/chain.pem""#;
    let header = format!(
        r#"{{"alg":"RS256","iat":1792584000,{REFERENCE},"x5u":{x5u},"b64":false,"sigD":{sig_d},"crit":["b64","sigD"]}}"#
    );
    let bytes = format!(
        r#"{{"protected":"{}","signature":"{}"}}"#,
        b64url(header.as_bytes()),
        b64url(b"v")
    );
    let jws = Jws::open(bytes.as_bytes()).unwrap();
    let signature = &jws.signatures()[0];
    assert_eq!(signature.header_member("sigD"), Some(sig_d.as_bytes()));
    assert_eq!(signature.header_member("x5u"), Some(x5u.as_bytes()));
    assert_eq!(signature.defects(), []);
}

#[test]
fn components_above_b_t_open_raw() {
    let header = format!(r#"{{"alg":"RS256","iat":1792584000,{REFERENCE}}}"#);
    let components: [&[u8]; 5] = [
        br#"{"sigTst":{"tstTokens":[{"val":"AA"}]}}"#,
        br#"{"xVals":[{"x509Cert":"AA"}]}"#,
        br#"{"rVals":{"crlVals":["AA"]}}"#,
        br#"{"arcTst":{"tstTokens":[{"val":"AA"}],"canonAlg":"x"}}"#,
        br#"{"tstVD":{"certVals":[]}}"#,
    ];
    let encoded: Vec<_> = components
        .iter()
        .map(|c| format!(r#""{}""#, b64url(c)))
        .collect();
    let unprotected = format!(r#"{{"etsiU":[{}]}}"#, encoded.join(","));
    let jws = Jws::open(&flattened(&header, &unprotected)).unwrap();
    let signature = &jws.signatures()[0];
    let read: Vec<_> = signature
        .components()
        .iter()
        .map(|c| (c.encoding(), c.name(), c.json()))
        .collect();
    let names = ["sigTst", "xVals", "rVals", "arcTst", "tstVD"];
    let expected: Vec<_> = names
        .iter()
        .zip(components)
        .map(|(name, json)| (Encoding::Base64Url, Some(*name), json))
        .collect();
    assert_eq!(read, expected);
    assert_eq!(signature.defects(), []);
}
