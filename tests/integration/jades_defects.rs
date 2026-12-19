//! `jades::Signature::defects` over JWS built by hand: each fault of TS 119 182-1, or of crit
//! that RFC 7515 lets a reader accept, opens and is listed.

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use rades::jades::{Defect, Jws};

fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// The members every conformant protected header here starts with.
fn base() -> String {
    format!(
        r#""alg":"RS256","iat":1792584000,"x5t#S256":"{}","x5c":["{}"]"#,
        b64url(&[7; 32]),
        Base64::encode_string(b"certificate")
    )
}

fn compact(header: &str) -> Vec<u8> {
    format!(
        "{}.{}.{}",
        b64url(header.as_bytes()),
        b64url(b"x"),
        b64url(b"v")
    )
    .into_bytes()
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

/// The defects of the one signature of a compact JWS whose header adds `extra` to `base()`.
fn defects_with(extra: &str) -> Vec<Defect> {
    defects(&compact(&format!("{{{}{extra}}}", base())))
}

fn defects(bytes: &[u8]) -> Vec<Defect> {
    Jws::open(bytes).unwrap().signatures()[0].defects().to_vec()
}

fn name(name: &str) -> String {
    name.to_owned()
}

#[test]
fn a_conformant_signature_has_no_defects() {
    assert_eq!(defects_with(""), []);
    let component = b64url(br#"{"sigTst":{"tstTokens":[]}}"#);
    let bytes = flattened(
        &format!("{{{}}}", base()),
        &format!(r#"{{"etsiU":["{component}","{component}"]}}"#),
    );
    assert_eq!(defects(&bytes), []);
}

#[test]
fn x5t_s256_with_x5t_o_is_not_a_defect() {
    let x5t_o = format!(
        r#","x5t#o":{{"digAlg":"sha-512","digVal":"{}"}}"#,
        b64url(&[1; 64])
    );
    assert_eq!(defects_with(&x5t_o), []);
}

#[test]
fn etsi_u_mixed_empty_or_not_an_array_is_a_defect() {
    let header = format!("{{{}}}", base());
    let component = b64url(br#"{"sigTst":{}}"#);
    for (unprotected, defect) in [
        (
            format!(r#"{{"etsiU":["{component}",{{"sigPSt":{{}}}}]}}"#),
            Defect::MixedComponents,
        ),
        (r#"{"etsiU":[]}"#.to_owned(), Defect::EmptyComponents),
        (r#"{"etsiU":"abc"}"#.to_owned(), Defect::ComponentsNotArray),
        (
            r#"{"etsiU":{"a":1}}"#.to_owned(),
            Defect::ComponentsNotArray,
        ),
    ] {
        assert_eq!(
            defects(&flattened(&header, &unprotected)),
            [defect],
            "{unprotected}"
        );
    }
}

#[test]
fn sig_d_or_b64_outside_crit_is_a_defect() {
    let sig_d = r#","sigD":{"mId":"http://uri.etsi.org/19182/ObjectIdByURI","pars":["a"]}"#;
    assert_eq!(
        defects_with(sig_d),
        [Defect::NotCritical { name: name("sigD") }]
    );
    assert_eq!(defects_with(&format!(r#"{sig_d},"crit":["sigD"]"#)), []);
    assert_eq!(
        defects_with(r#","b64":true"#),
        [Defect::NotCritical { name: name("b64") }]
    );
    assert_eq!(defects_with(r#","b64":true,"crit":["b64"]"#), []);
}

#[test]
fn a_claimed_signing_time_must_be_one_of_iat_and_sig_t() {
    let without = base().replace(r#""iat":1792584000,"#, "");
    assert_eq!(
        defects(&compact(&format!("{{{without}}}"))),
        [Defect::NoSigningTime]
    );
    let sig_t = format!(r#"{{{without},"sigT":"2019-11-19T17:28:15Z"}}"#);
    assert_eq!(defects(&compact(&sig_t)), []);
    assert_eq!(
        defects_with(r#","sigT":"2019-11-19T17:28:15Z""#),
        [Defect::IatAndSigT]
    );
}

#[test]
fn x5t_is_a_defect() {
    assert_eq!(
        defects_with(&format!(r#","x5t":"{}""#, b64url(&[2; 20]))),
        [Defect::X5t]
    );
}

#[test]
fn a_signature_needs_one_certificate_reference() {
    let none = r#"{"alg":"RS256","iat":1792584000}"#;
    assert_eq!(defects(&compact(none)), [Defect::NoCertificateReference]);
    let x5c = format!(
        r#"{{"alg":"RS256","iat":1792584000,"x5c":["{}"]}}"#,
        Base64::encode_string(b"certificate")
    );
    assert_eq!(defects(&compact(&x5c)), []);
    let digest = format!(r#"{{"digAlg":"sha-512","digVal":"{}"}}"#, b64url(&[1; 64]));
    let sig_x5ts = format!(r#""sigX5ts":[{digest},{digest}]"#);
    let alone = format!(r#"{{"alg":"RS256","iat":1792584000,{sig_x5ts}}}"#);
    assert_eq!(defects(&compact(&alone)), []);
    assert_eq!(
        defects_with(&format!(",{sig_x5ts}")),
        [Defect::SeveralCertificateReferences]
    );
    let x5t_o = format!(r#""x5t#o":{digest}"#);
    let with_x5t_o = format!(r#"{{"alg":"RS256","iat":1792584000,{x5t_o},{sig_x5ts}}}"#);
    assert_eq!(
        defects(&compact(&with_x5t_o)),
        [Defect::SeveralCertificateReferences]
    );
}

#[test]
fn a_reference_only_in_the_unprotected_header_is_none() {
    let protected = r#"{"alg":"RS256","iat":1792584000}"#;
    let unprotected = format!(r#"{{"x5t#S256":"{}"}}"#, b64url(&[7; 32]));
    assert_eq!(
        defects(&flattened(protected, &unprotected)),
        [Defect::NoCertificateReference]
    );
}

#[test]
fn crit_misuse_a_reader_may_accept_is_a_defect() {
    for (crit, expected) in [
        (r#""sigT""#, vec![Defect::CritNotArray]),
        ("[]", vec![Defect::CritEmpty]),
        (r#"[["iat"],"iat"]"#, vec![Defect::CritEntryNotString]),
        (
            r#"["iat","iat"]"#,
            vec![Defect::CritRepeated { name: name("iat") }],
        ),
        (
            r#"["alg","x5c","iat"]"#,
            vec![
                Defect::CritRegistered { name: name("alg") },
                Defect::CritRegistered { name: name("x5c") },
            ],
        ),
        (
            r#"["sigPl"]"#,
            vec![Defect::CritAbsent {
                name: name("sigPl"),
            }],
        ),
        (
            r#"["etsiU"]"#,
            vec![Defect::CritAbsent {
                name: name("etsiU"),
            }],
        ),
    ] {
        assert_eq!(
            defects_with(&format!(r#","crit":{crit}"#)),
            expected,
            "{crit}"
        );
    }
}

#[test]
fn crit_may_name_etsi_u_when_it_is_there() {
    let header = format!(r#"{{{},"crit":["etsiU"]}}"#, base());
    let unprotected = format!(r#"{{"etsiU":["{}"]}}"#, b64url(br#"{"sigTst":{}}"#));
    assert_eq!(defects(&flattened(&header, &unprotected)), []);
}

#[test]
fn nbf_in_crit_is_read_and_a_defect() {
    assert_eq!(defects_with(r#","exp":1792584100,"crit":["exp"]"#), []);
    let jws = Jws::open(&compact(&format!(
        r#"{{{},"nbf":1792583900,"crit":["nbf"]}}"#,
        base()
    )))
    .unwrap();
    let signature = &jws.signatures()[0];
    assert_eq!(signature.not_before(), Some(1_792_583_900));
    assert_eq!(
        signature.defects(),
        [Defect::CritNotJades { name: name("nbf") }]
    );
    assert_eq!(defects_with(r#","nbf":1792583900"#), []);
}

#[test]
fn an_x5c_that_is_not_an_array_of_base64_is_a_defect() {
    let base = base();
    let header = base.split(r#","x5c""#).next().unwrap();
    for x5c in [r#""MIIB""#, r#"["%%"]"#, "[1]"] {
        assert_eq!(
            defects(&compact(&format!(r#"{{{header},"x5c":{x5c}}}"#))),
            [Defect::Malformed {
                name: "x5c",
                reason: "not an array of base64 certificates"
            }],
            "{x5c}"
        );
    }
}

#[test]
fn each_defect_says_what_it_is() {
    for (defect, message) in [
        (Defect::ComponentsNotArray, "etsiU is not an array"),
        (Defect::EmptyComponents, "etsiU is empty"),
        (
            Defect::MixedComponents,
            "etsiU mixes base64url and clear components",
        ),
        (
            Defect::NotCritical { name: name("sigD") },
            "sigD is not in crit",
        ),
        (Defect::NoSigningTime, "neither iat nor sigT"),
        (Defect::IatAndSigT, "both iat and sigT"),
        (Defect::X5t, "x5t is present"),
        (
            Defect::NoCertificateReference,
            "no x5t#S256, x5t#o, sigX5ts or x5c in the protected header",
        ),
        (
            Defect::SeveralCertificateReferences,
            "sigX5ts together with x5t#S256 or x5t#o",
        ),
        (Defect::CritNotArray, "crit is not an array"),
        (Defect::CritEmpty, "crit is empty"),
        (
            Defect::CritEntryNotString,
            "crit has an entry that is not a string",
        ),
        (
            Defect::CritRepeated { name: name("iat") },
            "crit names iat twice",
        ),
        (
            Defect::CritRegistered { name: name("alg") },
            "crit names alg, which rfc 7515 defines",
        ),
        (
            Defect::CritAbsent {
                name: name("sigPl"),
            },
            "crit names sigPl, which the header lacks",
        ),
        (
            Defect::CritNotJades { name: name("nbf") },
            "crit names nbf, which no jades specification defines",
        ),
        (
            Defect::Malformed {
                name: "x5c",
                reason: "not an array of base64 certificates",
            },
            "x5c is not an array of base64 certificates",
        ),
    ] {
        assert_eq!(defect.to_string(), message);
    }
}

#[test]
fn the_golden_vectors_rades_signs_have_no_defects() {
    let mut opened = 0;
    for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/jades")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "jws" || e == "json") {
            let jws = Jws::open(&std::fs::read(&path).unwrap()).unwrap();
            for signature in jws.signatures() {
                assert_eq!(signature.defects(), [], "{}", path.display());
            }
            opened += 1;
        }
    }
    assert!(opened > 0);
}
