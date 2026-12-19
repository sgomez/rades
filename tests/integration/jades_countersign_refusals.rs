//! What `Jws::countersign` refuses, and `cSig` components read as nested signatures, DSS's
//! included.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use common::FixedRng;
use common::tsa::token;
use rades::cades::SignerPath;
use rades::jades::{self, Defect, Jws, Options, Payload};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

const PAYLOAD: &[u8] = b"Hello, JAdES!\n";
const TIME: u64 = 1_792_584_000;
const ES256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
const HEADER: &str = r#"{"alg":"RS256","iat":1792584000,"x5t#S256":"AAAA"}"#;

fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// A flattened JWS with this protected header and unprotected `header`, its value a placeholder.
fn with_headers(protected: &str, header: Option<&str>) -> Vec<u8> {
    let header = header.map_or(String::new(), |header| format!(r#","header":{header}"#));
    format!(
        r#"{{"protected":"{}"{header},"signature":"AAAA"}}"#,
        b64url(protected.as_bytes())
    )
    .into_bytes()
}

/// A clear `cSig` component with this protected header.
fn csig(protected: &str) -> String {
    format!(
        r#"{{"cSig":{{"protected":"{}","signature":"AAAA"}}}}"#,
        b64url(protected.as_bytes())
    )
}

fn countersign_error(jws: &[u8], targets: &[SignerPath], options: &Options) -> Error {
    Jws::open(jws)
        .unwrap()
        .countersign(
            targets,
            &common::certificate("signer-ecdsa"),
            ES256,
            SigningTime::from_unix_seconds(TIME).unwrap(),
            options,
        )
        .unwrap_err()
}

#[test]
fn the_targets_must_be_signatures_of_the_tree_each_named_once() {
    let jws = with_headers(HEADER, None);
    let options = Options::default();
    assert_eq!(
        countersign_error(&jws, &[], &options),
        Error::NoCountersignatureTarget
    );
    let twice = [SignerPath::signer(0), SignerPath::signer(0)];
    assert_eq!(
        countersign_error(&jws, &twice, &options),
        Error::RepeatedCountersignatureTarget
    );
    assert_eq!(
        countersign_error(&jws, &[SignerPath::signer(1)], &options),
        Error::SignerNotFound {
            signer: 1,
            signers: 1
        }
    );
    let nested = SignerPath::signer(0).countersignature(0);
    assert_eq!(
        countersign_error(&jws, &[nested], &options),
        Error::SignerNotFound {
            signer: 0,
            signers: 0
        }
    );
}

#[test]
fn options_about_the_content_are_refused() {
    let jws = with_headers(HEADER, None);
    let request = jades::content_time_stamp_request(
        Payload::Attached(PAYLOAD),
        &Options::default(),
        DigestAlgorithm::Sha256,
        None,
        &mut FixedRng(0x91),
    )
    .unwrap();
    let stamped = Options::default().content_time_stamp(token("bt-jades-ct", &request));
    for (options, attribute) in [
        (Options::default().content_type("text/plain"), "cty"),
        (Options::default().unencoded_payload(), "b64"),
        (stamped, "adoTst"),
    ] {
        assert_eq!(
            countersign_error(&jws, &[SignerPath::signer(0)], &options),
            Error::NotInCountersignature { attribute }
        );
    }
}

#[test]
fn a_defect_on_the_path_of_a_target_is_refused() {
    let undated = r#"{"alg":"ES256","x5t#S256":"AAAA"}"#;
    let options = Options::default();
    let jws = with_headers(undated, None);
    assert_eq!(
        countersign_error(&jws, &[SignerPath::signer(0)], &options),
        Error::DefectiveSignature {
            signature: 0,
            defect: Defect::NoSigningTime
        }
    );
    let header = format!(r#"{{"etsiU":[{}]}}"#, csig(undated));
    let jws = with_headers(HEADER, Some(&header));
    let nested = SignerPath::signer(0).countersignature(0);
    assert_eq!(
        countersign_error(&jws, &[nested], &options),
        Error::DefectiveSignature {
            signature: 0,
            defect: Defect::NoSigningTime
        }
    );
    assert!(
        Jws::open(&jws)
            .unwrap()
            .countersign(
                &[SignerPath::signer(0)],
                &common::certificate("signer-ecdsa"),
                ES256,
                SigningTime::from_unix_seconds(TIME).unwrap(),
                &options,
            )
            .is_ok()
    );
}

#[test]
fn an_http_headers_sig_d_is_not_countersigned() {
    let jws = with_headers(
        r#"{"alg":"RS256","iat":1792584000,"x5t#S256":"AAAA","crit":["sigD"],"sigD":{"mId":"http://uri.etsi.org/19182/HttpHeaders","pars":["(request-target)"]}}"#,
        None,
    );
    assert_eq!(
        countersign_error(&jws, &[SignerPath::signer(0)], &Options::default()),
        Error::HttpHeadersSigD { signature: 0 }
    );
}

#[test]
fn etsiu_in_the_protected_header_is_a_defect_and_not_countersigned() {
    let protected = format!(
        r#"{{"alg":"RS256","iat":1792584000,"x5t#S256":"AAAA","etsiU":["{}"]}}"#,
        b64url(br#"{"x-a":1}"#)
    );
    let jws = with_headers(&protected, None);
    let opened = Jws::open(&jws).unwrap();
    assert_eq!(opened.signatures()[0].defects(), [Defect::SignedComponents]);
    assert_eq!(
        countersign_error(&jws, &[SignerPath::signer(0)], &Options::default()),
        Error::DefectiveSignature {
            signature: 0,
            defect: Defect::SignedComponents
        }
    );
}

#[test]
fn compact_and_flattened_csig_of_dss_read_as_countersignatures() {
    for (file, alg, compact) in [
        ("dss-general-rsa-countersign.json", "ES256", true),
        ("dss-flattened-pss-countersign.json", "RS256", false),
    ] {
        let jws = Jws::open(&common::read(&format!("jades/{file}"))).unwrap();
        let signature = &jws.signatures()[0];
        let [countersignature] = signature.countersignatures() else {
            panic!("{file}: not one countersignature");
        };
        assert_eq!(countersignature.alg(), Some(alg), "{file}");
        assert_eq!(countersignature.defects(), [], "{file}");
        assert_eq!(signature.defects(), [], "{file}");
        assert_eq!(
            countersignature.certificates()[0],
            common::certificate(if alg == "ES256" {
                "signer-ecdsa"
            } else {
                "signer-rsa"
            }),
            "{file}"
        );
        let component = signature
            .components()
            .iter()
            .find(|c| c.name() == Some("cSig"))
            .unwrap();
        let text = String::from_utf8(component.json().to_vec()).unwrap();
        assert_eq!(text.starts_with(r#"{"cSig":""#), compact, "{file}");
    }
}

#[test]
fn a_csig_that_is_not_a_compact_or_flattened_jws_refuses_the_jws() {
    for (component, reason) in [
        (r#"{"cSig":1}"#, "csig is neither a string nor an object"),
        (r#"{"cSig":{"signatures":[]}}"#, "csig is a general jws"),
        (r#"{"cSig":"e30.AAAA"}"#, "compact jws has not three parts"),
    ] {
        let header = format!(r#"{{"etsiU":[{component}]}}"#);
        assert_eq!(
            Jws::open(&with_headers(HEADER, Some(&header))).unwrap_err(),
            Error::MalformedJws { reason },
            "{component}"
        );
    }
    let header = format!(r#"{{"etsiU":["{}"]}}"#, b64url(br#"{"cSig":{"x":1}}"#));
    assert_eq!(
        Jws::open(&with_headers(HEADER, Some(&header))).unwrap_err(),
        Error::MalformedJws {
            reason: "signature has no value"
        }
    );
}
