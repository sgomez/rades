//! `adoTst` (TS 119 182-1, section 5.2.6): a time stamp over the payload, requested, checked,
//! signed into the protected header and read back.

use crate::common;

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use common::FixedRng;
use common::tsa::token;
use rades::jades::{self, Jws, Options, Payload, Serialization};
use rades::time_stamp::TimeStampToken;
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};
use sha2::Digest as _;

const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const HELLO: &[u8] = b"Hello, JAdES!\n";

fn request(payload: Payload<'_>, options: &Options) -> rades::time_stamp::TimeStampRequest {
    jades::content_time_stamp_request(
        payload,
        options,
        DigestAlgorithm::Sha256,
        None,
        &mut FixedRng(0x91),
    )
    .unwrap()
}

fn sign(
    payload: Payload<'_>,
    serialization: Serialization,
    options: &Options,
) -> Result<Vec<u8>, Error> {
    let pending = jades::sign(
        payload,
        serialization,
        &common::certificate("signer-rsa"),
        RS256,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        options,
    )?;
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value])
}

fn attached_token() -> TimeStampToken {
    token(
        "bt-jades-ct",
        &request(Payload::Attached(HELLO), &Options::default()),
    )
}

fn adotst(jws: &Jws) -> String {
    String::from_utf8(
        jws.signatures()[0]
            .header_member("adoTst")
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

#[test]
fn the_request_is_over_the_base64url_of_the_payload() {
    let token = attached_token();
    let expected = sha2::Sha256::digest(Base64UrlUnpadded::encode_string(HELLO));
    assert_eq!(token.imprint().digest(), expected.as_slice());
}

#[test]
fn a_detached_payload_is_stamped_as_an_attached_one() {
    let attached = request(Payload::Attached(HELLO), &Options::default());
    let detached = request(Payload::Detached(HELLO), &Options::default());
    assert_eq!(attached.as_bytes(), detached.as_bytes());
}

#[test]
fn an_unencoded_payload_is_stamped_as_its_own_bytes() {
    let options = Options::default().unencoded_payload();
    let token = token(
        "bt-jades-ct-unencoded",
        &request(Payload::Attached(HELLO), &options),
    );
    assert_eq!(
        token.imprint().digest(),
        sha2::Sha256::digest(HELLO).as_slice()
    );
}

#[test]
fn the_token_is_signed_into_the_protected_header_and_read_back() {
    let token = attached_token();
    let options = Options::default().content_time_stamp(token.clone());
    for serialization in [
        Serialization::Compact,
        Serialization::Flattened,
        Serialization::General,
    ] {
        let jws =
            Jws::open(&sign(Payload::Attached(HELLO), serialization, &options).unwrap()).unwrap();
        let signature = &jws.signatures()[0];
        assert_eq!(
            adotst(&jws),
            format!(
                r#"{{"tstTokens":[{{"val":"{}"}}]}}"#,
                Base64::encode_string(token.as_bytes())
            )
        );
        assert_eq!(signature.content_time_stamps(), vec![token.clone()]);
        assert_eq!(signature.defects(), []);
        let header = String::from_utf8(signature.protected_header().to_vec()).unwrap();
        assert!(header.contains("\"adoTst\""), "{header}");
    }
}

#[test]
fn an_unencoded_payload_takes_a_token_over_its_bytes() {
    let token = token(
        "bt-jades-ct-unencoded",
        &request(
            Payload::Attached(HELLO),
            &Options::default().unencoded_payload(),
        ),
    );
    let options = Options::default()
        .unencoded_payload()
        .content_time_stamp(token.clone());
    let jws =
        Jws::open(&sign(Payload::Attached(HELLO), Serialization::Flattened, &options).unwrap())
            .unwrap();
    assert_eq!(jws.signatures()[0].content_time_stamps(), vec![token]);
}

#[test]
fn a_token_over_other_content_is_refused() {
    let foreign = common::read("tsa/other.tsr");
    let token = rades::time_stamp::TimeStampRequest::new(
        DigestAlgorithm::Sha256,
        &sha2::Sha256::digest(common::read("dss/hello.txt")),
        None,
        &mut FixedRng(0x91),
    )
    .unwrap()
    .check(&foreign)
    .unwrap();
    let options = Options::default().content_time_stamp(token);
    let error = sign(Payload::Attached(HELLO), Serialization::Compact, &options).unwrap_err();
    assert!(
        matches!(error, Error::ContentTimeStampMismatch),
        "{error:?}"
    );
}

#[test]
fn a_response_to_another_request_is_refused_by_the_check() {
    let request = request(Payload::Attached(HELLO), &Options::default());
    let error = request.check(&common::read("tsa/other.tsr")).unwrap_err();
    assert!(matches!(error, Error::TimeStamp(_)), "{error:?}");
}

#[test]
fn no_token_leaves_adotst_out() {
    let bytes = sign(
        Payload::Attached(HELLO),
        Serialization::Compact,
        &Options::default(),
    )
    .unwrap();
    let jws = Jws::open(&bytes).unwrap();
    assert_eq!(jws.signatures()[0].header_member("adoTst"), None);
    assert_eq!(jws.signatures()[0].content_time_stamps(), none());
}

fn none() -> Vec<TimeStampToken> {
    Vec::new()
}

fn opened(header: &str) -> Jws {
    let text = format!(
        "{}.{}.{}",
        Base64UrlUnpadded::encode_string(header.as_bytes()),
        Base64UrlUnpadded::encode_string(b"x"),
        Base64UrlUnpadded::encode_string(b"v")
    );
    Jws::open(text.as_bytes()).unwrap()
}

#[test]
fn a_token_in_either_base64_alphabet_is_read() {
    let token = attached_token();
    for encoded in [
        Base64::encode_string(token.as_bytes()),
        Base64UrlUnpadded::encode_string(token.as_bytes()),
    ] {
        let jws = opened(&format!(
            r#"{{"alg":"RS256","adoTst":{{"tstTokens":[{{"val":"{encoded}"}}]}}}}"#
        ));
        assert_eq!(
            jws.signatures()[0].content_time_stamps(),
            vec![token.clone()]
        );
    }
}

#[test]
fn what_is_not_a_token_stays_raw() {
    for adotst in [
        r#"{"tstTokens":[{"val":"AAAA"}]}"#,
        r#"{"tstTokens":[{"val":"not base64!"}]}"#,
        r#"{"tstTokens":[{}]}"#,
        r#"{"tstTokens":[]}"#,
        r#"{"tstTokens":"x"}"#,
        r"[]",
    ] {
        let jws = opened(&format!(r#"{{"alg":"RS256","adoTst":{adotst}}}"#));
        let signature = &jws.signatures()[0];
        assert_eq!(signature.content_time_stamps(), none(), "{adotst}");
        assert_eq!(signature.header_member("adoTst"), Some(adotst.as_bytes()));
    }
}

#[test]
fn a_payload_of_references_takes_no_content_time_stamp() {
    let references = [jades::Reference::new("hello.txt", HELLO)];
    for mechanism in [
        jades::Mechanism::ObjectIdByUri,
        jades::Mechanism::ObjectIdByUriHash,
    ] {
        let payload = Payload::References {
            mechanism,
            references: &references,
        };
        let error = jades::content_time_stamp_request(
            payload,
            &Options::default(),
            DigestAlgorithm::Sha256,
            None,
            &mut FixedRng(0x91),
        )
        .unwrap_err();
        assert!(
            matches!(error, Error::ContentTimeStampWithSigD),
            "{error:?}"
        );
        let options = Options::default().content_time_stamp(attached_token());
        let error = sign(payload, Serialization::Flattened, &options).unwrap_err();
        assert!(
            matches!(error, Error::ContentTimeStampWithSigD),
            "{error:?}"
        );
    }
}
