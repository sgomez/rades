//! What `Jws::validate` finds of the certificate a signature binds.

use crate::common;
use crate::jades_validate::{
    NOW, TIME, b64url, certificate_members, findings, unsupported, validate, with_headers,
};

use base64ct::{Base64, Encoding as _};
use rades::jades::{self, Jws, Options, Payload, Serialization};
use rades::validation::{Context, FindingKind, Material, SubIndication};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};
use sha2::Digest as _;

fn x5c(signers: &[&str]) -> String {
    let certificates = signers.iter().map(|signer| {
        let der = common::certificate_der(signer);
        format!("\"{}\"", Base64::encode_string(&der))
    });
    format!(r#""x5c":[{}]"#, certificates.collect::<Vec<_>>().join(","))
}

fn x5t_s256(signer: &str) -> String {
    let digest = sha2::Sha256::digest(common::certificate_der(signer));
    format!(r#""x5t#S256":"{}""#, b64url(&digest))
}

/// A signature of `signer-rsa` whose protected header has `alg`, `iat` and these members.
fn signed(members: &[String], unprotected: &str) -> Vec<u8> {
    let common = format!(r#""alg":"RS256","iat":{TIME}"#);
    let members = [&[common], members].concat().join(",");
    with_headers(&members, unprotected)
}

fn assert_reproduction(name: &str, jws: &[u8]) {
    common::assert_golden(&format!("jades/flattened-rs256-{name}.json"), jws);
}

const RSA: &str = "signer-rsa";
const UNIDENTIFIED: FindingKind = FindingKind::NoSigningCertificateFound;

#[test]
fn a_digest_of_another_certificate_leaves_the_signer_unidentified_but_verified() {
    let jws = signed(&[x5t_s256("signer-ecdsa"), x5c(&[RSA])], "");
    assert_eq!(findings(&jws), [UNIDENTIFIED]);
    assert_eq!(
        UNIDENTIFIED.sub_indication(),
        Some(SubIndication::NoSigningCertificateFound)
    );
    assert_reproduction("other-certificate-digest", &jws);
}

#[test]
fn a_digest_with_no_certificate_behind_it_leaves_the_signer_unidentified() {
    let jws = signed(&[x5t_s256(RSA)], "");
    let report = validate(&jws, &Context::new(NOW));
    assert_eq!(findings(&jws), [UNIDENTIFIED]);
    assert_eq!(report.summary().signing_certificate(), None);
    assert_reproduction("no-certificate", &jws);
}

#[test]
fn an_x5c_that_holds_no_certificate_leaves_the_signer_unidentified() {
    let jws = signed(&[r#""x5c":["AAAA"]"#.to_owned()], "");
    assert_eq!(findings(&jws), [UNIDENTIFIED]);
}

#[test]
fn a_signed_x5c_alone_identifies_its_first_certificate() {
    assert_eq!(findings(&signed(&[x5c(&[RSA, "intermediate"])], "")), []);
}

#[test]
fn a_signed_digest_finds_its_certificate_wherever_the_signature_carries_it() {
    let certificate = Base64::encode_string(&common::certificate_der(RSA));
    let component = |json: String| format!(r#""etsiU":["{}"]"#, b64url(json.as_bytes()));
    for (members, unprotected) in [
        (vec![x5t_s256(RSA), x5c(&["intermediate", RSA])], String::new()),
        (vec![x5t_s256(RSA)], x5c(&["intermediate", RSA])),
        (
            vec![x5t_s256(RSA)],
            component(format!("{{{}}}", x5c(&["intermediate", RSA]))),
        ),
        (
            vec![x5t_s256(RSA)],
            component(format!(r#"{{"xVals":[{{"x509Cert":{{"val":"{certificate}"}}}}]}}"#)),
        ),
    ] {
        let jws = signed(&members, &unprotected);
        assert_eq!(findings(&jws), [], "{unprotected}");
        let report = validate(&jws, &Context::new(NOW));
        let expected = common::certificate(RSA);
        assert_eq!(report.summary().signing_certificate(), Some(&expected));
    }
}

#[test]
fn x5t_o_and_sig_x5ts_are_matched_with_their_own_digest_algorithm() {
    let der = common::certificate_der(RSA);
    let digests = [
        ("sha-384", sha2::Sha384::digest(&der).to_vec()),
        ("S512", sha2::Sha512::digest(&der).to_vec()),
        ("sha3-256", sha3::Sha3_256::digest(&der).to_vec()),
        ("S3-384", sha3::Sha3_384::digest(&der).to_vec()),
        ("sha3-512", sha3::Sha3_512::digest(&der).to_vec()),
        ("S224", sha2::Sha224::digest(&der).to_vec()),
    ];
    for (name, digest) in digests {
        for (value, expected) in [(digest, vec![]), (vec![0; 32], vec![UNIDENTIFIED])] {
            let digest = format!(r#"{{"digAlg":"{name}","digVal":"{}"}}"#, b64url(&value));
            for member in [
                format!(r#""x5t#o":{digest}"#),
                format!(r#""sigX5ts":[{digest},{{"digAlg":"S256","digVal":"AAAA"}}]"#),
            ] {
                assert_eq!(findings(&signed(&[member, x5c(&[RSA])], "")), expected, "{name}");
            }
        }
    }
}

#[test]
fn a_digest_rades_does_not_compute_is_unsupported() {
    let x5t_o = r#""x5t#o":{"digAlg":"urn:other","digVal":"AAAA"}"#.to_owned();
    let expected = unsupported(Material::SigningCertificateReference, "urn:other");
    assert_eq!(findings(&signed(&[x5t_o, x5c(&[RSA])], "")), [expected]);
}

#[test]
fn a_certificate_that_no_signed_parameter_binds_is_reported() {
    let unbound = [FindingKind::NoSigningCertificateReference];
    assert_eq!(findings(&signed(&[], &x5c(&[RSA]))), unbound);
    let unsigned = format!("{},{}", x5t_s256("signer-ecdsa"), x5c(&[RSA]));
    assert_eq!(findings(&signed(&[], &unsigned)), unbound);
}

#[test]
fn sig_x5ts_beside_another_digest_is_a_repeated_reference() {
    let digest = b64url(&sha2::Sha256::digest(common::certificate_der(RSA)));
    let sig_x5ts = format!(r#""sigX5ts":[{{"digAlg":"S256","digVal":"{digest}"}}]"#);
    let jws = signed(&[x5t_s256(RSA), sig_x5ts, x5c(&[RSA])], "");
    assert_eq!(findings(&jws), [FindingKind::SeveralSigningCertificateReferences]);
}

/// The `kid` rades writes for a signer: the base64 of its DER `IssuerSerial`.
fn kid(signer: &str) -> String {
    let pending = jades::sign(
        Payload::Attached(b"hello"),
        Serialization::Compact,
        &common::certificate(signer),
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        SigningTime::from_unix_seconds(TIME).unwrap(),
        &Options::default().key_identifier(),
    )
    .unwrap();
    let value = common::sign_ecdsa(signer, &pending.data_to_sign()[0]);
    let jws = Jws::open(&pending.complete(&[value]).unwrap()).unwrap();
    jws.signatures()[0].kid().unwrap().to_owned()
}

#[test]
fn a_kid_of_another_certificate_is_only_a_warning() {
    let kid = format!(r#""kid":"{}""#, kid("signer-ecdsa"));
    let certificate = certificate_members(RSA);
    let jws = signed(&[kid.clone(), certificate.clone()], "");
    assert_eq!(findings(&jws), [FindingKind::KeyIdentifierMismatch]);
    assert_eq!(FindingKind::KeyIdentifierMismatch.sub_indication(), None);
    assert_reproduction("other-kid", &jws);

    let opaque = signed(&[r#""kid":"key-1""#.to_owned(), certificate.clone()], "");
    assert_eq!(findings(&opaque), []);
    assert_eq!(findings(&signed(&[certificate], &kid)), [], "an unsigned kid is no claim");
}
