//! `jades::Jws::open` over the JWS rades signs: each serialization reads back what was signed.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rades::jades::{ClaimedTime, Jws, Options, Payload, Serialization};
use rades::{Certificate, DigestAlgorithm, SignatureAlgorithm, SignatureValue, SigningTime};
use sha2::Digest as _;

const PAYLOAD: &[u8] = b"Hello, JAdES!\n";
const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ES256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);

fn sign(serialization: Serialization, signer: &str, algorithm: SignatureAlgorithm) -> Vec<u8> {
    let pending = rades::jades::sign(
        Payload::Attached(PAYLOAD),
        serialization,
        &common::certificate(signer),
        algorithm,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        &Options::default(),
    )
    .unwrap();
    let data = &pending.data_to_sign()[0];
    let value = match algorithm {
        SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1_bytes(signer, data),
        SignatureAlgorithm::RsaPss(_) => common::sign_rsa_pss_bytes(signer, data),
        SignatureAlgorithm::Ed25519 => common::sign_ed25519_bytes(signer, data),
        _ => common::sign_ecdsa_der(signer, data),
    };
    pending.complete(&[SignatureValue::new(value)]).unwrap()
}

/// The signature value a JWS carries, as its base64url decodes.
fn value_of(jws: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(jws).unwrap();
    let encoded = match text.rsplit_once(r#""signature":""#) {
        Some((_, rest)) => rest.split('"').next().unwrap(),
        None => text.rsplit('.').next().unwrap(),
    };
    Base64UrlUnpadded::decode_vec(encoded).unwrap()
}

#[test]
fn each_serialization_opens_as_itself_with_its_payload() {
    for serialization in [
        Serialization::Compact,
        Serialization::Flattened,
        Serialization::General,
    ] {
        let jws = Jws::open(&sign(serialization, "signer-rsa", RS256)).unwrap();
        assert_eq!(jws.serialization(), serialization);
        assert_eq!(jws.payload(), Some(PAYLOAD), "{serialization:?}");
        assert_eq!(jws.signatures().len(), 1, "{serialization:?}");
    }
}

#[test]
fn every_signed_jws_reads_back_what_was_signed() {
    use DigestAlgorithm::{Sha256, Sha384, Sha512};
    use SignatureAlgorithm::{Ecdsa, RsaPkcs1v15, RsaPss};
    for serialization in [
        Serialization::Compact,
        Serialization::Flattened,
        Serialization::General,
    ] {
        for (signer, algorithm, alg) in [
            ("signer-rsa", RsaPkcs1v15(Sha256), "RS256"),
            ("signer-rsa", RsaPkcs1v15(Sha384), "RS384"),
            ("signer-rsa", RsaPkcs1v15(Sha512), "RS512"),
            ("signer-rsa", RsaPss(Sha256), "PS256"),
            ("signer-rsa", RsaPss(Sha384), "PS384"),
            ("signer-rsa", RsaPss(Sha512), "PS512"),
            ("signer-ecdsa", Ecdsa(Sha256), "ES256"),
            ("signer-ecdsa-p384", Ecdsa(Sha384), "ES384"),
            ("signer-ecdsa-p521", Ecdsa(Sha512), "ES512"),
            ("signer-ed25519", SignatureAlgorithm::Ed25519, "EdDSA"),
        ] {
            let bytes = sign(serialization, signer, algorithm);
            let jws = Jws::open(&bytes).unwrap();
            let signature = &jws.signatures()[0];
            let der = common::certificate_der(signer);
            let case = format!("{serialization:?} {alg}");
            assert_eq!(signature.alg(), Some(alg), "{case}");
            assert_eq!(signature.algorithm(), Some(algorithm), "{case}");
            assert_eq!(
                signature.certificates(),
                [Certificate::from_der(&der).unwrap()],
                "{case}"
            );
            assert_eq!(
                signature.x5t_s256().as_deref(),
                Some(&sha2::Sha256::digest(&der)[..]),
                "{case}"
            );
            assert_eq!(
                signature.signing_time(),
                Some(ClaimedTime::Iat(
                    SigningTime::from_unix_seconds(TIME).unwrap()
                )),
                "{case}"
            );
            assert_eq!(signature.signature_value(), value_of(&bytes), "{case}");
            assert_eq!(jws.payload(), Some(PAYLOAD), "{case}");
        }
    }
}

#[test]
fn the_golden_vectors_open() {
    for entry in std::fs::read_dir(common::path("jades")).unwrap() {
        let path = entry.unwrap().path();
        let Some(extension) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if !matches!(extension, "jws" | "json") {
            continue;
        }
        let jws = Jws::open(&std::fs::read(&path).unwrap()).unwrap();
        let name = path.file_name().unwrap().to_str().unwrap();
        let (expected, signatures) = match name.trim_start_matches("dss-").split('-').next() {
            Some("compact") => (Serialization::Compact, 1),
            Some("flattened") => (Serialization::Flattened, 1),
            Some("cosign") => (Serialization::General, 2),
            // That of the JWS countersigned or stamped, which `dss_jades_countersign` and
            // `dss_jades_signature_time_stamp` open.
            Some("countersign" | "augment") => continue,
            _ => (Serialization::General, 1),
        };
        assert_eq!(jws.serialization(), expected, "{name}");
        assert_eq!(jws.signatures().len(), signatures, "{name}");
    }
}

#[test]
fn the_protected_header_reads_back_as_written() {
    let bytes = sign(Serialization::Flattened, "signer-ecdsa", ES256);
    let jws = Jws::open(&bytes).unwrap();
    let signature = &jws.signatures()[0];
    let protected = signature.protected_header();
    assert!(protected.starts_with(br#"{"alg":"ES256","iat":1792584000,"x5t#S256":""#));
    assert_eq!(signature.header_member("alg"), Some(&br#""ES256""#[..]));
    assert_eq!(signature.header_member("iat"), Some(&b"1792584000"[..]));
    assert_eq!(signature.header_member("etsiU"), None);
    assert_eq!(signature.unprotected_header(), None);
    assert_eq!(signature.components(), []);
    assert_eq!(signature.kid(), None);
    assert_eq!(signature.content_type(), None);
    assert_eq!(signature.x5t_o(), None);
    assert_eq!(signature.sig_x5ts(), []);
    assert_eq!(signature.expires(), None);
    assert_eq!(signature.not_before(), None);
}
