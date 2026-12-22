//! Each `ES*` verifies only on the curve it names (RFC 7518, section 3.4).

use crate::common;
use crate::jades_validate::{NOW, TIME, b64url, certificate_members, findings, kinds, validate};

use rades::validation::{Context, FindingKind, SignedObject};
use sha2::Digest as _;

/// A flattened JWS over `hello` whose value is sound for the hash of `alg` and the key of `signer`,
/// raw as RFC 7518 writes it or in DER.
fn signed(alg: &str, signer: &str, members: &str, order_len: usize, raw: bool) -> Vec<u8> {
    let header = format!(r#"{{"alg":"{alg}","iat":{TIME},{members}}}"#);
    let (protected, payload) = (b64url(header.as_bytes()), b64url(b"hello"));
    let input = format!("{protected}.{payload}");
    let digest = match alg {
        "ES256" => sha2::Sha256::digest(&input).to_vec(),
        "ES384" => sha2::Sha384::digest(&input).to_vec(),
        _ => sha2::Sha512::digest(&input).to_vec(),
    };
    let mut value = common::sign_ecdsa_prehash(signer, &digest);
    if raw {
        value = common::cms::children(&value)
            .iter()
            .flat_map(|integer| {
                let bytes = common::split(integer).1;
                let bytes = bytes.strip_prefix(&[0]).unwrap_or(bytes);
                [vec![0; order_len - bytes.len()], bytes.to_vec()].concat()
            })
            .collect();
    }
    format!(
        r#"{{"payload":"{payload}","protected":"{protected}","signature":"{}"}}"#,
        b64url(&value)
    )
    .into_bytes()
}

fn not_verified() -> [FindingKind; 2] {
    let object = SignedObject::SigningInput;
    [
        FindingKind::HashFailure { object },
        FindingKind::SigCryptoFailure,
    ]
}

#[test]
fn an_es_identifier_verifies_only_on_its_curve() {
    for (alg, named) in [
        ("ES256", "signer-ecdsa"),
        ("ES384", "signer-ecdsa-p384"),
        ("ES512", "signer-ecdsa-p521"),
    ] {
        for (signer, order_len) in [
            ("signer-ecdsa", 32),
            ("signer-ecdsa-p384", 48),
            ("signer-ecdsa-p521", 66),
        ] {
            let jws = signed(alg, signer, &certificate_members(signer), order_len, true);
            if signer == named {
                assert_eq!(findings(&jws), [], "{alg}");
            } else {
                assert_eq!(findings(&jws), not_verified(), "{alg} with {signer}");
            }
        }
    }
    let members = certificate_members("signer-ecdsa-p384");
    let jws = signed("ES256", "signer-ecdsa-p384", &members, 48, true);
    common::assert_golden("jades/flattened-es256-p384-key.json", &jws);
}

#[test]
fn a_brainpool_key_does_not_verify_an_es_identifier() {
    let signer = "signer-ecdsa-brainpool";
    for raw in [true, false] {
        let jws = signed("ES256", signer, &certificate_members(signer), 32, raw);
        assert_eq!(findings(&jws), not_verified(), "raw: {raw}");
    }
}

#[test]
fn a_certificate_an_ed25519_ca_issued_only_lacks_its_chain() {
    use base64ct::{Base64, Encoding as _};
    let signer = "signer-ed25519-issued";
    let ca = Base64::encode_string(&common::certificate_der("intermediate-ed25519"));
    let members = certificate_members(signer).replace("\"]", &format!(r#"","{ca}"]"#));
    let jws = signed("ES256", signer, &members, 32, true);
    assert_eq!(kinds(&validate(&jws, &Context::new(NOW))), []);
    common::assert_golden("jades/flattened-es256-ed25519-issued.json", &jws);
}
