use super::response::ResponderId;
use super::{ID_NONCE, OcspResponse};
use crate::Certificate;
use crate::validation::{Digested, HashFunction, Scheme, Verification, verify};

fn response(name: &str) -> OcspResponse {
    let path = format!("{}/tests/ocsp/{name}.ocsp", env!("CARGO_MANIFEST_DIR"));
    OcspResponse::from_der(&std::fs::read(path).unwrap()).unwrap()
}

fn intermediate() -> Certificate {
    let path = format!("{}/tests/pki/intermediate.crt", env!("CARGO_MANIFEST_DIR"));
    Certificate::from_pem(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_signature_is_over_the_signed_part() {
    let response = response("good");
    assert_eq!(
        response.signature_algorithm().oid.to_string(),
        "1.2.840.10045.4.3.3"
    );

    let verification = verify(
        &intermediate(),
        Scheme::Ecdsa(HashFunction::Sha384),
        &Digested::new(response.signed_part()),
        response.signature(),
    );

    assert!(matches!(verification, Verification::Verified));
}

#[test]
fn judging_has_the_responder_its_certificates_and_the_extensions() {
    let by_name = response("good");
    assert_eq!(
        by_name.responder(),
        &ResponderId::Name(intermediate().inner().tbs_certificate().subject().clone())
    );
    assert_eq!(by_name.certificates(), []);
    assert_eq!(by_name.extensions()[0].extn_id, ID_NONCE);
    assert_eq!(by_name.singles[0].entry.extensions(), []);

    let by_key = response("no-nonce");
    assert!(matches!(by_key.responder(), ResponderId::KeyHash(hash) if hash.len() == 20));
    assert_eq!(by_key.certificates(), [intermediate()]);
}
