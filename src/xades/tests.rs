//! What the public API cannot reach: a new root that binds the prefixes of the signature.

use super::{Detached, Options, Root, sign_detached_in_root};
use crate::xml::DSIG;
use crate::{Certificate, DigestAlgorithm, SignatureAlgorithm, SigningTime};

#[test]
fn a_new_root_that_binds_ds_spares_the_signature_its_declaration() {
    let certificate =
        Certificate::from_pem(include_str!("../../tests/pki/signer-rsa.crt")).unwrap();
    let pending = sign_detached_in_root(
        Root::in_namespace("ds:Signatures", DSIG),
        &[Detached::from_bytes("a.txt", "text/plain", b"a")],
        &certificate,
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        SigningTime::from_unix_seconds(1_792_584_000).unwrap(),
        &Options::default(),
    )
    .unwrap();
    let xml = String::from_utf8(pending.unsigned()).unwrap();
    assert!(xml.contains("<ds:Signatures xmlns:ds="), "{xml}");
    assert!(!xml.contains("<ds:Signature xmlns:ds="), "{xml}");
}
