//! Certificates with a type of key rades does not verify with.

use crate::cades_validate::{NOW, kinds, oid, validate};
use crate::common;

use common::legacy::{Hash, Scheme, sign};
use rades::validation::{Context, FindingKind, Material};

const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const RSASSA_PSS: &str = "1.2.840.113549.1.1.10";

/// The key of `signer-rsa` is renamed as one restricted to PSS.
#[test]
fn a_key_of_an_unknown_type_is_named_as_unsupported_and_is_no_failure() {
    let signature = sign("signer-rsa", Scheme::Pkcs1, Hash::Sha256, b"hello");
    let certificate = common::certificate_der("signer-rsa");
    let spki = common::certificate_spki("signer-rsa");
    let renamed = common::substitute(&spki, &oid(RSA_ENCRYPTION), &oid(RSASSA_PSS));
    let renamed = common::substitute(&certificate, &spki, &renamed);
    let signature = common::substitute(&signature, &certificate, &renamed);
    // The signature still references the certificate as it was.
    assert_eq!(
        kinds(&validate(&signature, &Context::new(NOW))),
        [
            FindingKind::NoSigningCertificateFound,
            FindingKind::UnsupportedAlgorithm {
                material: Material::SignatureValue,
                algorithm: RSASSA_PSS.to_owned(),
            }
        ]
    );
}
