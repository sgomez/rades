//! What names an explicit signature policy, and how CAdES writes it.

use crate::common;

use rades::cades::{self, Content, Options};
use rades::{
    DigestAlgorithm, Error, ExplicitPolicy, ObjectIdentifier, PolicyHashAlgorithm,
    PolicyIdentifier, PolicyQualifier, SignatureAlgorithm, SigningTime,
};

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const SIGNING_TIME: u64 = 1_792_584_000;
const AGE_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.724.1.3.1.1.2.1.9");
const AGE_URL: &str = "https://sede.administracion.gob.es/politica_de_firma_anexo_1.pdf";
const FACTURAE_V3_1_URI: &str = "http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf";

fn sign(policy: ExplicitPolicy) -> Result<cades::PendingSignature, Error> {
    cades::sign(
        Content::Detached(b"content"),
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &Options::default().signature_policy(policy),
    )
}

fn named(identifier: PolicyIdentifier) -> ExplicitPolicy {
    let age = ExplicitPolicy::age_v1_9();
    age.qualifiers().iter().cloned().fold(
        ExplicitPolicy::new(identifier, age.hash_algorithm(), age.hash().to_vec()),
        ExplicitPolicy::qualifier,
    )
}

#[test]
fn a_policy_named_by_a_uri_alone_is_refused_in_phase_1() {
    let error = sign(named(PolicyIdentifier::Uri(FACTURAE_V3_1_URI.to_owned()))).unwrap_err();
    assert_eq!(error, Error::PolicyWithoutOid);
    assert_eq!(
        error.to_string(),
        "signature policy has no object identifier"
    );
}

#[test]
fn a_policy_named_by_an_oid_and_a_uri_writes_the_oid() {
    let both = sign(named(PolicyIdentifier::Both {
        oid: AGE_OID,
        uri: AGE_URL.to_owned(),
    }))
    .unwrap();
    let oid = sign(ExplicitPolicy::age_v1_9()).unwrap();
    assert_eq!(
        both.data_to_sign()[0].bytes(),
        oid.data_to_sign()[0].bytes()
    );
}

#[test]
fn the_age_policy_is_named_by_its_oid_with_its_spuri() {
    let policy = ExplicitPolicy::age_v1_9();
    assert_eq!(policy.identifier(), &PolicyIdentifier::Oid(AGE_OID));
    assert_eq!(policy.hash_algorithm(), PolicyHashAlgorithm::Sha1);
    assert_eq!(
        policy.qualifiers(),
        [PolicyQualifier::Spuri(AGE_URL.to_owned())]
    );
}

#[test]
fn an_identifier_gives_its_oid_and_its_uri() {
    let uri = PolicyIdentifier::Uri(FACTURAE_V3_1_URI.to_owned());
    assert_eq!(uri.oid(), None);
    assert_eq!(uri.uri(), Some(FACTURAE_V3_1_URI));
    let both = PolicyIdentifier::Both {
        oid: AGE_OID,
        uri: FACTURAE_V3_1_URI.to_owned(),
    };
    assert_eq!(both.oid(), Some(AGE_OID));
    assert_eq!(both.uri(), Some(FACTURAE_V3_1_URI));
    assert_eq!(PolicyIdentifier::from(AGE_OID).oid(), Some(AGE_OID));
    assert_eq!(PolicyIdentifier::from(AGE_OID).uri(), None);
}
