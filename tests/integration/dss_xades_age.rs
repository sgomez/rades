//! Golden vectors of the AGE 1.9 recipe, the cases `VALIDe` accepted (#254) and the operations on
//! them; `oracles/dss` validates every signature in them and `oracles/autofirma` verifies them.

use crate::common;

use common::tsa::stamp_xml;
use rades::cades::SignerPath;
use rades::xades::{
    AgeOptions, AgePackaging, Canonicalization, CountersignatureForm, Document, EnvelopedForm,
    Options,
};
use rades::{
    CommitmentType, CommitmentTypeIndication, DigestAlgorithm, SignatureAlgorithm,
    SignerAttributesV2, SignerLocation, SigningTime,
};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ECDSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);

fn time(hours: u64) -> SigningTime {
    SigningTime::from_unix_seconds(SIGNING_TIME + hours * 3600).unwrap()
}

fn sign(name: &str, input: &str, packaging: AgePackaging<'_>, options: &AgeOptions) -> Vec<u8> {
    let pending = Document::open(&common::read(input))
        .unwrap()
        .sign_age(
            packaging,
            "text/xml",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(0),
            options,
        )
        .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let signed = pending.complete(&[value]).unwrap();
    common::assert_golden(&format!("xades/{name}.xml"), &signed);
    signed
}

fn golden(name: &str, signed: &[u8], from: &[u8], to: &[u8]) {
    let changed = common::replace(signed, from, to);
    common::assert_golden(&format!("xades/{name}.xml"), &changed);
}

fn open() -> Vec<u8> {
    sign(
        "age-enveloped-open",
        "xades/document.xml",
        AgePackaging::Enveloped(EnvelopedForm::Open),
        &AgeOptions::default(),
    )
}

#[test]
fn an_enveloped_signature_with_role_place_and_commitment_matches_its_golden_vectors() {
    let options = AgeOptions::default()
        .production_place(SignerLocation::new().country("ES").locality("Testville"))
        .signer_attributes(SignerAttributesV2::claimed_roles(["emisor"]))
        .commitment_type(CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin));
    let signed = sign(
        "age-enveloped-alone",
        "xades/document.xml",
        AgePackaging::Enveloped(EnvelopedForm::Alone),
        &options,
    );
    golden("age-enveloped-alone-tampered", &signed, b"Hello", b"Jello");
    golden(
        "age-enveloped-alone-tampered-role",
        &signed,
        b">emisor<",
        b">emisar<",
    );
}

#[test]
fn an_internally_detached_signature_matches_its_golden_vectors() {
    let signed = sign(
        "age-internally-detached",
        "xades/age-internal.xml",
        AgePackaging::InternallyDetached("content"),
        &AgeOptions::default(),
    );
    golden(
        "age-internally-detached-tampered",
        &signed,
        b"Hello",
        b"Jello",
    );
}

#[test]
fn an_open_signature_co_signed_under_the_recipe_matches_its_golden_vectors() {
    let pending = Document::open(&open())
        .unwrap()
        .co_sign_age(
            AgePackaging::Enveloped(EnvelopedForm::Open),
            "text/xml",
            &common::certificate("signer-ecdsa"),
            ECDSA_SHA256,
            time(1),
            &AgeOptions::default(),
        )
        .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    let both = pending.complete(&[value]).unwrap();
    common::assert_golden("xades/age-enveloped-open-cosign.xml", &both);
    golden(
        "age-enveloped-open-cosign-tampered-second",
        &both,
        b"T13:00:00Z<",
        b"T14:00:00Z<",
    );
}

fn countersigned(name: &str, input: &[u8], age: bool) {
    let document = Document::open(input).unwrap();
    let (targets, certificate) = ([SignerPath::signer(0)], common::certificate("signer-ecdsa"));
    let pending = if age {
        document.countersign_age(
            &targets,
            CountersignatureForm::Enveloped,
            &certificate,
            ECDSA_SHA256,
            time(3),
            &AgeOptions::default(),
        )
    } else {
        document.countersign(
            &targets,
            CountersignatureForm::Enveloped,
            &certificate,
            ECDSA_SHA256,
            time(3),
            &Options::default(),
        )
    }
    .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    let signed = pending.complete(&[value]).unwrap();
    common::assert_golden(&format!("xades/{name}.xml"), &signed);
    golden(
        &format!("{name}-tampered"),
        &signed,
        b"T15:00:00Z<",
        b"T16:00:00Z<",
    );
}

#[test]
fn countersignatures_across_the_recipe_and_baseline_match_their_golden_vectors() {
    countersigned(
        "enveloped-open-countersign-age",
        &common::read("xades/enveloped-open.xml"),
        true,
    );
    countersigned("age-enveloped-open-countersign", &open(), false);
}

#[test]
fn a_recipe_signature_time_stamped_matches_its_golden_vector() {
    let stamped = stamp_xml(
        &open(),
        &SignerPath::signer(0),
        Canonicalization::Exclusive,
        DigestAlgorithm::Sha256,
        "bt-xades-age",
    );
    common::assert_golden("xades/bt-age.xml", &stamped);
}
