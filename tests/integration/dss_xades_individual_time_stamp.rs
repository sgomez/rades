//! Golden vectors of `IndividualDataObjectsTimeStamp`s, at B-B and B-T; `oracles/dss` validates
//! them and signs the same cases to compare.

use crate::common;

use common::FixedRng;
use common::tsa::{stamp_xml, token};
use rades::DigestAlgorithm::Sha256;
use rades::cades::SignerPath;
use rades::xades::{
    self, Canonicalization, Detached, Document, EnvelopedForm, Object, Options, PendingSignature,
};
use rades::{
    CommitmentType, CommitmentTypeIndication, DigestAlgorithm, SignatureAlgorithm,
    SignerAttributesV2, SignerLocation, SigningTime,
};

const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(SIGNING_TIME).unwrap()
}

fn finish(name: &str, pending: PendingSignature) -> Vec<u8> {
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let signature = pending.complete(&[value]).unwrap();
    common::assert_golden(&format!("xades/{name}.xml"), &signature);
    signature
}

fn stamp(pending: PendingSignature, positions: &[usize], name: &str) -> PendingSignature {
    let request = pending
        .individual_time_stamp_request(positions, Sha256, None, &mut FixedRng(0x91))
        .unwrap();
    let token = token(&format!("bt-xades-it-{name}"), &request);
    pending.individual_time_stamp(positions, &token).unwrap()
}

fn enveloping(options: &Options) -> PendingSignature {
    let (text, bytes) = (
        common::read("xades/hello.txt"),
        common::read("xades/data.bin"),
    );
    xades::sign_enveloping_all(
        &[
            Object::new("text/plain", &text),
            Object::new("application/octet-stream", &bytes),
        ],
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        options,
    )
    .unwrap()
}

/// `XAdES/BB/12`: one time stamp over both objects, the second first.
fn alone() -> Vec<u8> {
    let pending = stamp(enveloping(&Options::default()), &[1, 0], "both");
    finish("enveloping-individual-time-stamp", pending)
}

/// `XAdES/BB/13`: a commitment for one object, a place, a claimed role, an
/// `AllDataObjectsTimeStamp` and an individual time stamp over each object.
fn with_all() -> Vec<u8> {
    let options = Options::default()
        .commitment_type_for_objects(
            CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin),
            [1],
        )
        .production_place(SignerLocation::new().country("ES").locality("Testville"))
        .signer_attributes(SignerAttributesV2::claimed_roles(["supplier"]));
    let pending = enveloping(&options);
    let request = pending
        .content_time_stamp_request(Sha256, None, &mut FixedRng(0x91))
        .unwrap();
    let pending = pending
        .content_time_stamp(&token("bt-xades-ct-two", &request))
        .unwrap();
    let pending = stamp(stamp(pending, &[1], "second"), &[0], "first");
    finish("enveloping-individual-all-time-stamps", pending)
}

#[test]
fn an_individual_time_stamp_alone_matches_its_golden_vector() {
    alone();
}

#[test]
fn a_tampered_individual_time_stamp_matches_its_golden_vector() {
    let tampered = common::replace(&alone(), b">SGVsbG8s", b">SmVsbG8s");
    common::assert_golden(
        "xades/enveloping-individual-time-stamp-tampered.xml",
        &tampered,
    );
}

#[test]
fn individual_time_stamps_with_an_all_data_objects_one_match_their_golden_vector() {
    with_all();
}

#[test]
fn an_enveloped_individual_time_stamp_matches_its_golden_vector() {
    let pending = Document::open(&common::read("xades/document.xml"))
        .unwrap()
        .sign_enveloped(
            EnvelopedForm::Alone,
            "text/xml",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            &Options::default(),
        )
        .unwrap();
    finish(
        "enveloped-individual-time-stamp",
        stamp(pending, &[0], "enveloped"),
    );
}

#[test]
fn a_detached_individual_time_stamp_matches_its_golden_vector() {
    let (text, bytes) = (
        common::read("xades/hello.txt"),
        common::read("xades/data.bin"),
    );
    let pending = xades::sign_detached(
        &[
            Detached::from_bytes("hello.txt", "text/plain", &text),
            Detached::from_bytes("data.bin", "application/octet-stream", &bytes),
        ],
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        &Options::default(),
    )
    .unwrap();
    finish(
        "detached-individual-time-stamp",
        stamp(pending, &[1], "second"),
    );
}

/// `XAdES/BT/2` and `/4`: the B-B vectors time-stamped.
#[test]
fn time_stamped_individual_time_stamps_match_their_golden_vectors() {
    for (name, signature) in [
        ("enveloping-individual-time-stamp", alone()),
        ("enveloping-individual-all-time-stamps", with_all()),
    ] {
        let stamped = stamp_xml(
            &signature,
            &SignerPath::signer(0),
            Canonicalization::Exclusive,
            Sha256,
            &format!("bt-xades-{name}"),
        );
        common::assert_golden(&format!("xades/bt-{name}.xml"), &stamped);
    }
}
