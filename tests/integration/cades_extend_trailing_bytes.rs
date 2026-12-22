//! Extending a CMS with bytes after it extends the CMS and drops them.

use crate::common;

use common::FixedRng;
use common::foreign::{Foreign, cms};
use common::token::Token;
use common::zip::asic_s;
use rades::asic::Container;
use rades::cades::{self, Content, Defect, Options, SignerPath};
use rades::pades::{Document, SignatureContent};
use rades::{
    DigestAlgorithm, DocSpecification, Error, ObjectIdentifier, PolicyDocument,
    SignatureAlgorithm, SignaturePolicyStore, SigningTime,
};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const ES256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);

/// What `extend` makes of the golden vector is the same with bytes after it.
fn assert_dropped(name: &str, extend: impl Fn(&[u8]) -> Result<Vec<u8>, Error>) {
    let signature = common::read(&format!("cades/{name}.p7m"));
    let expected = extend(&signature).unwrap();
    for trailing in [&b"\0"[..], b"trailing bytes"] {
        let file = [&signature, trailing].concat();
        assert_eq!(extend(&file).as_ref(), Ok(&expected));
    }
}

fn completed(pending: cades::PendingSignature) -> Result<Vec<u8>, Error> {
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    pending.complete(&[value])
}

fn signing_time() -> SigningTime {
    SigningTime::from_unix_seconds(SIGNING_TIME).unwrap()
}

#[test]
fn a_cms_with_trailing_bytes_is_co_signed_and_countersigned() {
    let certificate = common::certificate("signer-ecdsa");
    let options = Options::default();
    assert_dropped("bb-attached-rsa-sha256", |signature| {
        let content: Option<Content<'_>> = None;
        completed(cades::co_sign(
            signature,
            content,
            &certificate,
            ES256,
            signing_time(),
            &options,
        )?)
    });
    assert_dropped("bb-attached-rsa-sha256", |signature| {
        completed(cades::countersign(
            signature,
            &[SignerPath::signer(0)],
            &certificate,
            ES256,
            signing_time(),
            &options,
        )?)
    });
}

#[test]
fn a_cms_with_trailing_bytes_takes_a_time_stamp() {
    let signer = SignerPath::signer(0);
    assert_dropped("bb-detached-rsa-sha256", |signature| {
        let algorithm = DigestAlgorithm::Sha256;
        let rng = &mut FixedRng(0x91);
        let request = cades::signature_time_stamp_request(signature, &signer, algorithm, None, rng)?;
        let token = request.check(&common::read("tsa/bt-detached-rsa.tsr"))?;
        cades::add_signature_time_stamp(signature, &signer, &token)
    });
}

#[test]
fn a_cms_with_trailing_bytes_takes_a_policy_store() {
    let store = SignaturePolicyStore::new(
        DocSpecification::Oid(ObjectIdentifier::new_unwrap("1.2.3.4")),
        PolicyDocument::Encoded(b"policy".to_vec()),
    );
    assert_dropped("bb-attached-rsa-sha256-age", |signature| {
        cades::add_signature_policy_store(signature, &SignerPath::signer(0), &store)
    });
}

#[test]
fn a_pdf_signature_with_trailing_bytes_takes_a_time_stamp() {
    let pdf = Foreign::default().build(|covered| [&cms(covered)[..], &[1]].concat());
    let decoded = |pdf: &[u8]| {
        let document = Document::open(pdf).unwrap();
        let signature = document.signature_fields()[0].signature().unwrap();
        match signature.content() {
            SignatureContent::Cms(decoded) => decoded.clone(),
            other => panic!("{other:?}"),
        }
    };
    let before = decoded(&pdf);
    assert_eq!(before.defects(), [Defect::TrailingBytes]);
    let token = Token::over(before.signers()[0].signature_value(), SIGNING_TIME).sign();
    let holder = asic_s("a", b"", Some(("META-INF/timestamp.tst", &token))).bytes();
    let holder = Container::open(&holder).unwrap();
    let token = holder.signature_files()[0].time_stamp().unwrap();

    let document = Document::open(&pdf).unwrap();
    let after = decoded(&document.add_signature_time_stamp("Foreign", &token).unwrap());
    assert_eq!(after.defects(), []);
    assert_eq!(after.signers()[0].signature_time_stamps(), [token]);
}
