//! ASiC-S with XAdES at B-B: signing and opening again.

use crate::common;

use common::zip::{Item, asic_s};
use rades::asic::{AsicError, Container, DataObject, Form, SignatureKind, Target};
use rades::time_stamp::TimeStampRequest;
use rades::xades::{self, Canonicalization};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};
use sha2::Digest as _;

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ASIC: &str = "http://uri.etsi.org/02918/v1.2.1#";

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(1_792_584_000).unwrap()
}

fn named(name: &str) -> Container {
    Container::new_s(DataObject::new(name, "text/plain", b"hello".to_vec())).unwrap()
}

fn sign_in(
    container: &Container,
    data_objects: &[&str],
    options: &xades::Options,
) -> Result<(Vec<u8>, Target), Error> {
    let pending = container.sign_xades(
        data_objects,
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        options,
    )?;
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value])
}

fn sign(container: &Container, options: &xades::Options) -> Result<(Vec<u8>, Target), Error> {
    sign_in(container, &["hello.txt"], options)
}

#[test]
fn the_signature_file_holds_one_detached_signature_under_the_asic_root() {
    let (bytes, target) = sign(&named("hello.txt"), &xades::Options::default()).unwrap();
    let container = Container::open(&bytes).unwrap();
    assert_eq!(container.form(), Form::Simple);
    assert_eq!(container.deviations(), []);
    let files = container.signature_files();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name(), "META-INF/signatures.xml");
    assert_eq!(files[0].kind(), SignatureKind::Xades);
    let objects = container.data_objects();
    assert_eq!(objects[0].covered_by(), ["META-INF/signatures.xml"]);
    let xml = String::from_utf8(files[0].bytes().to_vec()).unwrap();
    assert!(
        xml.contains(&format!("<asic:XAdESSignatures xmlns:asic=\"{ASIC}\">")),
        "{xml}"
    );
    let document = files[0].xades().unwrap();
    let [signature] = document.signatures() else {
        panic!("one signature");
    };
    let Target::Xades(id) = target else {
        panic!("a xades target");
    };
    assert_eq!(signature.id(), Some(id.as_str()));
    assert_eq!(
        signature.canonicalization(),
        Some(Canonicalization::Exclusive)
    );
    let content: Vec<_> = signature
        .references()
        .iter()
        .filter(|r| r.reference_type().is_none())
        .collect();
    assert_eq!(content.len(), 1);
    assert_eq!(content[0].uri(), Some("hello.txt"));
    assert_eq!(content[0].transforms(), []);
    assert_eq!(
        content[0].digest_value().unwrap(),
        sha2::Sha256::digest(b"hello").as_slice()
    );
    let reference_id = content[0].id().unwrap();
    assert!(xml.contains(&format!(
        "<xades:DataObjectFormat ObjectReference=\"#{reference_id}\"><xades:MimeType>text/plain\
         </xades:MimeType></xades:DataObjectFormat>"
    )));
}

#[test]
fn a_reference_is_percent_encoded_and_still_names_its_data_object() {
    for (name, uri) in [
        ("with space.txt", "with%20space.txt"),
        ("100%.txt", "100%25.txt"),
        ("ñandú.txt", "%C3%B1and%C3%BA.txt"),
        ("a-b_c.d~e", "a-b_c.d~e"),
    ] {
        let (bytes, _) = sign_in(&named(name), &[name], &xades::Options::default()).unwrap();
        let container = Container::open(&bytes).unwrap();
        let document = container.signature_files()[0].xades().unwrap();
        let uris: Vec<_> = document.signatures()[0]
            .references()
            .iter()
            .filter(|r| r.reference_type().is_none())
            .map(|r| r.uri().unwrap().to_owned())
            .collect();
        assert_eq!(uris, [uri], "{name:?}");
        assert_eq!(
            container.data_objects()[0].covered_by(),
            ["META-INF/signatures.xml"],
            "{name:?}"
        );
    }
}

#[test]
fn another_canonicalization_is_refused_before_any_data_to_sign() {
    for canonicalization in [Canonicalization::Inclusive10, Canonicalization::Inclusive11] {
        let options = xades::Options::default().signature_canonicalization(canonicalization);
        assert_eq!(
            sign(&named("hello.txt"), &options).unwrap_err(),
            Error::Asic(AsicError::NotExclusive)
        );
    }
}

#[test]
fn an_insertion_point_is_refused_before_any_data_to_sign() {
    let options = xades::Options::default().insertion_point("here");
    assert_eq!(
        sign(&named("hello.txt"), &options).unwrap_err(),
        Error::InsertionPointNotSupported
    );
}

#[test]
fn the_data_objects_named_must_be_the_one_of_the_container() {
    let container = named("hello.txt");
    let options = xades::Options::default();
    assert_eq!(
        sign_in(&container, &[], &options).unwrap_err(),
        Error::Asic(AsicError::NoDataObjects)
    );
    assert_eq!(
        sign_in(&container, &["other.txt"], &options).unwrap_err(),
        Error::Asic(AsicError::UnknownDataObject {
            name: "other.txt".to_owned()
        })
    );
    assert_eq!(
        sign_in(&container, &["hello.txt", "hello.txt"], &options).unwrap_err(),
        Error::Asic(AsicError::RepeatedDataObject {
            name: "hello.txt".to_owned()
        })
    );
}

#[test]
fn a_signed_asic_s_is_not_signed_again_here() {
    let (bytes, _) = sign(&named("hello.txt"), &xades::Options::default()).unwrap();
    let container = Container::open(&bytes).unwrap();
    assert_eq!(
        sign(&container, &xades::Options::default()).unwrap_err(),
        Error::Asic(AsicError::AlreadySigned)
    );
}

#[test]
fn an_asic_s_without_one_data_object_is_refused() {
    let mut zip = asic_s("hello.txt", b"hello", None);
    zip.items.push(Item::deflated("b.txt", b"b"));
    let container = Container::open(&zip.bytes()).unwrap();
    assert_eq!(
        sign(&container, &xades::Options::default()).unwrap_err(),
        Error::Asic(AsicError::NotOneDataObject)
    );
}

#[test]
fn a_content_time_stamp_is_added_through_the_pending_signature() {
    let content = common::read("cades/content.txt");
    let container =
        Container::new_s(DataObject::new("content.txt", "text/plain", content)).unwrap();
    let pending = container
        .sign_xades(
            &["content.txt"],
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            &xades::Options::default(),
        )
        .unwrap();
    let before = pending.data_to_sign()[0].clone();
    let request = pending
        .content_time_stamp_request(DigestAlgorithm::Sha256, None, &mut common::FixedRng(7))
        .unwrap();
    let digest = sha2::Sha256::digest(common::read("cades/content.txt"));
    let expected = TimeStampRequest::new(
        DigestAlgorithm::Sha256,
        &digest,
        None,
        &mut common::FixedRng(7),
    )
    .unwrap();
    assert_eq!(request.as_bytes(), expected.as_bytes());
    let token = common::time_stamp_request("content")
        .check(&common::read("tsa/content.tsr"))
        .unwrap();
    let pending = pending.content_time_stamp(&token).unwrap();
    assert_ne!(pending.data_to_sign()[0], before);
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let (bytes, _) = pending.complete(&[value]).unwrap();
    let opened = Container::open(&bytes).unwrap();
    let document = opened.signature_files()[0].xades().unwrap();
    assert!(
        document.signatures()[0]
            .properties()
            .iter()
            .any(|p| p.is_signed() && p.name() == "AllDataObjectsTimeStamp")
    );
}

#[test]
fn a_cades_pending_signature_takes_its_content_time_stamp_in_the_options() {
    let pending = named("hello.txt")
        .sign_cades(
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            &rades::cades::Options::default(),
        )
        .unwrap();
    assert!(matches!(
        pending.content_time_stamp_request(DigestAlgorithm::Sha256, None, &mut common::FixedRng(7)),
        Err(Error::Asic(AsicError::CadesContentTimeStamp))
    ));
}

#[test]
fn the_same_inputs_give_the_same_bytes() {
    let options = xades::Options::default();
    assert_eq!(
        sign(&named("hello.txt"), &options).unwrap().0,
        sign(&named("hello.txt"), &options).unwrap().0
    );
}
