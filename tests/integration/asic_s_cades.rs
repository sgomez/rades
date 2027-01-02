//! ASiC-S with CAdES at B-B: creating, signing and opening again.

use crate::common;

use common::zip::{Item, asic_s};
use der::asn1::ObjectIdentifier;
use rades::asic::{AsicError, Container, DataObject, Form, SignatureKind, Target};
use rades::cades;
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};
use sha2::Digest as _;

fn invalid(name: &str) -> bool {
    let error = Container::new_s(DataObject::new(name, "text/plain", b"hello".to_vec()));
    matches!(error, Err(Error::Asic(AsicError::InvalidName { name: n })) if n == name)
}

#[test]
fn a_name_that_escapes_or_shadows_an_entry_is_refused() {
    for name in [
        "",
        "/hello.txt",
        "../hello.txt",
        "a/../hello.txt",
        "a//hello.txt",
        "hello/",
        "META-INF/hello.txt",
        "meta-inf/hello.txt",
        "META-INF",
        "mimetype",
        "MimeType",
    ] {
        assert!(invalid(name), "{name:?}");
    }
}

#[test]
fn a_data_object_in_a_subfolder_is_refused_in_an_asic_s() {
    assert!(invalid("folder/hello.txt"));
}

#[test]
fn a_plain_name_is_taken() {
    for name in [
        "hello.txt",
        "with space.txt",
        "100%.txt",
        "ñandú.txt",
        "..hidden",
    ] {
        assert!(
            Container::new_s(DataObject::new(name, "text/plain", b"hello".to_vec())).is_ok(),
            "{name:?}"
        );
    }
}

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const MIMETYPE_S: &[u8] = b"application/vnd.etsi.asic-s+zip";
const MIME_TYPE_ATTRIBUTE: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.1733.2.1");

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(1_792_584_000).unwrap()
}

fn hello() -> Container {
    Container::new_s(DataObject::new(
        "hello.txt",
        "text/plain",
        b"hello".to_vec(),
    ))
    .unwrap()
}

fn sign(container: &Container, options: &cades::Options) -> Result<(Vec<u8>, Target), Error> {
    let pending = container.sign_cades(
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        options,
    )?;
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value])
}

/// A local header as written: name, flags, method, extra field and data.
struct Local {
    name: Vec<u8>,
    flags: u16,
    method: u16,
    extra: usize,
    data: Vec<u8>,
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// The local headers from the start of the file up to the central directory, which they must
/// fill with nothing between them.
fn locals(bytes: &[u8]) -> (Vec<Local>, usize) {
    let mut at = 0;
    let mut locals = Vec::new();
    while u32_at(bytes, at) == 0x0403_4b50 {
        let compressed = u32_at(bytes, at + 18) as usize;
        let name_len = usize::from(u16_at(bytes, at + 26));
        let extra = usize::from(u16_at(bytes, at + 28));
        let data_at = at + 30 + name_len + extra;
        locals.push(Local {
            name: bytes[at + 30..at + 30 + name_len].to_vec(),
            flags: u16_at(bytes, at + 6),
            method: u16_at(bytes, at + 8),
            extra,
            data: bytes[data_at..data_at + compressed].to_vec(),
        });
        at = data_at + compressed;
    }
    assert_eq!(
        u32_at(bytes, at),
        0x0201_4b50,
        "central directory after the data"
    );
    (locals, at)
}

#[test]
fn the_container_opens_again_with_its_detached_cades() {
    let (bytes, target) = sign(&hello(), &cades::Options::default()).unwrap();
    let container = Container::open(&bytes).unwrap();
    let signer = container.signature_files()[0].cades().unwrap().signers()[0].clone();
    assert_eq!(target, Target::Cades(signer.signature_value().to_vec()));
    assert_eq!(container.form(), Form::Simple);
    assert_eq!(container.deviations(), []);
    let files = container.signature_files();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name(), "META-INF/signature.p7s");
    assert_eq!(files[0].kind(), SignatureKind::Cades);
    let objects = container.data_objects();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].name(), "hello.txt");
    assert_eq!(objects[0].content(), b"hello");
    assert_eq!(objects[0].covered_by(), ["META-INF/signature.p7s"]);
    let decoded = files[0].cades().unwrap();
    assert_eq!(decoded.content(), None);
    let signer = &decoded.signers()[0];
    assert_eq!(
        signer.message_digest().unwrap(),
        sha2::Sha256::digest(b"hello").as_slice()
    );
    let mime_type = signer.signed_attribute(MIME_TYPE_ATTRIBUTE).unwrap();
    assert_eq!(mime_type.values(), [b"\x0c\x0atext/plain".to_vec()]);
}

#[test]
fn mimetype_is_first_and_stored_and_the_rest_deflated_with_sizes_up_front() {
    let (bytes, _) = sign(&hello(), &cades::Options::default()).unwrap();
    let (locals, central) = locals(&bytes);
    let names: Vec<&[u8]> = locals.iter().map(|l| l.name.as_slice()).collect();
    assert_eq!(
        names,
        [&b"mimetype"[..], b"hello.txt", b"META-INF/signature.p7s"]
    );
    assert_eq!((locals[0].method, locals[0].extra), (0, 0));
    assert_eq!(locals[0].data, MIMETYPE_S);
    for local in &locals {
        assert_eq!(local.flags, 1 << 11, "only the UTF-8 flag");
        assert_eq!(local.extra, 0, "no extra field");
    }
    assert!(locals[1..].iter().all(|l| l.method == 8));
    let end = bytes.len() - 22;
    assert_eq!(u32_at(&bytes, end), 0x0605_4b50, "no zip64 and no comment");
    let mut at = central;
    for _ in &locals {
        assert_eq!(u16_at(&bytes, at + 32), 0, "no entry comment");
        at += 46 + usize::from(u16_at(&bytes, at + 28)) + usize::from(u16_at(&bytes, at + 30));
    }
    assert_eq!(at, end);
}

#[test]
fn the_same_inputs_give_the_same_bytes() {
    let options = cades::Options::default();
    assert_eq!(
        sign(&hello(), &options).unwrap().0,
        sign(&hello(), &options).unwrap().0
    );
}

#[test]
fn another_mime_type_in_the_options_is_refused_before_any_data_to_sign() {
    let options = cades::Options::default().mime_type("application/pdf");
    assert_eq!(
        sign(&hello(), &options).unwrap_err(),
        Error::Asic(AsicError::MimeTypeMismatch {
            options: "application/pdf".to_owned(),
            data_object: "text/plain".to_owned(),
        })
    );
    let same = cades::Options::default().mime_type("text/plain");
    assert!(sign(&hello(), &same).is_ok());
}

#[test]
fn an_asic_e_takes_no_cades() {
    let manifest = Item::deflated("META-INF/manifest.xml", b"<manifest/>");
    let mut zip = asic_s("hello.txt", b"hello", None);
    zip.items[0] = Item::stored("mimetype", b"application/vnd.etsi.asic-e+zip");
    zip.items.push(manifest);
    let container = Container::open(&zip.bytes()).unwrap();
    assert!(matches!(
        sign(&container, &cades::Options::default()),
        Err(Error::Asic(AsicError::WrongForm { .. }))
    ));
}

#[test]
fn a_signed_asic_s_is_not_signed_again_here() {
    let (bytes, _) = sign(&hello(), &cades::Options::default()).unwrap();
    let container = Container::open(&bytes).unwrap();
    assert_eq!(
        sign(&container, &cades::Options::default()).unwrap_err(),
        Error::Asic(AsicError::AlreadySigned)
    );
}

#[test]
fn an_asic_s_without_one_data_object_is_refused() {
    let mut zip = asic_s("a.txt", b"a", None);
    zip.items.push(Item::deflated("b.txt", b"b"));
    let container = Container::open(&zip.bytes()).unwrap();
    assert_eq!(
        sign(&container, &cades::Options::default()).unwrap_err(),
        Error::Asic(AsicError::NotOneDataObject)
    );
}

#[test]
fn a_signer_with_two_commitment_types_is_refused() {
    let approval = rades::CommitmentTypeIndication::new(rades::CommitmentType::ProofOfApproval);
    let options = cades::Options::default()
        .commitment_type(approval.clone())
        .commitment_type(approval);
    let container = Container::new_s(DataObject::new(
        "hello.txt",
        "text/plain",
        b"hello".to_vec(),
    ))
    .unwrap();
    let result = container.sign_cades(
        &common::certificate("signer-rsa"),
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        SigningTime::from_unix_seconds(1_792_584_000).unwrap(),
        &options,
    );
    assert_eq!(result.err(), Some(Error::SeveralCommitmentTypes));
}
