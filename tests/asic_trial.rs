//! ASiC trial: containers signed with `tests/pki`, opened, co-signed and raised to B-T.

mod common;

use common::FixedRng;
use common::tsa::token;
use rades::asic::{AsicError, Container, DataObject, Form, SignatureKind};
use rades::cades::{self, SignerPath};
use rades::xades::{self, Canonicalization};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};
use sha2::Digest as _;

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const TIME: u64 = 1_792_584_000;
const RSA: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ECDSA: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);

fn time(offset: u64) -> SigningTime {
    SigningTime::from_unix_seconds(TIME + offset).unwrap()
}

fn signer(algorithm: SignatureAlgorithm) -> &'static str {
    match algorithm {
        SignatureAlgorithm::Ecdsa(_) => "signer-ecdsa",
        _ => "signer-rsa",
    }
}

fn complete(pending: rades::asic::PendingSignature, algorithm: SignatureAlgorithm) -> Vec<u8> {
    let values: Vec<_> = pending
        .data_to_sign()
        .iter()
        .map(|data| match algorithm {
            SignatureAlgorithm::Ecdsa(_) => common::sign_ecdsa(signer(algorithm), data),
            _ => common::sign_rsa_pkcs1(signer(algorithm), data),
        })
        .collect();
    pending.complete(&values).unwrap()
}

fn hello() -> DataObject {
    DataObject::new("hello world.txt", "text/plain", b"Hello, ASiC!".to_vec())
}

fn cades_s() -> Vec<u8> {
    let container = Container::new_s(hello()).unwrap();
    let pending = container
        .sign_cades(
            &common::certificate("signer-rsa"),
            RSA,
            time(0),
            &cades::Options::default(),
        )
        .unwrap();
    complete(pending, RSA)
}

fn xades_e() -> Vec<u8> {
    let container = Container::new_e(vec![
        hello(),
        DataObject::new("docs/ñ.xml", "text/xml", b"<a/>".to_vec()),
    ])
    .unwrap();
    let pending = container
        .sign_xades(
            &["hello world.txt", "docs/ñ.xml"],
            &common::certificate("signer-rsa"),
            RSA,
            time(0),
            &xades::Options::default(),
        )
        .unwrap();
    complete(pending, RSA)
}

fn entry_names(bytes: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    let mut at = 0;
    while bytes[at..].starts_with(b"PK\x03\x04") {
        let len = |i: usize| usize::from(u16::from_le_bytes([bytes[at + i], bytes[at + i + 1]]));
        let size = u32::from_le_bytes(bytes[at + 18..at + 22].try_into().unwrap()) as usize;
        names.push(String::from_utf8(bytes[at + 30..at + 30 + len(26)].to_vec()).unwrap());
        at += 30 + len(26) + len(28) + size;
    }
    names
}

#[test]
fn asic_s_with_cades_signs_its_data_object() {
    let bytes = cades_s();
    assert_eq!(&bytes[30..38], b"mimetype");
    assert_eq!(&bytes[38..69], b"application/vnd.etsi.asic-s+zip");
    assert_eq!(
        entry_names(&bytes),
        ["mimetype", "hello world.txt", "META-INF/signature.p7s"]
    );
    let container = Container::open(&bytes).unwrap();
    assert_eq!(container.form(), Form::Simple);
    assert_eq!(container.deviations(), []);
    let files = container.signature_files();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].kind(), SignatureKind::Cades);
    let decoded = files[0].cades().unwrap();
    assert!(decoded.content().is_none(), "detached");
    assert_eq!(
        decoded.signers()[0].message_digest().unwrap(),
        sha2::Sha256::digest(b"Hello, ASiC!").as_slice()
    );
    let objects = container.data_objects();
    assert_eq!(objects[0].covered_by(), ["META-INF/signature.p7s"]);
}

#[test]
fn asic_s_with_cades_takes_a_co_signature_and_a_time_stamp() {
    let container = Container::open(&cades_s()).unwrap();
    let pending = container
        .co_sign_cades(
            "META-INF/signature.p7s",
            &common::certificate("signer-ecdsa"),
            ECDSA,
            time(60),
            &cades::Options::default(),
        )
        .unwrap();
    let co_signed = Container::open(&complete(pending, ECDSA)).unwrap();
    let file = co_signed.signature_files()[0];
    assert_eq!(file.cades().unwrap().signers().len(), 2);
    let path = SignerPath::signer(common::tsa::position(file.bytes(), "signer-rsa"));
    let request = co_signed
        .signature_time_stamp_request(
            file.name(),
            &path,
            DigestAlgorithm::Sha256,
            None,
            &mut FixedRng(0x91),
        )
        .unwrap();
    let stamped = co_signed
        .add_signature_time_stamp(file.name(), &path, &token("bt-asic-s-cades", &request))
        .unwrap();
    let stamped = Container::open(&stamped).unwrap();
    let decoded = stamped.signature_files()[0].cades().unwrap();
    let stamps: usize = decoded
        .signers()
        .iter()
        .map(|s| s.signature_time_stamps().len())
        .sum();
    assert_eq!(stamps, 1);
    assert_eq!(
        stamped.data_objects()[0].content(),
        co_signed.data_objects()[0].content()
    );
}

#[test]
fn asic_s_with_xades_co_signs_inside_its_file() {
    let container = Container::new_s(hello()).unwrap();
    let pending = container
        .sign_xades(
            &["hello world.txt"],
            &common::certificate("signer-rsa"),
            RSA,
            time(0),
            &xades::Options::default(),
        )
        .unwrap();
    let signed = Container::open(&complete(pending, RSA)).unwrap();
    let file = signed.signature_files()[0];
    assert_eq!(file.name(), "META-INF/signatures.xml");
    let xml = String::from_utf8(file.bytes().to_vec()).unwrap();
    assert!(
        xml.contains("<asic:XAdESSignatures xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\">")
    );
    assert!(xml.contains("URI=\"hello%20world.txt\""));
    let pending = signed
        .co_sign_xades(
            file.name(),
            &common::certificate("signer-ecdsa"),
            ECDSA,
            time(60),
            &xades::Options::default(),
        )
        .unwrap();
    let co_signed = Container::open(&complete(pending, ECDSA)).unwrap();
    let after = co_signed.signature_files()[0];
    let document = after.xades().unwrap();
    assert_eq!(document.signatures().len(), 2);
    let first = &xml[xml.find("<ds:Signature ").unwrap()..xml.find("</ds:Signature>").unwrap()];
    assert!(String::from_utf8_lossy(after.bytes()).contains(first));
    assert_eq!(co_signed.deviations(), []);
}

#[test]
fn asic_e_with_xades_adds_signature_files_and_data_objects() {
    let mut container = Container::open(&xades_e()).unwrap();
    assert_eq!(container.form(), Form::Extended);
    assert_eq!(container.deviations(), []);
    let manifest = container.data_objects();
    assert_eq!(manifest[1].mime_type(), Some("text/xml"));
    let document = container.signature_files()[0].xades().unwrap();
    let references = document.signatures()[0].references();
    assert_eq!(references[0].uri(), Some("hello%20world.txt"));
    assert_eq!(references[1].uri(), Some("docs/%C3%B1.xml"));
    assert_eq!(
        references[0].digest_value().unwrap(),
        sha2::Sha256::digest(b"Hello, ASiC!").as_slice()
    );

    container
        .add_data_objects(vec![DataObject::new(
            "new.bin",
            "application/octet-stream",
            vec![1, 2],
        )])
        .unwrap();
    let pending = container
        .sign_xades(
            &["new.bin", "docs/ñ.xml"],
            &common::certificate("signer-ecdsa"),
            ECDSA,
            time(60),
            &xades::Options::default(),
        )
        .unwrap();
    let bytes = complete(pending, ECDSA);
    let again = Container::open(&bytes).unwrap();
    let files: Vec<&str> = again
        .signature_files()
        .iter()
        .map(rades::asic::SignatureFile::name)
        .collect();
    assert_eq!(
        files,
        ["META-INF/signatures.xml", "META-INF/signatures1.xml"]
    );
    let covered: Vec<Vec<&str>> = again
        .data_objects()
        .iter()
        .map(|o| o.covered_by().to_vec())
        .collect();
    assert_eq!(
        covered,
        [
            vec!["META-INF/signatures.xml"],
            vec!["META-INF/signatures.xml", "META-INF/signatures1.xml"],
            vec!["META-INF/signatures1.xml"],
        ]
    );
    let manifest = again.data_objects();
    assert_eq!(manifest[2].mime_type(), Some("application/octet-stream"));

    let file = "META-INF/signatures1.xml";
    let request = again
        .signature_time_stamp_request(
            file,
            &SignerPath::signer(0),
            DigestAlgorithm::Sha256,
            None,
            &mut FixedRng(0x91),
        )
        .unwrap();
    let stamped = again
        .add_signature_time_stamp(
            file,
            &SignerPath::signer(0),
            &token("bt-asic-e-xades", &request),
        )
        .unwrap();
    let stamped = Container::open(&stamped).unwrap();
    let xml = String::from_utf8(stamped.signature_files()[1].bytes().to_vec()).unwrap();
    assert!(xml.contains("<xades:SignatureTimeStamp"));
    assert_eq!(
        stamped.signature_files()[0].bytes(),
        again.signature_files()[0].bytes()
    );
}

#[test]
fn refusals() {
    let invalid = |name: &str| {
        Container::new_e(vec![DataObject::new(name, "text/plain", b"x".to_vec())]).unwrap_err()
    };
    for name in [
        "",
        "/a",
        "a/../b",
        "a//b",
        "META-INF/x",
        "meta-inf/x",
        "mimetype",
    ] {
        assert_eq!(
            invalid(name),
            Error::Asic(AsicError::InvalidName {
                name: name.to_owned()
            })
        );
    }
    assert_eq!(
        Container::new_s(DataObject::new("docs/a.txt", "text/plain", b"x".to_vec())).unwrap_err(),
        Error::Asic(AsicError::InvalidName {
            name: "docs/a.txt".to_owned()
        })
    );
    let repeated = Container::new_e(vec![
        DataObject::new("A.txt", "text/plain", b"x".to_vec()),
        DataObject::new("a.TXT", "text/plain", b"y".to_vec()),
    ]);
    assert_eq!(
        repeated.unwrap_err(),
        Error::Asic(AsicError::RepeatedName {
            name: "a.TXT".to_owned()
        })
    );
    let mut simple = Container::new_s(hello()).unwrap();
    assert!(matches!(
        simple.add_data_objects(vec![hello()]),
        Err(Error::Asic(AsicError::WrongForm { .. }))
    ));
    let inclusive =
        xades::Options::default().signature_canonicalization(Canonicalization::Inclusive10);
    assert_eq!(
        simple
            .sign_xades(
                &["hello world.txt"],
                &common::certificate("signer-rsa"),
                RSA,
                time(0),
                &inclusive
            )
            .unwrap_err(),
        Error::Asic(AsicError::NotExclusive)
    );
    let signed = Container::open(&cades_s()).unwrap();
    assert_eq!(
        signed
            .sign_cades(
                &common::certificate("signer-rsa"),
                RSA,
                time(0),
                &cades::Options::default()
            )
            .unwrap_err(),
        Error::Asic(AsicError::AlreadySigned)
    );
    let extended = Container::open(&xades_e()).unwrap();
    assert!(matches!(
        extended.sign_cades(
            &common::certificate("signer-rsa"),
            RSA,
            time(0),
            &cades::Options::default()
        ),
        Err(Error::Asic(AsicError::WrongForm { .. }))
    ));
}

#[test]
fn a_no_op_rewrite_keeps_every_entry() {
    let bytes = xades_e();
    let rewritten = Container::open(&bytes).unwrap().to_bytes().unwrap();
    assert_eq!(rewritten, bytes);
}
