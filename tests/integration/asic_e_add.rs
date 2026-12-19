//! Adding data objects to an ASiC-E and signing it again (O-06).

use crate::common;

use common::zip::{Item, Zip, records};
use rades::asic::{AsicError, Container, DataObject, Target};
use rades::xades::{self, Detached};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const MANIFEST: &str = "META-INF/manifest.xml";

fn time(offset: u64) -> SigningTime {
    SigningTime::from_unix_seconds(1_792_584_000 + offset).unwrap()
}

fn object(name: &str, mime_type: &str) -> DataObject {
    DataObject::new(name, mime_type, name.as_bytes().to_vec())
}

fn sign(container: &Container, names: &[&str], offset: u64) -> Result<Vec<u8>, Error> {
    let pending = container.sign_xades(
        names,
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(offset),
        &xades::Options::default(),
    )?;
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let (bytes, Target::Xades(_)) = pending.complete(&[value])? else {
        panic!("a xades target");
    };
    Ok(bytes)
}

fn signed_one() -> Vec<u8> {
    let container = Container::new_e(vec![object("b.txt", "text/plain")]).unwrap();
    sign(&container, &["b.txt"], 0).unwrap()
}

/// The raw local record (header and data) of each entry, by name.
fn raw(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    records(bytes)
        .into_iter()
        .map(|r| (String::from_utf8(r.name).unwrap(), r.local))
        .collect()
}

fn inflated(bytes: &[u8], name: &str) -> Vec<u8> {
    let local = records(bytes)
        .into_iter()
        .find(|r| r.name == name.as_bytes())
        .unwrap()
        .local;
    let le16 = |at: usize| usize::from(u16::from_le_bytes([local[at], local[at + 1]]));
    let size = u32::from_le_bytes(local[18..22].try_into().unwrap()) as usize;
    let at = 30 + le16(26) + le16(28);
    let data = &local[at..at + size];
    match le16(8) {
        0 => data.to_vec(),
        _ => miniz_oxide::inflate::decompress_to_vec(data).unwrap(),
    }
}

fn content(bytes: &[u8], name: &str) -> String {
    let container = Container::open(bytes).unwrap();
    let file = container
        .signature_files()
        .into_iter()
        .find(|f| f.name() == name)
        .unwrap();
    String::from_utf8(file.bytes().to_vec()).unwrap()
}

#[test]
fn data_objects_join_the_container_in_the_callers_order() {
    let opened = Container::open(&signed_one()).unwrap();
    let added = opened
        .add_data_objects(vec![
            object("z.txt", "text/plain"),
            object("a/m&m.xml", "application/xml"),
        ])
        .unwrap();
    let names: Vec<_> = added
        .data_objects()
        .iter()
        .map(|o| o.name().to_owned())
        .collect();
    assert_eq!(names, ["b.txt", "z.txt", "a/m&m.xml"]);
    let bytes = sign(&added, &["z.txt", "a/m&m.xml"], 60).unwrap();
    let reopened = Container::open(&bytes).unwrap();
    let types: Vec<_> = reopened
        .data_objects()
        .iter()
        .map(|o| (o.name().to_owned(), o.mime_type().map(str::to_owned)))
        .collect();
    assert_eq!(
        types,
        [
            ("b.txt".to_owned(), Some("text/plain".to_owned())),
            ("z.txt".to_owned(), Some("text/plain".to_owned())),
            ("a/m&m.xml".to_owned(), Some("application/xml".to_owned())),
        ]
    );
    let manifest = inflated(&bytes, MANIFEST);
    let manifest = String::from_utf8(manifest).unwrap();
    let at = |needle: &str| {
        manifest
            .find(needle)
            .unwrap_or_else(|| panic!("{needle} in {manifest}"))
    };
    assert!(at("full-path=\"b.txt\"") < at("full-path=\"z.txt\""));
    assert!(at("full-path=\"z.txt\"") < at("full-path=\"a/m&amp;m.xml\""));
}

#[test]
fn the_new_signature_goes_in_the_first_free_file_and_leaves_the_others_alone() {
    let first = signed_one();
    let added = Container::open(&first)
        .unwrap()
        .add_data_objects(vec![object("z.txt", "text/plain")])
        .unwrap();
    let second = sign(&added, &["z.txt"], 60).unwrap();
    let files: Vec<_> = Container::open(&second)
        .unwrap()
        .signature_files()
        .iter()
        .map(|f| f.name().to_owned())
        .collect();
    assert_eq!(
        files,
        ["META-INF/signatures1.xml", "META-INF/signatures2.xml"]
    );
    let kept = raw(&first);
    let now = raw(&second);
    for name in ["b.txt", "META-INF/signatures1.xml"] {
        let before = kept.iter().find(|(n, _)| n == name).unwrap();
        assert!(now.contains(before), "{name} changed");
    }
    assert_eq!(
        content(&first, "META-INF/signatures1.xml"),
        content(&second, "META-INF/signatures1.xml")
    );
}

#[test]
fn a_gap_in_the_numbers_is_filled() {
    let one = signed_one();
    let container = Container::open(&one).unwrap();
    let signature = container.signature_files()[0].bytes().to_vec();
    let zip = Zip::new(vec![
        Item::stored("mimetype", b"application/vnd.etsi.asic-e+zip"),
        Item::deflated("b.txt", b"b.txt"),
        Item::deflated("META-INF/signatures1.xml", &signature),
        Item::deflated("META-INF/signatures3.xml", &signature),
    ]);
    let opened = Container::open(&zip.bytes()).unwrap();
    let bytes = sign(&opened, &["b.txt"], 60).unwrap();
    let files: Vec<_> = Container::open(&bytes)
        .unwrap()
        .signature_files()
        .iter()
        .map(|f| f.name().to_owned())
        .collect();
    assert!(
        files.contains(&"META-INF/signatures2.xml".to_owned()),
        "{files:?}"
    );
}

#[test]
fn names_are_checked_as_in_new_e_and_against_the_entries_there() {
    let opened = Container::open(&signed_one()).unwrap();
    for name in ["", "../x.txt", "META-INF/x.txt", "mimetype"] {
        assert_eq!(
            opened
                .add_data_objects(vec![object(name, "x/y")])
                .unwrap_err(),
            Error::Asic(AsicError::InvalidName {
                name: name.to_owned()
            }),
            "{name:?}"
        );
    }
    for name in ["b.txt", "B.TXT"] {
        assert_eq!(
            opened
                .add_data_objects(vec![object(name, "x/y")])
                .unwrap_err(),
            Error::Asic(AsicError::RepeatedName {
                name: name.to_owned()
            }),
            "{name:?}"
        );
    }
    assert_eq!(
        opened
            .add_data_objects(vec![object("n.txt", "x/y"), object("N.txt", "x/y")])
            .unwrap_err(),
        Error::Asic(AsicError::RepeatedName {
            name: "N.txt".to_owned()
        })
    );
}

#[test]
fn an_asic_s_takes_no_data_object() {
    let container = Container::new_s(object("a.txt", "text/plain")).unwrap();
    assert!(matches!(
        container.add_data_objects(vec![object("b.txt", "text/plain")]),
        Err(Error::Asic(AsicError::WrongForm { .. }))
    ));
}

#[test]
fn data_objects_are_refused_when_a_signature_covers_manifest_xml() {
    let manifest = b"<manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\"/>";
    let pending = xades::sign_detached(
        &[Detached::from_bytes(MANIFEST, "text/xml", manifest)],
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(0),
        &xades::Options::default(),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let signature = pending.complete(&[value]).unwrap();
    let zip = Zip::new(vec![
        Item::stored("mimetype", b"application/vnd.etsi.asic-e+zip"),
        Item::deflated("a.txt", b"a"),
        Item::deflated(MANIFEST, manifest),
        Item::deflated("META-INF/signatures1.xml", &signature),
    ]);
    let opened = Container::open(&zip.bytes()).unwrap();
    assert_eq!(
        opened
            .add_data_objects(vec![object("b.txt", "text/plain")])
            .unwrap_err(),
        Error::Asic(AsicError::ManifestSigned)
    );
}

#[test]
fn a_signature_file_with_ids_of_another_is_refused() {
    let container = Container::open(&signed_one()).unwrap();
    assert!(matches!(
        sign(&container, &["b.txt"], 0),
        Err(Error::Asic(AsicError::RepeatedId { .. }))
    ));
    assert!(sign(&container, &["b.txt"], 60).is_ok());
}

#[test]
fn ids_of_a_cades_file_do_not_count_against_a_new_xades_signature() {
    let signed = signed_one();
    let signature = Container::open(&signed).unwrap().signature_files()[0]
        .bytes()
        .to_vec();
    let zip = Zip::new(vec![
        Item::stored("mimetype", b"application/vnd.etsi.asic-e+zip"),
        Item::deflated("b.txt", b"b.txt"),
        Item::deflated(MANIFEST, &inflated(&signed, MANIFEST)),
        Item::deflated("META-INF/signature.p7s", &signature),
    ]);
    let opened = Container::open(&zip.bytes()).unwrap();
    assert!(sign(&opened, &["b.txt"], 0).is_ok());
}
