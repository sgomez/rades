//! ASiC-E with XAdES at B-B and B-T: creating, signing and opening again.

use crate::common;

use common::FixedRng;
use common::zip::{Item, Zip, records};
use rades::asic::{AsicError, Container, DataObject, DataObjectEntry, Form, SignatureKind, Target};
use rades::xades::{self, Canonicalization};
use rades::{
    CommitmentType, CommitmentTypeIndication, DigestAlgorithm, Error, SignatureAlgorithm,
    SigningTime, cades,
};
use sha2::Digest as _;

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const MANIFEST: &str = "META-INF/manifest.xml";

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(1_792_584_000).unwrap()
}

fn object(name: &str, mime_type: &str) -> DataObject {
    DataObject::new(name, mime_type, name.as_bytes().to_vec())
}

fn two() -> Container {
    Container::new_e(vec![
        object("b.txt", "text/plain"),
        object("a/data.bin", "application/octet-stream"),
    ])
    .unwrap()
}

fn sign(container: &Container, data_objects: &[&str]) -> Result<(Vec<u8>, Target), Error> {
    sign_with(container, data_objects, &xades::Options::default())
}

fn sign_with(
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

/// The entry `name` of an archive, inflated, and the names of every entry in archive order.
fn entry(bytes: &[u8], name: &str) -> (Vec<u8>, Vec<String>) {
    let records = records(bytes);
    let names = records
        .iter()
        .map(|r| String::from_utf8(r.name.clone()).unwrap())
        .collect();
    let local = &records
        .iter()
        .find(|r| r.name == name.as_bytes())
        .unwrap()
        .local;
    let le16 = |at: usize| usize::from(u16::from_le_bytes([local[at], local[at + 1]]));
    let size = u32::from_le_bytes(local[18..22].try_into().unwrap()) as usize;
    let at = 30 + le16(26) + le16(28);
    let data = &local[at..at + size];
    let content = match le16(8) {
        0 => data.to_vec(),
        _ => miniz_oxide::inflate::decompress_to_vec(data).unwrap(),
    };
    (content, names)
}

#[test]
fn an_asic_e_with_no_data_objects_is_refused() {
    assert_eq!(
        Container::new_e(Vec::new()).unwrap_err(),
        Error::Asic(AsicError::EmptyContainer)
    );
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
        let result = Container::new_e(vec![object("ok.txt", "text/plain"), object(name, "x/y")]);
        assert!(
            matches!(result, Err(Error::Asic(AsicError::InvalidName { name: ref n })) if n == name),
            "{name:?}"
        );
    }
}

#[test]
fn a_repeated_name_is_refused_ignoring_case() {
    for (first, second) in [("a.txt", "a.txt"), ("dir/A.txt", "DIR/a.txt")] {
        assert_eq!(
            Container::new_e(vec![
                object(first, "text/plain"),
                object(second, "text/plain")
            ])
            .unwrap_err(),
            Error::Asic(AsicError::RepeatedName {
                name: second.to_owned()
            })
        );
    }
}

#[test]
fn difficult_names_and_subfolders_are_taken() {
    let names = [
        "with space.txt",
        "100%.txt",
        "ñandú.txt",
        "a/b/c.txt",
        "a&b\".txt",
    ];
    let container =
        Container::new_e(names.iter().map(|n| object(n, "text/plain")).collect()).unwrap();
    let (bytes, _) = sign(&container, &names).unwrap();
    let opened = Container::open(&bytes).unwrap();
    assert_eq!(opened.deviations(), []);
    let objects = opened.data_objects();
    let listed: Vec<_> = objects.iter().map(DataObjectEntry::name).collect();
    assert_eq!(listed, names);
    for object in &objects {
        assert_eq!(object.mime_type(), Some("text/plain"), "{}", object.name());
        assert_eq!(object.content(), object.name().as_bytes());
        assert_eq!(object.covered_by(), ["META-INF/signatures1.xml"]);
    }
}

#[test]
fn the_manifest_lists_every_data_object_in_the_callers_order_unsigned() {
    let container = Container::new_e(vec![
        object("z.txt", "text/plain"),
        object("a/data.bin", "application/octet-stream"),
        object("m&m.xml", "application/xml"),
    ])
    .unwrap();
    let (bytes, _) = sign(&container, &["a/data.bin"]).unwrap();
    let (manifest, names) = entry(&bytes, MANIFEST);
    assert_eq!(
        String::from_utf8(manifest).unwrap(),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\" \
         manifest:version=\"1.2\">\
         <manifest:file-entry manifest:full-path=\"/\" \
         manifest:media-type=\"application/vnd.etsi.asic-e+zip\"/>\
         <manifest:file-entry manifest:full-path=\"z.txt\" manifest:media-type=\"text/plain\"/>\
         <manifest:file-entry manifest:full-path=\"a/data.bin\" \
         manifest:media-type=\"application/octet-stream\"/>\
         <manifest:file-entry manifest:full-path=\"m&amp;m.xml\" \
         manifest:media-type=\"application/xml\"/>\
         </manifest:manifest>"
    );
    assert_eq!(
        names,
        [
            "mimetype",
            "z.txt",
            "a/data.bin",
            "m&m.xml",
            MANIFEST,
            "META-INF/signatures1.xml"
        ]
    );
    assert_eq!(
        entry(&bytes, "mimetype").0,
        b"application/vnd.etsi.asic-e+zip"
    );
    let opened = Container::open(&bytes).unwrap();
    assert_eq!(opened.form(), Form::Extended);
    let signature = opened.signature_files()[0].xades().unwrap();
    let uris: Vec<_> = signature.signatures()[0]
        .references()
        .iter()
        .filter_map(|r| r.uri())
        .collect();
    assert!(!uris.iter().any(|u| u.contains("manifest")), "{uris:?}");
}

#[test]
fn one_named_data_object_is_signed_alone() {
    let (bytes, target) = sign(&two(), &["a/data.bin"]).unwrap();
    let container = Container::open(&bytes).unwrap();
    let covered: Vec<_> = container
        .data_objects()
        .iter()
        .map(|o| (o.name(), o.covered_by().to_vec()))
        .collect();
    assert_eq!(
        covered,
        [
            ("b.txt", vec![]),
            ("a/data.bin", vec!["META-INF/signatures1.xml"])
        ]
    );
    let files = container.signature_files();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].kind(), SignatureKind::Xades);
    let document = files[0].xades().unwrap();
    let Target::Xades(id) = target else {
        panic!("a xades target");
    };
    assert_eq!(document.signatures()[0].id(), Some(id.as_str()));
}

#[test]
fn several_named_data_objects_each_have_their_reference_and_format() {
    let (bytes, _) = sign(&two(), &["a/data.bin", "b.txt"]).unwrap();
    let container = Container::open(&bytes).unwrap();
    let file = container.signature_files()[0];
    let xml = String::from_utf8(file.bytes().to_vec()).unwrap();
    let document = file.xades().unwrap();
    let signature = &document.signatures()[0];
    assert_eq!(
        signature.canonicalization(),
        Some(Canonicalization::Exclusive)
    );
    let content: Vec<_> = signature
        .references()
        .iter()
        .filter(|r| r.reference_type().is_none())
        .collect();
    let uris: Vec<_> = content.iter().map(|r| r.uri().unwrap()).collect();
    assert_eq!(uris, ["a/data.bin", "b.txt"]);
    for (reference, (name, mime_type)) in content.iter().zip([
        ("a/data.bin", "application/octet-stream"),
        ("b.txt", "text/plain"),
    ]) {
        assert_eq!(
            reference.digest_value().unwrap(),
            sha2::Sha256::digest(name.as_bytes()).as_slice()
        );
        let id = reference.id().unwrap();
        assert!(
            xml.contains(&format!(
                "<xades:DataObjectFormat ObjectReference=\"#{id}\"><xades:MimeType>{mime_type}\
                 </xades:MimeType></xades:DataObjectFormat>"
            )),
            "{xml}"
        );
    }
}

#[test]
fn naming_no_unknown_or_repeated_data_object_is_refused() {
    let container = two();
    assert_eq!(
        sign(&container, &[]).unwrap_err(),
        Error::Asic(AsicError::NoDataObjects)
    );
    for name in ["c.txt", MANIFEST, "a/", "a"] {
        assert_eq!(
            sign(&container, &["b.txt", name]).unwrap_err(),
            Error::Asic(AsicError::UnknownDataObject {
                name: name.to_owned()
            }),
            "{name:?}"
        );
    }
    assert_eq!(
        sign(&container, &["b.txt", "b.txt"]).unwrap_err(),
        Error::Asic(AsicError::RepeatedDataObject {
            name: "b.txt".to_owned()
        })
    );
}

#[test]
fn another_canonicalization_or_an_insertion_point_is_refused() {
    let options =
        xades::Options::default().signature_canonicalization(Canonicalization::Inclusive10);
    assert_eq!(
        sign_with(&two(), &["b.txt"], &options).unwrap_err(),
        Error::Asic(AsicError::NotExclusive)
    );
    let options = xades::Options::default().insertion_point("here");
    assert_eq!(
        sign_with(&two(), &["b.txt"], &options).unwrap_err(),
        Error::InsertionPointNotSupported
    );
}

#[test]
fn a_new_signature_goes_into_the_first_signature_file_free() {
    let (bytes, _) = sign(&two(), &["b.txt"]).unwrap();
    let (bytes, _) = sign(&Container::open(&bytes).unwrap(), &["a/data.bin"]).unwrap();
    let names: Vec<_> = Container::open(&bytes)
        .unwrap()
        .signature_files()
        .iter()
        .map(|f| f.name().to_owned())
        .collect();
    assert_eq!(
        names,
        ["META-INF/signatures1.xml", "META-INF/signatures2.xml"]
    );
    let zip = Zip::new(vec![
        Item::stored("mimetype", b"application/vnd.etsi.asic-e+zip"),
        Item::deflated("b.txt", b"b.txt"),
        Item::deflated("META-INF/Signatures1.xml", b"<x/>"),
        Item::deflated("META-INF/signatures3.xml", b"<x/>"),
    ]);
    let (bytes, _) = sign(&Container::open(&zip.bytes()).unwrap(), &["b.txt"]).unwrap();
    let last = Container::open(&bytes).unwrap().signature_files()[2]
        .name()
        .to_owned();
    assert_eq!(last, "META-INF/signatures2.xml");
}

#[test]
fn the_next_signature_file_follows_one_taken_beside_one_data_object() {
    let zip = Zip::new(vec![
        Item::stored("mimetype", b"application/vnd.etsi.asic-e+zip"),
        Item::deflated("b.txt", b"b.txt"),
        Item::deflated("META-INF/signatures1.xml", b"<x/>"),
    ]);
    let (bytes, _) = sign(&Container::open(&zip.bytes()).unwrap(), &["b.txt"]).unwrap();
    let names: Vec<_> = Container::open(&bytes)
        .unwrap()
        .signature_files()
        .iter()
        .map(|f| f.name().to_owned())
        .collect();
    assert_eq!(
        names,
        ["META-INF/signatures1.xml", "META-INF/signatures2.xml"]
    );
}

#[test]
fn a_commitment_for_some_objects_passes_through_the_options() {
    let options = xades::Options::default().commitment_type_for_objects(
        CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin),
        [1],
    );
    let (bytes, _) = sign_with(&two(), &["b.txt", "a/data.bin"], &options).unwrap();
    let container = Container::open(&bytes).unwrap();
    let document = container.signature_files()[0].xades().unwrap();
    let signature = &document.signatures()[0];
    let second = signature
        .references()
        .iter()
        .find(|r| r.uri() == Some("a/data.bin"))
        .unwrap()
        .id()
        .unwrap()
        .to_owned();
    let xml = String::from_utf8(container.signature_files()[0].bytes().to_vec()).unwrap();
    assert!(
        xml.contains(&format!(
            "<xades:ObjectReference>#{second}</xades:ObjectReference>"
        )),
        "{xml}"
    );
}

#[test]
fn an_asic_e_takes_no_cades() {
    assert!(matches!(
        two().sign_cades(
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            &cades::Options::default()
        ),
        Err(Error::Asic(AsicError::WrongForm { .. }))
    ));
}

#[test]
fn a_signature_file_of_an_asic_e_reaches_b_t_by_augmentation() {
    let (bytes, target) = sign(&two(), &["b.txt", "a/data.bin"]).unwrap();
    let container = Container::open(&bytes).unwrap();
    let file = "META-INF/signatures1.xml";
    let request = container
        .signature_time_stamp_request(
            file,
            &target,
            DigestAlgorithm::Sha256,
            None,
            &mut FixedRng(0x91),
        )
        .unwrap();
    let token = common::tsa::token("bt-asic-e-xades-unit", &request);
    let stamped = container
        .add_signature_time_stamp(file, &target, &token)
        .unwrap();
    let opened = Container::open(&stamped).unwrap();
    assert_eq!(opened.deviations(), []);
    let document = opened.signature_files()[0].xades().unwrap();
    assert!(
        document.signatures()[0]
            .properties()
            .iter()
            .any(|p| !p.is_signed() && p.name() == "SignatureTimeStamp")
    );
    for name in ["b.txt", "a/data.bin", MANIFEST] {
        assert_eq!(entry(&stamped, name).0, entry(&bytes, name).0, "{name}");
    }
}

#[test]
fn the_same_inputs_give_the_same_bytes() {
    assert_eq!(
        sign(&two(), &["b.txt"]).unwrap().0,
        sign(&two(), &["b.txt"]).unwrap().0
    );
}
