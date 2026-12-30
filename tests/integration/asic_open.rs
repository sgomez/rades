//! Opening ASiC containers built by hand: their form, data objects and signature files.

use crate::common;

use std::fmt::Write as _;

use common::zip::{Descriptor, Item, Zip, asic_s};
use rades::asic::{AsicError, Container, DataObjectEntry, Form, SignatureKind};
use rades::cades::{self, Content};
use rades::xades::{self, Detached};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const MIMETYPE_E: &[u8] = b"application/vnd.etsi.asic-e+zip";

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(1_792_584_000).unwrap()
}

fn cades_detached(content: &[u8]) -> Vec<u8> {
    let pending = cades::sign(
        Content::Detached(content),
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        &cades::Options::default(),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn xades_detached(references: &[Detached]) -> Vec<u8> {
    let pending = xades::sign_detached(
        references,
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        &xades::Options::default(),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn manifest(entries: &[(&str, &str)]) -> Vec<u8> {
    let ns = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";
    let mut xml = format!(
        "<manifest:manifest xmlns:manifest=\"{ns}\">\
         <manifest:file-entry manifest:full-path=\"/\" \
         manifest:media-type=\"application/vnd.etsi.asic-e+zip\"/>"
    );
    for (path, media_type) in entries {
        write!(
            xml,
            "<manifest:file-entry manifest:full-path=\"{path}\" \
             manifest:media-type=\"{media_type}\"/>"
        )
        .unwrap();
    }
    (xml + "</manifest:manifest>").into_bytes()
}

fn names(container: &Container) -> Vec<&str> {
    container
        .data_objects()
        .iter()
        .map(DataObjectEntry::name)
        .collect()
}

#[test]
fn an_asic_s_with_cades_opens_and_its_signature_covers_its_data_object() {
    let signature = cades_detached(b"hello");
    let zip = asic_s(
        "hello.txt",
        b"hello",
        Some(("META-INF/signature.p7s", &signature)),
    );

    let container = Container::open(&zip.bytes()).unwrap();

    assert_eq!(container.form(), Form::Simple);
    let objects = container.data_objects();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].name(), "hello.txt");
    assert_eq!(objects[0].content(), b"hello");
    assert_eq!(objects[0].covered_by(), ["META-INF/signature.p7s"]);
    let [file] = container.signature_files()[..] else {
        panic!("not one signature file")
    };
    assert_eq!(file.name(), "META-INF/signature.p7s");
    assert_eq!(file.kind(), SignatureKind::Cades);
    assert_eq!(file.bytes(), signature);
    assert_eq!(file.cades().unwrap().signers().len(), 1);
}

#[test]
fn an_asic_e_lists_each_data_object_with_its_mime_type_and_what_covers_it() {
    let signature = xades_detached(&[Detached::from_bytes("a.txt", "text/plain", b"a")]);
    let zip = Zip::new(vec![
        Item::stored("mimetype", MIMETYPE_E),
        Item::deflated("a.txt", b"a"),
        Item::deflated("dir/b.xml", b"<b/>"),
        Item::deflated(
            "META-INF/manifest.xml",
            &manifest(&[("a.txt", "text/plain"), ("dir/b.xml", "application/xml")]),
        ),
        Item::deflated("META-INF/signatures1.xml", &signature),
    ]);

    let container = Container::open(&zip.bytes()).unwrap();

    assert_eq!(container.form(), Form::Extended);
    let objects = container.data_objects();
    assert_eq!(names(&container), ["a.txt", "dir/b.xml"]);
    assert_eq!(objects[0].mime_type(), Some("text/plain"));
    assert_eq!(objects[1].mime_type(), Some("application/xml"));
    assert_eq!(objects[0].covered_by(), ["META-INF/signatures1.xml"]);
    assert!(
        objects[1].covered_by().is_empty(),
        "an unsigned data object"
    );
    let files = container.signature_files();
    assert_eq!(files.len(), 1, "manifest.xml is not a signature file");
    assert_eq!(files[0].kind(), SignatureKind::Xades);
    assert_eq!(files[0].xades().unwrap().signatures().len(), 1);
}

#[test]
fn a_xades_reference_percent_encoded_covers_the_entry_it_names() {
    let signature = xades_detached(&[Detached::from_bytes("a%20b.txt", "text/plain", b"a")]);
    let zip = Zip::new(vec![
        Item::stored("mimetype", MIMETYPE_E),
        Item::deflated("a b.txt", b"a"),
        Item::deflated("META-INF/signatures.xml", &signature),
    ]);

    let container = Container::open(&zip.bytes()).unwrap();

    assert_eq!(
        container.data_objects()[0].covered_by(),
        ["META-INF/signatures.xml"]
    );
}

#[test]
fn a_same_document_reference_covers_no_entry() {
    let signature =
        b"<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo>\
        <ds:Reference URI=\"#a\"/>\
        </ds:SignedInfo></ds:Signature>";
    let zip = Zip::new(vec![
        Item::stored("mimetype", MIMETYPE_E),
        Item::deflated("#a", b"a"),
        Item::deflated("META-INF/signatures.xml", signature),
    ]);

    let container = Container::open(&zip.bytes()).unwrap();

    assert_eq!(names(&container), ["#a"]);
    assert_eq!(container.data_objects()[0].covered_by(), [""; 0]);
}

#[test]
fn a_p7s_or_tst_file_whose_name_says_otherwise_is_no_signature_file() {
    let zip = Zip::new(vec![
        Item::stored("mimetype", MIMETYPE_E),
        Item::deflated("a.txt", b"a"),
        Item::deflated("META-INF/manifest.xml", &manifest(&[])),
        Item::deflated("META-INF/sealed.p7s", b"not decoded"),
        Item::deflated("META-INF/token.tst", b"not decoded"),
    ]);

    let container = Container::open(&zip.bytes()).unwrap();

    assert_eq!(container.signature_files().len(), 0);
}

#[test]
fn an_asic_manifest_and_its_cades_signature_cover_the_data_objects_it_lists() {
    let asic_manifest = b"<asic:ASiCManifest xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\">\
        <asic:SigReference URI=\"META-INF/signature001.p7s\" MimeType=\"application/pkcs7-signature\"/>\
        <asic:DataObjectReference URI=\"a.txt\"/>\
        </asic:ASiCManifest>";
    let signature = cades_detached(asic_manifest);
    let zip = Zip::new(vec![
        Item::stored("mimetype", MIMETYPE_E),
        Item::deflated("a.txt", b"a"),
        Item::deflated("b.txt", b"b"),
        Item::deflated("META-INF/ASiCManifest001.xml", asic_manifest),
        Item::deflated("META-INF/signature001.p7s", &signature),
    ]);

    let container = Container::open(&zip.bytes()).unwrap();

    let kinds: Vec<_> = container
        .signature_files()
        .iter()
        .map(|f| (f.name(), f.kind()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("META-INF/ASiCManifest001.xml", SignatureKind::AsicManifest),
            ("META-INF/signature001.p7s", SignatureKind::Cades),
        ]
    );
    let objects = container.data_objects();
    assert_eq!(
        objects[0].covered_by(),
        ["META-INF/ASiCManifest001.xml", "META-INF/signature001.p7s"]
    );
    assert_eq!(objects[1].covered_by(), [""; 0]);
}

#[test]
fn a_time_stamp_file_is_read_as_its_token() {
    let stamped = common::read("cades/bb-attached-rsa-sha256-content-time-stamp.p7m");
    let decoded = cades::decode(&stamped).unwrap();
    let token = decoded.signers()[0].content_time_stamps()[0].clone();
    let zip = asic_s(
        "hello.txt",
        b"hello",
        Some(("META-INF/timestamp.tst", token.as_bytes())),
    );

    let container = Container::open(&zip.bytes()).unwrap();

    let [file] = container.signature_files()[..] else {
        panic!("not one signature file")
    };
    assert_eq!(file.kind(), SignatureKind::TimeStamp);
    assert_eq!(file.time_stamp().unwrap(), token);
    assert_eq!(
        container.data_objects()[0].covered_by(),
        ["META-INF/timestamp.tst"]
    );
}

#[test]
fn mimetype_late_deflated_or_absent_does_not_stop_opening() {
    let late = Zip::new(vec![
        Item::deflated("a.txt", b"a"),
        Item::deflated("mimetype", MIMETYPE_E),
    ]);
    assert_eq!(
        Container::open(&late.bytes()).unwrap().form(),
        Form::Extended
    );

    let absent_s = Zip::new(vec![
        Item::deflated("a.txt", b"a"),
        Item::deflated("META-INF/signature.p7s", b"not decoded on opening"),
    ]);
    let container = Container::open(&absent_s.bytes()).unwrap();
    assert_eq!(container.form(), Form::Simple);
    assert_eq!(names(&container), ["a.txt"], "mimetype is no data object");

    let absent_e = Zip::new(vec![
        Item::deflated("a.txt", b"a"),
        Item::deflated("b.txt", b"b"),
    ]);
    assert_eq!(
        Container::open(&absent_e.bytes()).unwrap().form(),
        Form::Extended
    );
}

#[test]
fn without_mimetype_one_data_object_and_a_manifest_are_an_asic_e() {
    for manifest in ["META-INF/manifest.xml", "META-INF/ASiCManifest.xml"] {
        let zip = Zip::new(vec![
            Item::deflated("a.txt", b"a"),
            Item::deflated(manifest, b"<m/>"),
        ]);
        assert_eq!(
            Container::open(&zip.bytes()).unwrap().form(),
            Form::Extended,
            "{manifest}"
        );
    }
}

#[test]
fn a_foreign_mimetype_leaves_the_form_to_the_entries() {
    let zip = Zip::new(vec![
        Item::stored("mimetype", b"application/zip"),
        Item::deflated("a.txt", b"a"),
    ]);

    assert_eq!(Container::open(&zip.bytes()).unwrap().form(), Form::Simple);
}

#[test]
fn data_descriptors_are_read_whatever_the_local_header_zeroes() {
    let partial = [
        [true, true, true],
        [false, true, true],
        [true, false, false],
        [false, false, true],
    ];
    for zeroed in partial {
        for signature in [true, false] {
            let descriptor = Descriptor { signature, zeroed };
            for zip64 in [false, true] {
                let zip = Zip {
                    zip64,
                    ..asic_s("a.txt", b"described", None)
                };
                let mut zip = zip;
                zip.items[1] = zip.items[1].clone().described(descriptor);
                let container = Container::open(&zip.bytes())
                    .unwrap_or_else(|e| panic!("{descriptor:?} zip64 {zip64}: {e}"));
                assert_eq!(container.data_objects()[0].content(), b"described");
            }
        }
    }
}

#[test]
fn a_zip64_archive_is_read() {
    let zip = Zip {
        zip64: true,
        ..asic_s("a.txt", b"sixty-four", None)
    };

    let container = Container::open(&zip.bytes()).unwrap();

    assert_eq!(container.form(), Form::Simple);
    assert_eq!(container.data_objects()[0].content(), b"sixty-four");
}

#[test]
fn extra_fields_and_comments_are_read() {
    let mut zip = asic_s("a.txt", b"a", None);
    zip.items[1].local_extra = b"\x55\x54\x05\x00\x01\x00\x00\x00\x00".to_vec();
    zip.items[1].central_extra = b"\x55\x54\x05\x00\x01\x00\x00\x00\x00".to_vec();
    zip.items[1].comment = b"an entry comment".to_vec();
    zip.comment = b"an archive comment".to_vec();

    let container = Container::open(&zip.bytes()).unwrap();

    assert_eq!(container.data_objects()[0].content(), b"a");
}

#[test]
fn a_false_end_record_in_the_comment_does_not_fool_the_reader() {
    let mut zip = asic_s("a.txt", b"a", None);
    let decoy = Zip::new(vec![Item::stored("decoy.txt", b"decoy")]).build();
    zip.comment = decoy.bytes[decoy.end..].to_vec();

    let container = Container::open(&zip.bytes()).unwrap();

    assert_eq!(names(&container), ["a.txt"]);
}

#[test]
fn a_name_without_the_utf8_flag_is_code_page_437() {
    let mut zip = asic_s("x", b"a", None);
    zip.items[1] = zip.items[1].clone().cp437(b"caf\x82 \x9b.txt");

    let container = Container::open(&zip.bytes()).unwrap();

    assert_eq!(names(&container), ["café ¢.txt"]);
}

#[test]
fn directories_are_no_data_objects() {
    let zip = Zip::new(vec![
        Item::stored("mimetype", MIMETYPE_E),
        Item::stored("dir/", b""),
        Item::deflated("dir/a.txt", b"a"),
        Item::stored("META-INF/", b""),
    ]);

    assert_eq!(
        names(&Container::open(&zip.bytes()).unwrap()),
        ["dir/a.txt"]
    );
}

#[test]
fn an_opendocument_file_is_refused_by_name() {
    let zip = Zip::new(vec![
        Item::stored("mimetype", b"application/vnd.oasis.opendocument.text"),
        Item::deflated("content.xml", b"<office:document-content/>"),
        Item::deflated("META-INF/manifest.xml", &manifest(&[])),
    ]);

    let error = Container::open(&zip.bytes()).unwrap_err();
    assert_eq!(error, Error::Asic(AsicError::OpenDocument));
    assert_eq!(
        AsicError::OpenDocument.to_string(),
        "an opendocument file is not an asic container"
    );
}

#[test]
fn the_form_is_the_one_mimetype_names() {
    let zip = Zip::new(vec![
        Item::stored("mimetype", MIMETYPE_E),
        Item::deflated("a.txt", b"a"),
        Item::deflated("META-INF/signatures.xml", b"<not-read/>"),
    ]);

    assert_eq!(
        Container::open(&zip.bytes()).unwrap().form(),
        Form::Extended
    );
}

#[test]
fn an_asic_manifest_resolves_its_references_from_the_root_of_the_container() {
    let manifest = |uris: &[&str]| {
        let element = |uri: &&str| format!("<asic:DataObjectReference URI=\"{uri}\"/>");
        let references = uris.iter().map(element).collect::<Vec<_>>().concat();
        format!(
            "<asic:ASiCManifest xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\">\
             <asic:SigReference URI=\"/META-INF/signature.p7s\"/>{references}\
             <asic:Extension><asic:DataObjectReference URI=\"nested.txt\"/></asic:Extension>\
             </asic:ASiCManifest>"
        )
    };
    let uris = [
        "/slash.txt",
        "a%20b.txt",
        "../outside.txt",
        "//host.txt",
        "file:scheme.txt",
    ];
    let names = [
        "slash.txt",
        "a b.txt",
        "outside.txt",
        "host.txt",
        "scheme.txt",
        "nested.txt",
    ];
    let mut items = vec![Item::stored("mimetype", MIMETYPE_E)];
    items.extend(names.map(|name| Item::deflated(name, b"a")));
    items.push(Item::deflated(
        "META-INF/ASiCManifest.xml",
        manifest(&uris).as_bytes(),
    ));
    items.push(Item::deflated("META-INF/signature.p7s", b"sig"));

    let container = Container::open(&Zip::new(items).bytes()).unwrap();

    let covered: Vec<_> = container
        .data_objects()
        .iter()
        .filter(|o| !o.covered_by().is_empty())
        .map(|o| (o.name(), o.covered_by().to_vec()))
        .collect();
    let by = vec!["META-INF/ASiCManifest.xml", "META-INF/signature.p7s"];
    assert_eq!(covered, [("slash.txt", by.clone()), ("a b.txt", by)]);
}
