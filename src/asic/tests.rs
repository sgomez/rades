use super::names::{from_uri, next_xades, to_uri};
use super::{AsicError, Container, DataObject, Deviation, Form};
use crate::Error;
use crate::zip::{self, DosTime, Entry, Method};

const XADES_ROOT: &str = "<asic:XAdESSignatures xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\">\
    <ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo>\
    <ds:Reference URI=\"META-INF/manifest.xml\"/></ds:SignedInfo></ds:Signature>\
    </asic:XAdESSignatures>";

fn archive(entries: &[(&str, &[u8], Method)]) -> Vec<u8> {
    let entries: Vec<Entry> = entries
        .iter()
        .map(|(name, content, method)| Entry::new(*name, content.to_vec(), *method))
        .collect();
    zip::write(&entries, DosTime::EPOCH).unwrap()
}

/// Clears the UTF-8 flag of every entry.
fn without_utf8_flag(mut bytes: Vec<u8>) -> Vec<u8> {
    for signature in [&b"PK\x03\x04"[..], b"PK\x01\x02"] {
        let flags = if signature[2] == 3 { 7 } else { 9 };
        let starts: Vec<usize> = bytes
            .windows(4)
            .enumerate()
            .filter(|(_, w)| *w == signature)
            .map(|(i, _)| i)
            .collect();
        for at in starts {
            bytes[at + flags] &= !0x08;
        }
    }
    bytes
}

#[test]
fn names_become_relative_uris_and_back() {
    assert_eq!(to_uri("a b/ñ%.txt"), "a%20b/%C3%B1%25.txt");
    assert_eq!(from_uri("a%20b/%C3%B1%25.txt").unwrap(), "a b/ñ%.txt");
    assert_eq!(from_uri("/doc.xml").unwrap(), "doc.xml");
    assert_eq!(from_uri("#id"), None);
    assert_eq!(from_uri("http://x/y"), None);
}

#[test]
fn new_signature_files_take_the_first_free_name() {
    assert_eq!(next_xades([].into_iter()), "META-INF/signatures.xml");
    let taken = ["META-INF/SIGNATURES.xml", "META-INF/signatures1.xml"];
    assert_eq!(next_xades(taken.into_iter()), "META-INF/signatures2.xml");
}

#[test]
fn a_foreign_asic_s_reports_its_deviations() {
    let bytes = without_utf8_flag(archive(&[
        ("doc.pdf", b"%PDF", Method::Deflate),
        ("mimetype", b"application/pdf", Method::Deflate),
        ("META-INF/signatures.p7s", b"not read", Method::Deflate),
        ("META-INF/extra.txt", b"x", Method::Stored),
    ]));
    let container = Container::open(&bytes).unwrap();
    assert_eq!(container.form(), Form::Simple);
    let deviations = container.deviations();
    for expected in [
        Deviation::MimetypeNotFirst,
        Deviation::MimetypeCompressed,
        Deviation::MimetypeValue {
            value: "application/pdf".to_owned(),
        },
        Deviation::NotUtf8Name {
            name: "doc.pdf".to_owned(),
        },
        Deviation::ExtraMetaInfFile {
            name: "META-INF/extra.txt".to_owned(),
        },
        Deviation::OldName {
            name: "META-INF/signatures.p7s".to_owned(),
        },
    ] {
        assert!(deviations.contains(&expected), "{expected:?}");
    }
}

#[test]
fn a_foreign_rewrite_copies_all_but_mimetype() {
    let bytes = archive(&[
        ("a.txt", b"aaaa", Method::Deflate),
        (
            "mimetype",
            b"application/vnd.etsi.asic-e+zip",
            Method::Deflate,
        ),
        ("META-INF/manifest.xml", b"<m/>", Method::Deflate),
    ]);
    let before = zip::read(&bytes).unwrap();
    let after = zip::read(&Container::open(&bytes).unwrap().to_bytes().unwrap()).unwrap();
    assert_eq!(after[0].name, "mimetype");
    assert_eq!(after[0].method, Method::Stored);
    assert!(!after[0].local_extra);
    for name in ["a.txt", "META-INF/manifest.xml"] {
        let local = |entries: &[Entry]| {
            let entry = entries.iter().find(|e| e.name == name).unwrap();
            entry.raw.as_ref().unwrap().local.clone()
        };
        assert_eq!(local(&before), local(&after), "{name}");
    }
}

#[test]
fn other_deviations() {
    let bytes = archive(&[
        (
            "mimetype",
            b"application/vnd.etsi.asic-e+zip",
            Method::Stored,
        ),
        ("A.txt", b"1", Method::Stored),
        ("a.txt", b"2", Method::Stored),
        (
            "META-INF/signatures.xml",
            b"<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"/>",
            Method::Stored,
        ),
    ]);
    let container = Container::open(&bytes).unwrap();
    assert_eq!(
        container.deviations(),
        [
            Deviation::CaseCollision {
                first: "A.txt".to_owned(),
                second: "a.txt".to_owned()
            },
            Deviation::OtherRoot {
                name: "META-INF/signatures.xml".to_owned(),
                root: "ds:Signature".to_owned()
            },
            Deviation::NoManifest,
        ]
    );
}

#[test]
fn opendocument_is_not_asic() {
    let bytes = archive(&[(
        "mimetype",
        b"application/vnd.oasis.opendocument.text",
        Method::Stored,
    )]);
    assert_eq!(
        Container::open(&bytes).unwrap_err(),
        Error::Asic(AsicError::OpenDocument)
    );
}

#[test]
fn a_signed_manifest_takes_no_data_object() {
    let bytes = archive(&[
        (
            "mimetype",
            b"application/vnd.etsi.asic-e+zip",
            Method::Stored,
        ),
        ("a.txt", b"1", Method::Stored),
        ("META-INF/manifest.xml", b"<m/>", Method::Stored),
        (
            "META-INF/signatures.xml",
            XADES_ROOT.as_bytes(),
            Method::Stored,
        ),
    ]);
    let mut container = Container::open(&bytes).unwrap();
    assert_eq!(
        container.add_data_objects(vec![DataObject::new("b.txt", "text/plain", b"2".to_vec())]),
        Err(Error::Asic(AsicError::ManifestSigned))
    );
}

#[test]
fn a_new_manifest_lists_every_data_object() {
    let container = Container::new_e(vec![
        DataObject::new("a&b.txt", "text/plain", b"1".to_vec()),
        DataObject::new("c.xml", "text/xml", b"<c/>".to_vec()),
    ])
    .unwrap();
    let manifest = container.entry("META-INF/manifest.xml").unwrap();
    let text = String::from_utf8(manifest.content.clone()).unwrap();
    assert!(text.contains(
        "manifest:full-path=\"/\" manifest:media-type=\"application/vnd.etsi.asic-e+zip\""
    ));
    assert!(text.contains("manifest:full-path=\"a&amp;b.txt\" manifest:media-type=\"text/plain\""));
    let mut grown = container.clone();
    grown
        .add_data_objects(vec![DataObject::new("d.bin", "application/x", vec![0])])
        .unwrap();
    let names: Vec<&str> = grown
        .data_objects()
        .iter()
        .map(super::DataObjectEntry::name)
        .collect();
    assert_eq!(names, ["a&b.txt", "c.xml", "d.bin"]);
    let grown_manifest = String::from_utf8(
        grown
            .entry("META-INF/manifest.xml")
            .unwrap()
            .content
            .clone(),
    )
    .unwrap();
    assert!(grown_manifest.starts_with(text.trim_end_matches("</manifest:manifest>\n")));
    assert!(grown_manifest.contains("manifest:full-path=\"d.bin\""));
}

#[test]
fn a_container_without_mimetype_reports_it() {
    let bytes = archive(&[
        ("doc.txt", b"text", Method::Deflate),
        ("META-INF/signature.p7s", b"not read", Method::Deflate),
    ]);
    let container = Container::open(&bytes).unwrap();
    assert!(container.deviations().contains(&Deviation::MimetypeAbsent));
}

#[test]
fn the_manifest_lists_data_objects_in_the_order_given() {
    let container = Container::new_e(vec![
        DataObject::new("b.txt", "text/plain", b"b".to_vec()),
        DataObject::new("a.xml", "text/xml", b"a".to_vec()),
    ])
    .unwrap();
    let manifest = &container.entry(super::names::MANIFEST).unwrap().content;
    let manifest = String::from_utf8_lossy(manifest);
    assert!(manifest.find("b.txt").unwrap() < manifest.find("a.xml").unwrap());
}
