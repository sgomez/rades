use super::{AsicManifest, ObjectReference};
use crate::asic::Container;
use crate::zip::{self, DosTime, Method, NewEntry};

const SIGNATURE: &str = "<asic:SigReference URI=\"META-INF/signature.p7s\"/>";
const DIGEST: &str =
    "<ds:DigestMethod Algorithm=\"urn:hash\"/><ds:DigestValue>AQID</ds:DigestValue>";

fn manifest(root: &str, children: &str) -> AsicManifest {
    let xml = format!(
        "<asic:{root} xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\" \
         xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{children}</asic:{root}>"
    );
    AsicManifest::read(xml.as_bytes())
}

fn object(uri: &str, children: &str) -> String {
    format!("<asic:DataObjectReference URI=\"{uri}\">{children}</asic:DataObjectReference>")
}

fn uris(manifest: &AsicManifest) -> Vec<&str> {
    manifest.objects.iter().map(|o| o.uri.as_str()).collect()
}

#[test]
fn a_conformant_manifest_gives_its_sig_reference_and_each_reference_as_written() {
    let children = [
        SIGNATURE,
        &object("/a%20b.txt", DIGEST),
        &object(
            "../missing",
            "<ds:DigestMethod Algorithm=\"urn:other\"/><ds:DigestValue>\n AQ ID\n</ds:DigestValue>",
        ),
        "<asic:ASiCManifestExtensions/>",
    ];
    let manifest = manifest("ASiCManifest", &children.concat());
    assert!(manifest.conforms);
    assert_eq!(
        manifest.signature.as_deref(),
        Some("META-INF/signature.p7s")
    );
    let reference = |uri: &str, algorithm: &str| ObjectReference {
        uri: uri.to_owned(),
        algorithm: Some(algorithm.to_owned()),
        digest: Some(vec![1, 2, 3]),
    };
    assert_eq!(
        manifest.objects,
        [
            reference("/a%20b.txt", "urn:hash"),
            reference("../missing", "urn:other")
        ]
    );
}

#[test]
fn what_does_not_conform_is_told_and_the_rest_still_read() {
    let sound = object("a", DIGEST);
    let broken = [
        sound.clone(),
        format!("{SIGNATURE}{SIGNATURE}{sound}"),
        format!("<asic:SigReference/>{sound}"),
        format!("{SIGNATURE}{sound}<asic:DataObjectReference>{DIGEST}</asic:DataObjectReference>"),
        format!(
            "{SIGNATURE}{sound}{}",
            object("b", "<ds:DigestValue>AQID</ds:DigestValue>")
        ),
        format!(
            "{SIGNATURE}{sound}{}",
            object(
                "b",
                "<ds:DigestMethod/><ds:DigestValue>AQID</ds:DigestValue>"
            )
        ),
        format!(
            "{SIGNATURE}{sound}{}",
            object("b", "<ds:DigestMethod Algorithm=\"urn:hash\"/>")
        ),
        format!(
            "{SIGNATURE}{sound}{}",
            object(
                "b",
                "<ds:DigestMethod Algorithm=\"urn:hash\"/><ds:DigestValue>*</ds:DigestValue>"
            )
        ),
    ];
    for children in broken {
        let manifest = manifest("ASiCManifest", &children);
        assert!(!manifest.conforms, "{children}");
        assert_eq!(uris(&manifest)[0], "a", "{children}");
    }
}

#[test]
fn a_manifest_with_no_reference_or_another_root_does_not_conform() {
    let none = manifest("ASiCManifest", SIGNATURE);
    assert!(!none.conforms);
    assert_eq!(none.signature.as_deref(), Some("META-INF/signature.p7s"));

    let other = manifest("Manifest", &format!("{SIGNATURE}{}", object("a", DIGEST)));
    assert!(!other.conforms);
    assert_eq!(uris(&other), ["a"]);
}

#[test]
fn only_the_children_of_the_root_are_read() {
    let extension = format!(
        "<asic:Extension>{SIGNATURE}{}</asic:Extension>",
        object("b", DIGEST)
    );
    let manifest = manifest(
        "ASiCManifest",
        &format!("{}{extension}", object("a", DIGEST)),
    );
    assert_eq!(manifest.signature, None);
    assert_eq!(uris(&manifest), ["a"]);
}

#[test]
fn what_is_not_xml_names_no_signature_and_lists_nothing() {
    let manifest = AsicManifest::read(b"not xml");
    assert!(!manifest.conforms);
    assert_eq!(manifest.signature, None);
    assert_eq!(manifest.objects, []);
}

#[test]
fn a_reference_resolves_among_every_file_of_the_container() {
    let files: [(&str, &[u8]); 4] = [
        ("mimetype", b"application/vnd.etsi.asic-e+zip\n"),
        ("a b.txt", b"a"),
        ("folder/", b""),
        ("META-INF/signature.p7s", b"sig"),
    ];
    let entries: Vec<_> = files
        .iter()
        .map(|&(name, content)| NewEntry::Made {
            name,
            content,
            method: Method::Stored,
        })
        .collect();
    let time = der::DateTime::new(2026, 1, 1, 0, 0, 0).unwrap();
    let bytes = zip::write(&entries, &[], DosTime::from(time)).unwrap();
    let container = Container::open(&bytes).unwrap();
    for (uri, (name, content)) in [
        ("mimetype", files[0]),
        ("/a%20b.txt", files[1]),
        ("a b.txt", files[1]),
        ("META-INF/signature.p7s", files[3]),
    ] {
        assert_eq!(container.referenced(uri), Some((name, content)), "{uri}");
    }
    for uri in ["folder/", "//a%20b.txt", "../a%20b.txt", "b.txt", "file:a"] {
        assert_eq!(container.referenced(uri), None, "{uri}");
    }
}
