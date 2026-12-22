//! What `Container::open` reads but rades would not create, reported in the order found.

use crate::common;

use common::zip::{Descriptor, Item, Zip};
use rades::asic::{Container, Deviation, Form};

const MIMETYPE_S: &[u8] = b"application/vnd.etsi.asic-s+zip";
const MIMETYPE_E: &[u8] = b"application/vnd.etsi.asic-e+zip";
const ASIC_NS: &str = "http://uri.etsi.org/02918/v1.2.1#";
const EXTRA: [u8; 4] = [0xFE, 0xCA, 0, 0];

fn deviations(zip: &Zip) -> Vec<Deviation> {
    Container::open(&zip.bytes()).unwrap().deviations().to_vec()
}

fn xades(root: &str) -> Vec<u8> {
    format!("<{root} xmlns:asic=\"{ASIC_NS}\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"/>")
        .into_bytes()
}

fn asic_s(extra: Vec<Item>) -> Zip {
    let mut items = vec![
        Item::stored("mimetype", MIMETYPE_S),
        Item::deflated("a.txt", b"a"),
        Item::deflated("META-INF/signature.p7s", b"sig"),
    ];
    items.extend(extra);
    Zip::new(items)
}

#[test]
fn a_baseline_container_has_no_deviations() {
    assert_eq!(deviations(&asic_s(Vec::new())), []);
}

#[test]
fn a_missing_mimetype_is_a_deviation() {
    let mut zip = asic_s(Vec::new());
    zip.items.remove(0);
    assert_eq!(deviations(&zip), [Deviation::MimetypeAbsent]);
}

#[test]
fn a_late_mimetype_is_a_deviation() {
    let mut zip = asic_s(Vec::new());
    let mimetype = zip.items.remove(0);
    zip.items.push(mimetype);
    assert_eq!(deviations(&zip), [Deviation::MimetypeNotFirst]);
}

#[test]
fn a_compressed_mimetype_is_a_deviation() {
    let mut zip = asic_s(Vec::new());
    zip.items[0] = Item::deflated("mimetype", MIMETYPE_S);
    assert_eq!(deviations(&zip), [Deviation::MimetypeCompressed]);
}

#[test]
fn a_mimetype_with_an_extra_field_is_a_deviation() {
    let mut zip = asic_s(Vec::new());
    zip.items[0].local_extra = EXTRA.to_vec();
    assert_eq!(deviations(&zip), [Deviation::MimetypeExtraField]);
}

#[test]
fn a_foreign_mimetype_is_a_deviation_with_its_value() {
    let mut zip = asic_s(Vec::new());
    zip.items[0] = Item::stored("mimetype", b"text/plain");
    assert_eq!(
        deviations(&zip),
        [Deviation::MimetypeValue {
            value: "text/plain".into()
        }]
    );
}

#[test]
fn a_data_descriptor_on_mimetype_alone_is_no_deviation() {
    let mut zip = asic_s(Vec::new());
    zip.items[0] = Item::stored("mimetype", MIMETYPE_S).described(Descriptor::ALL_ZERO);
    assert_eq!(deviations(&zip), []);
}

#[test]
fn a_non_ascii_name_without_the_flag_is_a_deviation() {
    let mut zip = asic_s(Vec::new());
    zip.items[1] = Item::deflated("x", b"a").cp437(b"caf\x82.txt");
    assert_eq!(
        deviations(&zip),
        [Deviation::NotUtf8Name {
            name: "caf\u{e9}.txt".into()
        }]
    );
}

#[test]
fn a_pure_ascii_name_without_the_flag_raises_nothing() {
    let mut zip = asic_s(Vec::new());
    zip.items[1] = Item::deflated("a.txt", b"a").cp437(b"a.txt");
    assert_eq!(deviations(&zip), []);
}

#[test]
fn an_extra_meta_inf_file_in_an_asic_s_is_a_deviation() {
    let zip = asic_s(vec![Item::deflated("META-INF/notes.txt", b"n")]);
    assert_eq!(
        deviations(&zip),
        [Deviation::ExtraMetaInfFile {
            name: "META-INF/notes.txt".into()
        }]
    );
}

#[test]
fn an_old_signature_name_in_an_asic_s_is_a_deviation() {
    let mut zip = asic_s(Vec::new());
    zip.items[2] = Item::deflated("META-INF/signatures.p7s", b"sig");
    assert_eq!(
        deviations(&zip),
        [Deviation::OldName {
            name: "META-INF/signatures.p7s".into()
        }]
    );
}

fn asic_e(items: Vec<Item>) -> Zip {
    let mut all = vec![
        Item::stored("mimetype", MIMETYPE_E),
        Item::deflated("a.txt", b"a"),
    ];
    all.extend(items);
    Zip::new(all)
}

#[test]
fn a_signature_file_in_a_meta_inf_subfolder_is_a_deviation() {
    let signatures = Item::deflated("META-INF/signatures.xml", &xades("asic:XAdESSignatures"));
    let hidden = Item::deflated("META-INF/old/signature.p7s", b"sig");
    let zip = asic_e(vec![
        Item::deflated("META-INF/manifest.xml", b"<m/>"),
        signatures,
        hidden,
    ]);
    assert_eq!(
        deviations(&zip),
        [Deviation::SignatureInSubfolder {
            name: "META-INF/old/signature.p7s".into()
        }]
    );
}

#[test]
fn another_root_of_a_xades_file_is_a_deviation() {
    let zip = asic_e(vec![
        Item::deflated("META-INF/manifest.xml", b"<m/>"),
        Item::deflated("META-INF/signatures.xml", &xades("ds:Signature")),
    ]);
    assert_eq!(
        deviations(&zip),
        [Deviation::OtherRoot {
            name: "META-INF/signatures.xml".into(),
            root: "ds:Signature".into()
        }]
    );
}

#[test]
fn the_asic_name_in_another_namespace_or_another_name_in_it_is_another_root() {
    for (root, namespace) in [
        ("asic:XAdESSignatures", "urn:other"),
        ("asic:Signatures", ASIC_NS),
    ] {
        let xml = format!("<{root} xmlns:asic=\"{namespace}\"/>");
        let zip = asic_e(vec![
            Item::deflated("META-INF/manifest.xml", b"<m/>"),
            Item::deflated("META-INF/signatures.xml", xml.as_bytes()),
        ]);
        assert_eq!(
            deviations(&zip),
            [Deviation::OtherRoot {
                name: "META-INF/signatures.xml".into(),
                root: root.into()
            }]
        );
    }
}

#[test]
fn names_that_differ_only_in_case_are_a_deviation() {
    let zip = asic_e(vec![
        Item::deflated("A.txt", b"b"),
        Item::deflated("META-INF/manifest.xml", b"<m/>"),
    ]);
    assert_eq!(
        deviations(&zip),
        [Deviation::CaseCollision {
            first: "a.txt".into(),
            second: "A.txt".into()
        }]
    );
}

#[test]
fn an_asic_e_with_xades_and_no_manifest_is_a_deviation() {
    let zip = asic_e(vec![Item::deflated(
        "META-INF/signatures.xml",
        &xades("asic:XAdESSignatures"),
    )]);
    let container = Container::open(&zip.bytes()).unwrap();
    assert_eq!(container.form(), Form::Extended);
    assert_eq!(container.deviations(), [Deviation::NoManifest]);
}

#[test]
fn deviations_come_in_the_order_found() {
    let mut zip = asic_s(vec![Item::deflated("META-INF/notes.txt", b"n")]);
    zip.items[0] = Item::deflated("mimetype", MIMETYPE_S);
    let found = deviations(&zip);
    assert_eq!(
        found,
        [
            Deviation::MimetypeCompressed,
            Deviation::ExtraMetaInfFile {
                name: "META-INF/notes.txt".into()
            }
        ]
    );
}

#[test]
fn an_asic_s_with_no_signature_file_is_a_deviation() {
    let mut zip = asic_s(Vec::new());
    zip.items.remove(2);
    assert_eq!(deviations(&zip), [Deviation::NoSignatureFile]);
}

#[test]
fn a_time_stamp_is_the_signature_file_of_an_asic_s() {
    let mut zip = asic_s(Vec::new());
    zip.items[2] = Item::deflated("META-INF/timestamp.tst", b"tst");
    assert!(!deviations(&zip).contains(&Deviation::NoSignatureFile));
}
