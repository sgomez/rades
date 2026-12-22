//! What `Container::validate` finds in the XAdES signature files of a container.

use crate::cades_validate::{NOW, kinds};
use crate::common;

use common::zip::{Item, Zip};
use rades::asic::Container;
use rades::jades::Reference;
use rades::validation::{
    ContainerReport, Context, DigestCheck, FileReport, Finding, FindingKind, FormatFault, Reached, SignatureFileReport,
    SignatureReport, SignedObject,
};

/// `ñandú 100%.txt` and `docs/sub folder/hello.txt` as the references of the vectors write them.
const NANDU: &str = "%C3%B1and%C3%BA%20100%25.txt";
const HELLO: &str = "docs/sub%20folder/hello.txt";

fn validate(container: &[u8]) -> ContainerReport {
    let container = Container::open(container).unwrap();
    container.validate(&Context::new(NOW)).unwrap()
}

/// The signatures of each XAdES file, countersignatures aside.
fn xades(report: &ContainerReport) -> Vec<&[SignatureReport]> {
    let files = report.files().iter().map(|file| match file.report() {
        FileReport::Xades(report) => report.signatures(),
        other => panic!("{other:?}"),
    });
    files.collect()
}

fn findings(report: &ContainerReport) -> Vec<Vec<FindingKind>> {
    let signatures = xades(report).into_iter().flatten();
    signatures.map(kinds).collect()
}

/// The container `vector` rebuilt, each data object being what `change` gives of it, if any.
fn rebuilt(vector: &str, change: impl Fn(&str, &[u8]) -> Option<Vec<u8>>) -> Vec<u8> {
    let bytes = common::read(vector);
    let container = Container::open(&bytes).unwrap();
    let mut items = vec![Item::stored("mimetype", b"application/vnd.etsi.asic-e+zip")];
    for object in container.data_objects() {
        if let Some(content) = change(object.name(), object.content()) {
            items.push(Item::deflated(object.name(), &content));
        }
    }
    for file in container.signature_files() {
        items.push(Item::deflated(file.name(), file.bytes()));
    }
    items.push(Item::deflated("META-INF/manifest.xml", b"<manifest/>"));
    Zip::new(items).bytes()
}

fn reference(uri: &str) -> SignedObject {
    SignedObject::Reference {
        uri: uri.to_owned(),
    }
}

#[test]
fn each_xades_signature_is_validated_over_the_data_objects() {
    for (vector, signatures) in [
        ("asic/s-xades-rsa-sha256.asics", 1),
        ("asic/s-xades-difficult-name.asics", 1),
        ("asic/s-xades-cosign.asics", 2),
        ("asic/s-xades-bt.asics", 1),
        ("asic/e-xades-two.asice", 1),
        ("asic/e-xades-cosign.asice", 2),
        ("asic/e-xades-all-bt.asice", 1),
    ] {
        let found = findings(&validate(&common::read(vector)));
        assert_eq!(found, vec![Vec::new(); signatures], "{vector}");
    }
}

#[test]
fn each_xades_signature_tells_the_data_objects_it_reaches() {
    let report = validate(&common::read("asic/e-xades-two.asice"));
    let [[signature]] = xades(&report)[..] else {
        panic!("one signature expected")
    };
    let coverage = signature.coverage().unwrap();
    let external = coverage.references().iter();
    let external = external.filter(|r| *r.reached() == Reached::ExternalDocument);
    let found: Vec<_> = external.map(|r| (r.uri().unwrap(), r.digest())).collect();
    assert_eq!(found, [(NANDU, DigestCheck::Matches), (HELLO, DigestCheck::Matches)]);
    assert_eq!(coverage.uncovered_elements(), []);
}

#[test]
fn each_signature_file_is_validated() {
    let report = validate(&common::read("asic/e-xades-add-data.asice"));
    let names: Vec<_> = report.files().iter().map(SignatureFileReport::name).collect();
    assert_eq!(
        names,
        ["META-INF/signatures1.xml", "META-INF/signatures2.xml"]
    );
    assert_eq!(findings(&report), vec![Vec::new(); 2]);
}

#[test]
fn the_time_stamp_of_a_b_t_signature_is_judged() {
    let report = validate(&common::read("asic/e-xades-bt.asice"));
    let [[signature]] = xades(&report)[..] else {
        panic!("{report:?}")
    };
    let [stamp] = signature.signature_time_stamps() else {
        panic!("{signature:?}")
    };
    let found: Vec<_> = stamp.findings().iter().map(Finding::kind).collect();
    assert_eq!(found, [&FindingKind::NoCertificateChainFound]);
}

#[test]
fn an_altered_data_object_is_a_hash_failure_of_its_reference() {
    for (name, uri) in [("ñandú 100%.txt", NANDU), ("docs/sub folder/hello.txt", HELLO)] {
        let zip = rebuilt("asic/e-xades-two.asice", |object, content| {
            Some(if object == name { b"other".to_vec() } else { content.to_vec() })
        });
        let object = reference(uri);
        assert_eq!(
            findings(&validate(&zip)),
            [[FindingKind::HashFailure { object }]]
        );
    }
}

#[test]
fn a_removed_data_object_is_not_found_by_its_reference() {
    let zip = rebuilt("asic/e-xades-two.asice", |object, content| {
        (object != "docs/sub folder/hello.txt").then(|| content.to_vec())
    });
    let object = reference(HELLO);
    assert_eq!(
        findings(&validate(&zip)),
        [[FindingKind::SignedDataNotFound { object }]]
    );
}

#[test]
fn the_content_and_the_documents_of_the_context_are_ignored_for_xades() {
    let removed = rebuilt("asic/e-xades-two.asice", |object, content| {
        (object != "docs/sub folder/hello.txt").then(|| content.to_vec())
    });
    let hello = common::read("dss/hello.txt");
    let given = [Reference::new(HELLO, &hello)];
    let context = Context::new(NOW)
        .detached_content(&hello)
        .detached_references(&given);
    let container = Container::open(&removed).unwrap();
    assert_eq!(container.validate(&context).unwrap(), validate(&removed));
}

#[test]
fn a_xades_of_an_asic_e_with_no_manifest_is_a_format_failure() {
    let report = validate(&common::read("asic/e-xades-tampered-manifest.asice"));
    let fault = FormatFault::MissingManifest;
    assert_eq!(findings(&report), [[FindingKind::FormatFailure { fault }]]);
}

#[test]
fn a_xades_file_that_cannot_be_read_is_an_error() {
    let zip = common::zip::asic_s("content.txt", b"", Some(("META-INF/signatures.xml", b"<a")));
    let container = Container::open(&zip.bytes()).unwrap();
    let error = container.validate(&Context::new(NOW)).unwrap_err();
    assert_eq!(error, rades::xades::Document::open(b"<a").unwrap_err());
}
