//! That the files of a container share one work limit, which is low here, and their digests.

mod corpus;

use std::collections::BTreeMap;
use std::time::Duration;

use base64ct::{Base64, Encoding as _};

use super::{Container, Form};
use crate::ber::{Element, tlv};
use crate::cms::read::{CONTEXT_0, SEQUENCE, SET};
use crate::validation::{
    Context, Coverage, DIGESTS_READ, DigestCheck, FileReport, HASHED, HashFunction,
    ReferenceCoverage, SignatureFileReport,
};
use crate::xml::DSIG;
use crate::zip::Entry;

const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

/// A `ds:Signature` of `count` references to the data object, whose digest is that of `octets`.
fn signature(count: usize, octets: &[u8]) -> String {
    let digest = Base64::encode_string(&HashFunction::Sha256.digest(octets));
    let reference = format!(
        "<ds:Reference URI=\"big.bin\"><ds:DigestMethod Algorithm=\"{SHA256}\"/>\
         <ds:DigestValue>{digest}</ds:DigestValue></ds:Reference>"
    );
    let references = reference.repeat(count);
    format!("<ds:Signature><ds:SignedInfo>{references}</ds:SignedInfo></ds:Signature>")
}

fn extended(entries: Vec<Entry>) -> Container {
    Container {
        form: Form::Extended,
        entries,
        mimetype: None,
        media_types: BTreeMap::new(),
        deviations: Vec::new(),
        comment: Vec::new(),
    }
}

/// The coverage of each signature of each of `files` XAdES files, all with `content`, in a
/// container with the data object `object`.
fn coverages(object: &[u8], files: usize, content: &str) -> Vec<Vec<Coverage>> {
    let xml = format!("<r xmlns:ds=\"{DSIG}\">{content}</r>");
    let mut entries = vec![Entry::new("big.bin".to_owned(), object.to_vec())];
    entries.extend((0..files).map(|n| {
        let name = format!("META-INF/signatures{n}.xml");
        Entry::new(name, xml.clone().into_bytes())
    }));
    let container = extended(entries);
    let report = container.validate(&Context::new(Duration::ZERO)).unwrap();
    let files = report.files().iter().map(|file| {
        let FileReport::Xades(report) = file.report() else {
            panic!("a XAdES file expected")
        };
        let signatures = report.signatures().iter();
        signatures.map(|s| s.coverage().unwrap().clone()).collect()
    });
    files.collect()
}

fn digests(file: &[Coverage]) -> Vec<DigestCheck> {
    let references = file.iter().flat_map(Coverage::references);
    references.map(ReferenceCoverage::digest).collect()
}

#[test]
fn many_files_over_a_large_data_object_share_one_limit() {
    let files = coverages(&vec![b'x'; 1 << 18], 5, &signature(100, b"other"));
    assert_eq!(digests(&files[0])[0], DigestCheck::Differs);
    assert_eq!(digests(&files[4]), [DigestCheck::NotChecked; 100]);
}

#[test]
fn many_correct_files_over_a_large_data_object_are_all_checked() {
    let object = vec![b'x'; 1 << 20];
    let files = coverages(&object, 12, &signature(1, &object));
    let found: Vec<_> = files.iter().flat_map(|file| digests(file)).collect();
    assert_eq!(found, [DigestCheck::Matches; 12]);
}

#[test]
fn many_files_that_leave_out_many_elements_end_in_their_roots_alone() {
    let content = "<b/>".repeat(50) + &signature(0, b"").repeat(5);
    let files = coverages(b"", 6, &content);
    assert_eq!(files[0][0].uncovered_elements().len(), 50);
    let [root] = files[5][0].uncovered_elements() else {
        panic!("one element expected")
    };
    assert_eq!(root.name(), "r");
}

#[test]
fn a_file_over_a_large_element_of_its_own_is_checked() {
    let element = format!("<a Id=\"a\">{}</a>", "x".repeat(1 << 15));
    let canonical = element.replacen("<a ", &format!("<a xmlns:ds=\"{DSIG}\" "), 1);
    let signature = signature(4, canonical.as_bytes()).replace("big.bin", "#a");
    let files = coverages(b"", 1, &(element + &signature));
    assert_eq!(digests(&files[0]), [DigestCheck::Matches; 4]);
}

fn detached() -> Vec<u8> {
    let signature = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/cades/bb-detached-rsa-sha256.p7m"
    ));
    signature.unwrap()
}

/// `signature` with its signer `count` times.
fn with_signers(signature: &[u8], count: usize) -> Vec<u8> {
    let children = |element: Element<'_>, tag| -> Vec<Vec<u8>> {
        let children = element.children(tag).unwrap();
        children.map(|c| c.unwrap().raw().to_vec()).collect()
    };
    let content_info = children(Element::from_ber(signature).unwrap(), SEQUENCE);
    let signed_data = children(Element::from_ber(&content_info[1]).unwrap(), CONTEXT_0).remove(0);
    let mut fields = children(Element::from_ber(&signed_data).unwrap(), SEQUENCE);
    let infos = fields.pop().unwrap();
    let infos = children(Element::from_ber(&infos).unwrap(), SET).concat();
    fields.push(tlv(&[SET], &infos.repeat(count)).unwrap());
    let signed_data = tlv(&[SEQUENCE], &fields.concat()).unwrap();
    let signed_data = tlv(&[CONTEXT_0], &signed_data).unwrap();
    tlv(&[SEQUENCE], &[&content_info[0][..], &signed_data].concat()).unwrap()
}

#[test]
fn choosing_the_manifest_of_each_signer_does_not_search_them_all() {
    const COUNT: usize = 100;
    let name = "META-INF/signature.p7s";
    let mut entries: Vec<_> = (0..COUNT)
        .map(|n| {
            let manifest = format!(
                "<a:ASiCManifest xmlns:a=\"http://uri.etsi.org/02918/v1.2.1#\">\
                 <a:SigReference URI=\"{name}\"/><!--{n}--></a:ASiCManifest>"
            );
            let name = format!("META-INF/ASiCManifest{n}.xml");
            Entry::new(name, manifest.into_bytes())
        })
        .collect();
    let signature = with_signers(&detached(), COUNT);
    entries.push(Entry::new(name.to_owned(), signature));
    let before = DIGESTS_READ.get();
    let report = extended(entries).validate(&Context::new(Duration::ZERO));
    let read = DIGESTS_READ.get() - before;
    let report = report.unwrap();
    let file = &report.files()[0];
    assert_eq!(file.manifests().len(), COUNT);
    let FileReport::Cades(report) = file.report() else {
        panic!("a CAdES file expected")
    };
    assert_eq!(report.signatures().len(), COUNT);
    assert!(read <= 4 * (COUNT + COUNT), "{read} digests read");
}

#[test]
fn a_file_that_several_manifests_list_is_hashed_once_for_each_hash_function() {
    let object = vec![b'x'; 1 << 16];
    let signature = detached();
    let reference = |method: &str, hash: HashFunction| {
        let digest = Base64::encode_string(&hash.digest(&object));
        format!(
            "<a:DataObjectReference URI=\"big.bin\"><ds:DigestMethod Algorithm=\"{method}\"/>\
             <ds:DigestValue>{digest}</ds:DigestValue></a:DataObjectReference>"
        )
    };
    let references = reference(SHA256, HashFunction::Sha256).repeat(2)
        + &reference(
            "http://www.w3.org/2001/04/xmlenc#sha512",
            HashFunction::Sha512,
        );
    let mut entries = vec![Entry::new("big.bin".to_owned(), object.clone())];
    for n in 0..3 {
        let name = format!("META-INF/signature{n}.p7s");
        let manifest = format!(
            "<a:ASiCManifest xmlns:a=\"http://uri.etsi.org/02918/v1.2.1#\" xmlns:ds=\"{DSIG}\">\
             <a:SigReference URI=\"{name}\"/>{references}</a:ASiCManifest>"
        );
        entries.push(Entry::new(
            format!("META-INF/ASiCManifest{n}.xml"),
            manifest.into_bytes(),
        ));
        entries.push(Entry::new(name, signature.clone()));
    }
    let before = HASHED.get();
    let report = extended(entries).validate(&Context::new(Duration::ZERO));
    let hashed = HASHED.get() - before;
    let report = report.unwrap();
    let manifests = report
        .files()
        .iter()
        .flat_map(SignatureFileReport::manifests);
    let digests = manifests.flat_map(|m| m.references().iter().map(ReferenceCoverage::digest));
    assert_eq!(digests.collect::<Vec<_>>(), [DigestCheck::Matches; 9]);
    assert_eq!(hashed / object.len(), 2);
}
