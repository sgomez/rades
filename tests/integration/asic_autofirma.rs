//! ASiC-S containers made by AutoFirma with the test PKI: deflated `mimetype` and data
//! descriptors on every entry.

use crate::common;

use rades::asic::{Container, Deviation, Form, SignatureKind};

fn open(name: &str) -> Container {
    Container::open(&common::read(&format!("autofirma/{name}"))).unwrap()
}

#[test]
fn autofirmas_cades_asic_s_opens_with_its_deflated_mimetype_reported() {
    let container = open("asic-s-cades-rsa.asics");
    assert_eq!(container.form(), Form::Simple);
    assert_eq!(container.deviations(), [Deviation::MimetypeCompressed]);
    let files = container.signature_files();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].kind(), SignatureKind::Cades);
    assert!(files[0].cades().is_ok());
    let objects = container.data_objects();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].content(), common::read("pki/content.txt"));
    assert_eq!(objects[0].covered_by(), ["META-INF/signature.p7s"]);
}

#[test]
fn autofirmas_xades_asic_s_opens_with_its_deflated_mimetype_reported() {
    let container = open("asic-s-xades-rsa.asics");
    assert_eq!(container.form(), Form::Simple);
    assert_eq!(container.deviations(), [Deviation::MimetypeCompressed]);
    let files = container.signature_files();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].kind(), SignatureKind::Xades);
    assert_eq!(files[0].xades().unwrap().signatures().len(), 1);
    let objects = container.data_objects();
    assert_eq!(objects[0].content(), common::read("pki/content.txt"));
    assert_eq!(objects[0].covered_by(), ["META-INF/signatures.xml"]);
}
