//! What the public API cannot reach: the work limit, which is low here.

use std::fmt::Write as _;
use std::time::Duration;

use base64ct::{Base64, Encoding as _};

use super::Documents;
use crate::jades::Reference;
use crate::validation::{Context, DigestCheck, HashFunction};
use crate::xades::Document;
use crate::xml::DSIG;

const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

#[test]
fn many_signatures_over_a_large_document_outside_are_all_checked() {
    let document = vec![b'x'; 1 << 20];
    let digest = Base64::encode_string(&HashFunction::Sha256.digest(&document));
    let signatures = (0..12).fold(String::new(), |mut out, _| {
        let _ = write!(
            out,
            "<ds:Signature><ds:SignedInfo><ds:Reference URI=\"big.bin\">\
             <ds:DigestMethod Algorithm=\"{SHA256}\"/><ds:DigestValue>{digest}</ds:DigestValue>\
             </ds:Reference></ds:SignedInfo></ds:Signature>"
        );
        out
    });
    let xml = format!("<r xmlns:ds=\"{DSIG}\">{signatures}</r>");
    let given = [Reference::new("big.bin", &document)];
    let context = Context::new(Duration::ZERO).detached_references(&given);
    let report = Document::open(xml.as_bytes()).unwrap().validate(&context);
    let references = report.signatures().iter().map(|signature| {
        let [reference] = signature.coverage().unwrap().references() else {
            panic!("one reference expected")
        };
        reference.digest()
    });
    let references: Vec<_> = references.collect();
    assert_eq!(references, [DigestCheck::Matches; 12]);
}

#[test]
fn a_document_of_many_names_counts_once() {
    let document = [b'x'; 100];
    let given = ["a", "%61", "./a"].map(|uri| Reference::new(uri, &document));
    let context = Context::new(Duration::ZERO).detached_references(&given);
    assert_eq!(Documents::of(&context).size(), 100);
    let other = [b'y'; 10];
    assert_eq!(Documents::of(&context.detached_content(&other)).size(), 110);
}
