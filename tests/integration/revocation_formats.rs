//! One B-T of `tests/revocation` in each format but CAdES.

use crate::common;

use common::pdf::one_page;
use common::revocation::{ES256, certificate, certificates, rng, signing_time, token, value};
use rades::DigestAlgorithm::Sha256;
use rades::asic::{Container, DataObject};
use rades::cades::{self, Certificates, SignerPath};
use rades::{jades, pades, xades};

const CONTENT: &[u8] = b"rades test content\n";

#[test]
fn a_time_stamped_pdf() {
    let blank = one_page("", &[]).build();
    let options = pades::Options::default()
        .chain(certificates(&["ca"]))
        .time_stamp_allowance(4096);
    let pending = pades::Document::open(&blank)
        .unwrap()
        .sign(
            &certificate("signer"),
            ES256,
            signing_time(),
            &options,
            &mut rng(),
        )
        .unwrap();
    let signature = value(&pending.data_to_sign()[0]);
    let signed = pending.complete(&[signature]).unwrap();
    let document = pades::Document::open(&signed).unwrap();
    let request = document
        .signature_time_stamp_request("Signature1", Sha256, None, &mut rng())
        .unwrap();
    let stamped = document
        .add_signature_time_stamp("Signature1", &token("tsa", &request))
        .unwrap();
    common::assert_golden("revocation/bt.pdf", &stamped);
}

#[test]
fn a_time_stamped_xml() {
    let pending = xades::sign_enveloping(
        CONTENT,
        "text/plain",
        &certificate("signer"),
        ES256,
        signing_time(),
        &xades::Options::default(),
    )
    .unwrap();
    let signature = value(&pending.data_to_sign()[0]);
    let signed = pending.complete(&[signature]).unwrap();
    let document = xades::Document::open(&signed).unwrap();
    let path = SignerPath::signer(0);
    let exclusive = xades::Canonicalization::Exclusive;
    let request = document
        .signature_time_stamp_request(&path, exclusive, Sha256, None, &mut rng())
        .unwrap();
    let stamped = document
        .add_signature_time_stamp(&path, exclusive, &token("tsa", &request))
        .unwrap();
    common::assert_golden("revocation/bt.xml", &stamped);
}

#[test]
fn a_time_stamped_jws() {
    let pending = jades::sign(
        jades::Payload::Attached(CONTENT),
        jades::Serialization::Flattened,
        &certificate("signer"),
        ES256,
        signing_time(),
        &jades::Options::default().certificate_chain(certificates(&["ca"])),
    )
    .unwrap();
    let signature = value(&pending.data_to_sign()[0]);
    let signed = pending.complete(&[signature]).unwrap();
    let jws = jades::Jws::open(&signed).unwrap();
    let path = SignerPath::signer(0);
    let request = jws
        .signature_time_stamp_request(&path, Sha256, None, &mut rng())
        .unwrap();
    let stamped = jws
        .add_signature_time_stamp(&path, &token("tsa", &request))
        .unwrap();
    common::assert_golden("revocation/bt.jws", &stamped);
}

#[test]
fn a_time_stamped_container() {
    let content = DataObject::new("content.txt", "text/plain", CONTENT.to_vec());
    let options = cades::Options::default().certificates(Certificates::Chain(certificates(&["ca"])));
    let pending = Container::new_s(content)
        .unwrap()
        .sign_cades(&certificate("signer"), ES256, signing_time(), &options)
        .unwrap();
    let signature = value(&pending.data_to_sign()[0]);
    let (signed, target) = pending.complete(&[signature]).unwrap();
    let container = Container::open(&signed).unwrap();
    let file = "META-INF/signature.p7s";
    let request = container
        .signature_time_stamp_request(file, &target, Sha256, None, &mut rng())
        .unwrap();
    let stamped = container
        .add_signature_time_stamp(file, &target, &token("tsa", &request))
        .unwrap();
    common::assert_golden("revocation/bt.asics", &stamped);
}
