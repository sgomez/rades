//! XAdES B-T golden vectors: rades', AutoFirma's and DSS's B-B signatures time-stamped;
//! `oracles/dss` validates them and has DSS add the same tokens, and `oracles/autofirma` verifies
//! them.

use crate::common;

use common::tsa::stamp_xml;
use rades::DigestAlgorithm::{Sha256, Sha512};
use rades::cades::SignerPath;
use rades::xades::Canonicalization::{self, Exclusive, Inclusive10};

fn stamp(input: &str, path: &SignerPath, c14n: Canonicalization, name: &str) -> Vec<u8> {
    stamp_xml(
        &common::read(input),
        path,
        c14n,
        Sha256,
        &format!("bt-xades-{name}"),
    )
}

fn first() -> SignerPath {
    SignerPath::signer(0)
}

/// `XAdES/BT/1..3`: a B-B signature in each packaging time-stamped.
#[test]
fn each_packaging_matches_its_golden_vector() {
    for (name, input) in [
        ("enveloping", "xades/enveloping-rsa-sha256.xml"),
        ("enveloped", "xades/enveloped-open.xml"),
        ("enveloped-utf16", "xades/enveloped-utf16.xml"),
        ("detached-digest", "xades/detached-digest.xml"),
        ("enveloped-latin2", "xades/enveloped-latin2.xml"),
        ("enveloped-latin9", "xades/enveloped-latin9.xml"),
        ("enveloped-windows1252", "xades/enveloped-windows1252.xml"),
    ] {
        let stamped = stamp(input, &first(), Exclusive, name);
        common::assert_golden(&format!("xades/bt-{name}.xml"), &stamped);
    }
}

/// `XAdES/BT/4`: a signature with a claimed role.
#[test]
fn a_signature_with_a_claimed_role_matches_its_golden_vector() {
    let stamped = stamp(
        "xades/enveloping-place-roles.xml",
        &first(),
        Exclusive,
        "place-roles",
    );
    common::assert_golden("xades/bt-place-roles.xml", &stamped);
}

#[test]
fn a_time_stamp_in_inclusive_c14n_matches_its_golden_vector() {
    let stamped = stamp(
        "xades/enveloping-rsa-sha256.xml",
        &first(),
        Inclusive10,
        "enveloping-c14n10",
    );
    common::assert_golden("xades/bt-enveloping-c14n10.xml", &stamped);
}

#[test]
fn a_second_time_stamp_matches_its_golden_vector() {
    let once = stamp(
        "xades/enveloping-rsa-sha256.xml",
        &first(),
        Exclusive,
        "enveloping",
    );
    let twice = stamp_xml(
        &once,
        &first(),
        Exclusive,
        Sha512,
        "bt-xades-enveloping-second",
    );
    common::assert_golden("xades/bt-enveloping-twice.xml", &twice);
}

#[test]
fn both_co_signatures_time_stamped_match_their_golden_vector() {
    let one = stamp(
        "xades/enveloped-open-cosign.xml",
        &first(),
        Exclusive,
        "cosign-first",
    );
    let both = stamp_xml(
        &one,
        &SignerPath::signer(1),
        Exclusive,
        Sha256,
        "bt-xades-cosign-second",
    );
    common::assert_golden("xades/bt-cosign.xml", &both);
}

#[test]
fn a_tampered_copy_matches_its_golden_vector() {
    let stamped = stamp(
        "xades/enveloping-rsa-sha256.xml",
        &first(),
        Exclusive,
        "enveloping",
    );
    let tampered = common::replace(&stamped, b"T12:00:00Z<", b"T13:00:00Z<");
    common::assert_golden("xades/bt-enveloping-tampered.xml", &tampered);
}

#[test]
fn a_time_stamp_over_another_signature_matches_its_golden_vector() {
    let token = |xml: &[u8]| {
        let xml = String::from_utf8(xml.to_vec()).unwrap();
        let start = xml.find("<xades:EncapsulatedTimeStamp ").unwrap();
        let start = start + xml[start..].find('>').unwrap() + 1;
        let end = start + xml[start..].find('<').unwrap();
        xml[start..end].to_owned()
    };
    let stamped = stamp(
        "xades/enveloping-rsa-sha256.xml",
        &first(),
        Exclusive,
        "enveloping",
    );
    let other = common::read("xades/bt-dss-enveloping-rsa.xml");
    let tampered = common::replace(
        &stamped,
        token(&stamped).as_bytes(),
        token(&other).as_bytes(),
    );
    common::assert_golden("xades/bt-enveloping-tampered-stamp.xml", &tampered);
}

#[test]
fn autofirmas_signatures_time_stamped_match_their_golden_vectors() {
    for (name, path) in [
        ("enveloping-rsa", first()),
        ("enveloped-rsa-sha512", first()),
        ("enveloped-rsa-age", first()),
        ("detached-rsa", first()),
        ("externally-detached-rsa", first()),
        ("countersigned-rsa", first().countersignature(0)),
    ] {
        let stamped = stamp(
            &format!("autofirma/xades-{name}.xml"),
            &path,
            Exclusive,
            &format!("autofirma-{name}"),
        );
        common::assert_golden(&format!("xades/bt-autofirma-{name}.xml"), &stamped);
    }
}

#[test]
fn dsss_signatures_time_stamped_match_their_golden_vectors() {
    for (name, path, token) in [
        ("enveloped-ecdsa", first(), "dss-enveloped-ecdsa"),
        ("enveloping-rsa", first(), "dss-enveloping-rsa"),
        (
            "countersigned",
            first().countersignature(0),
            "dss-countersignature",
        ),
    ] {
        let stamped = stamp(
            &format!("xades-foreign/dss-{name}.xml"),
            &path,
            Exclusive,
            token,
        );
        common::assert_golden(&format!("xades/bt-dss-{name}.xml"), &stamped);
    }
}

/// Co-signatures of an enveloping and of a detached signature, one signature of each stamped.
#[test]
fn time_stamped_co_signatures_match_their_golden_vectors() {
    for (name, path) in [
        ("enveloping-cosign", first()),
        ("detached-bytes-cosign", SignerPath::signer(1)),
    ] {
        let stamped = stamp(&format!("xades/{name}.xml"), &path, Exclusive, name);
        common::assert_golden(&format!("xades/bt-{name}.xml"), &stamped);
    }
}
