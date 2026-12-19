//! Augmentation to B-T (O-11) of a signature inside a container, and the rewrite it makes.

use crate::common;

use common::FixedRng;
use common::zip::{Descriptor, Item, Zip, records};
use rades::asic::{AsicError, Container, Target};
use rades::cades::{self, SignerPath};
use rades::time_stamp::{TimeStampError, TimeStampRequest, TimeStampToken};
use rades::xades::Canonicalization;
use rades::{DigestAlgorithm, Error};

const CADES: &str = "META-INF/signature.p7s";
const XADES: &str = "META-INF/signatures.xml";
const MIMETYPE_S: &[u8] = b"application/vnd.etsi.asic-s+zip";

fn golden(name: &str) -> Container {
    Container::open(&common::read(&format!("asic/{name}.asics"))).unwrap()
}

fn request(container: &Container, file: &str, target: &Target) -> TimeStampRequest {
    container
        .signature_time_stamp_request(
            file,
            target,
            DigestAlgorithm::Sha256,
            None,
            &mut FixedRng(0x91),
        )
        .unwrap()
}

fn first_signer() -> Target {
    cades_signer(&golden("s-cades-rsa-sha256"))
}

fn cades_signer(container: &Container) -> Target {
    let decoded = container.signature_files()[0].cades().unwrap();
    Target::Cades(decoded.signers()[0].signature_value().to_vec())
}

fn xades_id(container: &Container) -> Target {
    let document = container.signature_files()[0].xades().unwrap();
    Target::Xades(document.signatures()[0].id().unwrap().to_owned())
}

fn cades_token() -> TimeStampToken {
    let container = golden("s-cades-rsa-sha256");
    common::tsa::token(
        "bt-asic-s-cades-rsa",
        &request(&container, CADES, &first_signer()),
    )
}

#[test]
fn the_cades_request_covers_the_signature_value() {
    let container = golden("s-cades-rsa-sha256");
    let signature = container.signature_files()[0].bytes().to_vec();
    let expected = cades::signature_time_stamp_request(
        &signature,
        &SignerPath::signer(0),
        DigestAlgorithm::Sha256,
        None,
        &mut FixedRng(0x91),
    )
    .unwrap();
    assert_eq!(
        request(&container, CADES, &first_signer()).as_bytes(),
        expected.as_bytes()
    );
}

#[test]
fn the_xades_request_covers_the_signature_value_with_exclusive_c14n() {
    let container = golden("s-xades-rsa-sha256");
    let document = container.signature_files()[0].xades().unwrap();
    let expected = document
        .signature_time_stamp_request(
            &SignerPath::signer(0),
            Canonicalization::Exclusive,
            DigestAlgorithm::Sha256,
            None,
            &mut FixedRng(0x91),
        )
        .unwrap();
    let target = xades_id(&container);
    assert_eq!(
        request(&container, XADES, &target).as_bytes(),
        expected.as_bytes()
    );
}

#[test]
fn a_cades_signature_reaches_b_t_inside_its_file() {
    let container = golden("s-cades-rsa-sha256");
    let bytes = container
        .add_signature_time_stamp(CADES, &first_signer(), &cades_token())
        .unwrap();
    let stamped = Container::open(&bytes).unwrap();
    assert_eq!(stamped.deviations(), []);
    let decoded = stamped.signature_files()[0].cades().unwrap();
    assert_eq!(decoded.signers()[0].signature_time_stamps().len(), 1);
}

#[test]
fn a_xades_signature_named_by_its_id_reaches_b_t() {
    let container = golden("s-xades-rsa-sha256");
    let target = xades_id(&container);
    let token = common::tsa::token("bt-asic-s-xades-rsa", &request(&container, XADES, &target));
    let bytes = container
        .add_signature_time_stamp(XADES, &target, &token)
        .unwrap();
    let stamped = Container::open(&bytes).unwrap();
    assert_eq!(stamped.deviations(), []);
    let document = stamped.signature_files()[0].xades().unwrap();
    assert!(
        document.signatures()[0]
            .properties()
            .iter()
            .any(|p| !p.is_signed() && p.name() == "SignatureTimeStamp")
    );
}

#[test]
fn a_token_over_another_signature_is_refused() {
    let container = golden("s-cades-ecdsa-sha256");
    assert_eq!(
        container
            .add_signature_time_stamp(CADES, &cades_signer(&container), &cades_token())
            .unwrap_err(),
        Error::TimeStamp(TimeStampError::ImprintMismatch)
    );
}

#[test]
fn a_file_that_is_not_a_signature_file_of_the_container_is_refused() {
    let container = golden("s-cades-rsa-sha256");
    for file in [XADES, "content.txt", "META-INF/other.p7s"] {
        assert_eq!(
            container
                .signature_time_stamp_request(
                    file,
                    &first_signer(),
                    DigestAlgorithm::Sha256,
                    None,
                    &mut FixedRng(0x91)
                )
                .unwrap_err(),
            Error::Asic(AsicError::UnknownSignatureFile {
                name: file.to_owned()
            }),
            "{file}"
        );
    }
}

#[test]
fn a_target_of_the_other_format_is_refused() {
    let cades = golden("s-cades-rsa-sha256");
    let xades = golden("s-xades-rsa-sha256");
    for (container, file, target) in [
        (&cades, CADES, Target::Xades("id".to_owned())),
        (&xades, XADES, first_signer()),
    ] {
        assert_eq!(
            container
                .add_signature_time_stamp(file, &target, &cades_token())
                .unwrap_err(),
            Error::Asic(AsicError::WrongTarget {
                name: file.to_owned()
            })
        );
    }
}

#[test]
fn a_time_stamp_file_takes_no_signature_time_stamp() {
    let token = cades_token();
    let zip = Zip::new(vec![
        Item::stored("mimetype", MIMETYPE_S),
        Item::deflated("content.txt", &common::read("cades/content.txt")),
        Item::deflated("META-INF/timestamp.tst", token.as_bytes()),
    ]);
    let container = Container::open(&zip.bytes()).unwrap();
    assert_eq!(
        container
            .add_signature_time_stamp("META-INF/timestamp.tst", &first_signer(), &token)
            .unwrap_err(),
        Error::Asic(AsicError::WrongTarget {
            name: "META-INF/timestamp.tst".to_owned()
        })
    );
}

#[test]
fn an_unknown_cades_signature_value_is_refused() {
    let container = golden("s-cades-ecdsa-sha256");
    assert_eq!(
        container
            .add_signature_time_stamp(CADES, &first_signer(), &cades_token())
            .unwrap_err(),
        Error::Asic(AsicError::UnknownSigner)
    );
}

#[test]
fn an_unknown_xades_id_is_refused() {
    let container = golden("s-xades-rsa-sha256");
    assert_eq!(
        container
            .signature_time_stamp_request(
                XADES,
                &Target::Xades("nowhere".to_owned()),
                DigestAlgorithm::Sha256,
                None,
                &mut FixedRng(0x91)
            )
            .unwrap_err(),
        Error::Asic(AsicError::UnknownSignature {
            id: "nowhere".to_owned()
        })
    );
}

/// The CAdES golden vector as another program might write it: `mimetype` late and deflated, the
/// data object behind a data descriptor, extra `META-INF` files, one with a code page 437 name,
/// entry and archive comments.
fn foreign() -> Zip {
    let container = golden("s-cades-rsa-sha256");
    let content = container.data_objects()[0].content().to_vec();
    let signature = container.signature_files()[0].bytes().to_vec();
    let mut data = Item::deflated("content.txt", &content).described(Descriptor::ALL_ZERO);
    data.comment = b"entry comment".to_vec();
    let mut zip = Zip::new(vec![
        data,
        Item::deflated("META-INF/notes.txt", b"kept"),
        Item::stored("META-INF/x", b"").cp437(b"META-INF/r\x82sum\x82.txt"),
        Item::deflated("mimetype", MIMETYPE_S),
        Item::deflated(CADES, &signature),
    ]);
    zip.comment = b"archive comment".to_vec();
    zip
}

#[test]
fn a_rewrite_changes_only_the_stamped_file_and_mimetype() {
    let before = foreign().bytes();
    let bytes = Container::open(&before)
        .unwrap()
        .add_signature_time_stamp(CADES, &first_signer(), &cades_token())
        .unwrap();
    let after = records(&bytes);
    let names: Vec<&[u8]> = after.iter().map(|r| r.name.as_slice()).collect();
    assert_eq!(
        names,
        [
            &b"mimetype"[..],
            b"content.txt",
            b"META-INF/notes.txt",
            b"META-INF/r\x82sum\x82.txt",
            CADES.as_bytes(),
        ]
    );
    let unchanged = |name: &[u8]| {
        let find = |records: &[common::zip::Record]| {
            records.iter().find(|r| r.name == name).unwrap().clone()
        };
        let (old, new) = (find(&records(&before)), find(&after));
        assert_eq!(old.local, new.local, "{}", String::from_utf8_lossy(name));
        assert_eq!(old.comment, new.comment);
    };
    unchanged(b"content.txt");
    unchanged(b"META-INF/notes.txt");
    unchanged(b"META-INF/r\x82sum\x82.txt");
    assert_eq!(after[0].local[8..10], [0, 0], "mimetype is stored");
    assert_eq!(
        after[0].local[28..30],
        [0, 0],
        "mimetype has no extra field"
    );
    assert!(after[0].local.ends_with(MIMETYPE_S));
    assert!(bytes.ends_with(b"\x0f\x00archive comment"));
    let reopened = Container::open(&bytes).unwrap();
    assert_eq!(
        reopened.signature_files()[0].cades().unwrap().signers()[0]
            .signature_time_stamps()
            .len(),
        1
    );
}

#[test]
fn a_zip64_entry_is_copied_with_its_offset_moved_in_its_extra_field() {
    let mut zip = foreign();
    zip.zip64 = true;
    let built = zip.build();
    let data_object = &built.bytes[built.locals[0]..built.locals[1]];
    let bytes = Container::open(&built.bytes)
        .unwrap()
        .add_signature_time_stamp(CADES, &first_signer(), &cades_token())
        .unwrap();
    assert!(bytes.windows(data_object.len()).any(|w| w == data_object));
    let reopened = Container::open(&bytes).unwrap();
    assert_eq!(
        reopened.data_objects()[0].content(),
        common::read("cades/content.txt")
    );
}
