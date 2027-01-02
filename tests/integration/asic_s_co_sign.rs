//! Co-signing an ASiC-S (O-06): the new signature goes into its one signature file.

use crate::common;

use common::FixedRng;
use common::zip::{Item, asic_s, records};
use der::asn1::ObjectIdentifier;
use rades::asic::{AsicError, Container, DataObject, Deviation, SignatureKind, Target};
use rades::cades::{self, SignerPath};
use rades::xades;
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ECDSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
const CADES: &str = "META-INF/signature.p7s";
const XADES: &str = "META-INF/signatures.xml";
const MIME_TYPE_ATTRIBUTE: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.1733.2.1");

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(1_792_584_000).unwrap()
}

fn hello() -> Container {
    Container::new_s(DataObject::new(
        "hello.txt",
        "text/plain",
        b"hello".to_vec(),
    ))
    .unwrap()
}

fn cades_signed() -> Vec<u8> {
    cades_signed_with_target().0
}

fn cades_signed_with_target() -> (Vec<u8>, Target) {
    let pending = hello()
        .sign_cades(
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            &cades::Options::default(),
        )
        .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn co_sign_cades(container: &Container, file: &str) -> Result<(Vec<u8>, Target), Error> {
    let pending = container.co_sign_cades(
        file,
        &common::certificate("signer-ecdsa"),
        ECDSA_SHA256,
        time(),
        &cades::Options::default(),
    )?;
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    pending.complete(&[value])
}

#[test]
fn a_cades_co_signature_adds_a_signer_to_the_one_signature_file() {
    let signed = cades_signed();
    let container = Container::open(&signed).unwrap();
    let earlier = container.signature_files()[0].cades().unwrap().signers()[0].clone();
    let (bytes, target) = co_sign_cades(&container, CADES).unwrap();
    let container = Container::open(&bytes).unwrap();
    assert_eq!(container.deviations(), []);
    let files = container.signature_files();
    assert_eq!(files.len(), 1);
    assert_eq!(
        (files[0].name(), files[0].kind()),
        (CADES, SignatureKind::Cades)
    );
    let decoded = files[0].cades().unwrap();
    assert_eq!(decoded.signers().len(), 2);
    let Target::Cades(value) = target else {
        panic!("not a cades target: {target:?}");
    };
    let new = (0..2)
        .find(|&i| decoded.signers()[i].signature_value() == value)
        .unwrap();
    assert_eq!(
        decoded.signers()[new].certificate(),
        Some(&common::certificate("signer-ecdsa"))
    );
    assert_eq!(
        decoded.signers()[1 - new].signature_value(),
        earlier.signature_value()
    );
    assert_eq!(decoded.content(), None);
    let old = records(&signed);
    let now = records(&bytes);
    assert_eq!(now[1], old[1], "the data object is copied byte for byte");
}

fn xades_signed() -> Vec<u8> {
    let pending = hello()
        .sign_xades(
            &["hello.txt"],
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            &xades::Options::default(),
        )
        .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap().0
}

fn co_sign_xades(
    container: &Container,
    file: &str,
    options: &xades::Options,
) -> Result<(Vec<u8>, Target), Error> {
    let pending = container.co_sign_xades(
        file,
        &common::certificate("signer-ecdsa"),
        ECDSA_SHA256,
        time(),
        options,
    )?;
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    pending.complete(&[value])
}

#[test]
fn a_xades_co_signature_goes_detached_under_the_asic_root_of_the_one_signature_file() {
    let signed = xades_signed();
    let container = Container::open(&signed).unwrap();
    let earlier = container.signature_files()[0].bytes().to_vec();
    let (bytes, target) = co_sign_xades(&container, XADES, &xades::Options::default()).unwrap();
    let container = Container::open(&bytes).unwrap();
    assert_eq!(container.deviations(), []);
    let files = container.signature_files();
    assert_eq!(files.len(), 1);
    assert_eq!(
        (files[0].name(), files[0].kind()),
        (XADES, SignatureKind::Xades)
    );
    let document = files[0].xades().unwrap();
    let [first, second] = document.signatures() else {
        panic!("two signatures");
    };
    assert_eq!(target, Target::Xades(second.id().unwrap().to_owned()));
    assert_eq!(
        second.certificate(),
        Some(&common::certificate("signer-ecdsa"))
    );
    let uris = |s: &xades::Signature| -> Vec<Option<String>> {
        s.references()
            .iter()
            .filter(|r| r.reference_type().is_none())
            .map(|r| r.uri().map(str::to_owned))
            .collect()
    };
    assert_eq!(uris(second), [Some("hello.txt".to_owned())]);
    assert_eq!(uris(first), uris(second));
    let xml = String::from_utf8(files[0].bytes().to_vec()).unwrap();
    assert_eq!(xml.matches(">text/plain<").count(), 2, "{xml}");
    let earlier = String::from_utf8(earlier).unwrap();
    let signature =
        &earlier[earlier.find("<ds:Signature ").unwrap()..earlier.rfind("</asic:").unwrap()];
    assert!(
        xml.contains(signature),
        "the earlier signature keeps its bytes"
    );
    assert_eq!(records(&bytes)[1], records(&signed)[1]);
}

/// The signature file of [`xades_signed`] with its root start tag `asic:XAdESSignatures` and
/// prefix `asic` replaced.
fn xades_rooted(root: &str, prefix: &str) -> Vec<u8> {
    let signed = Container::open(&xades_signed()).unwrap();
    let xml = String::from_utf8(signed.signature_files()[0].bytes().to_vec()).unwrap();
    xml.replace("asic:XAdESSignatures", root)
        .replace("xmlns:asic=", &format!("xmlns:{prefix}="))
        .into_bytes()
}

#[test]
fn a_xades_co_signature_keeps_the_prefix_of_the_asic_root() {
    let zip = asic_s(
        "hello.txt",
        b"hello",
        Some((XADES, &xades_rooted("a:XAdESSignatures", "a"))),
    );
    let container = Container::open(&zip.bytes()).unwrap();
    let (bytes, _) = co_sign_xades(&container, XADES, &xades::Options::default()).unwrap();
    let container = Container::open(&bytes).unwrap();
    let xml = String::from_utf8(container.signature_files()[0].bytes().to_vec()).unwrap();
    assert!(xml.contains("<a:XAdESSignatures xmlns:a="), "{xml}");
    assert_eq!(
        container.signature_files()[0]
            .xades()
            .unwrap()
            .signatures()
            .len(),
        2
    );
}

#[test]
fn a_xades_co_signature_refuses_another_root_in_the_asic_namespace() {
    let zip = asic_s(
        "hello.txt",
        b"hello",
        Some((XADES, &xades_rooted("asic:Signatures", "asic"))),
    );
    let container = Container::open(&zip.bytes()).unwrap();
    assert_eq!(
        co_sign_xades(&container, XADES, &xades::Options::default()).unwrap_err(),
        Error::RootMismatch {
            found: "asic:Signatures".to_owned()
        }
    );
}

#[test]
fn a_xades_co_signature_protects_an_earlier_whole_document_or_same_document_reference() {
    let reference = |uri: &str| {
        format!(
            "<ds:Reference URI=\"{uri}\"><ds:DigestMethod \
             Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\
             <ds:DigestValue>AA==</ds:DigestValue></ds:Reference></ds:SignedInfo>"
        )
    };
    let signed = String::from_utf8(xades_rooted("asic:XAdESSignatures", "asic")).unwrap();
    for (root, uri) in [("", ""), (" Id=\"all\"", "#all")] {
        let xml = signed
            .replacen(
                "<asic:XAdESSignatures",
                &format!("<asic:XAdESSignatures{root}"),
                1,
            )
            .replacen("</ds:SignedInfo>", &reference(uri), 1);
        let zip = asic_s("hello.txt", b"hello", Some((XADES, xml.as_bytes())));
        let container = Container::open(&zip.bytes()).unwrap();
        assert!(
            matches!(
                co_sign_xades(&container, XADES, &xades::Options::default()),
                Err(Error::EarlierSignatureBroken { signature: 1, .. })
            ),
            "{uri:?}"
        );
    }
}

fn asic_error(result: Result<(Vec<u8>, Target), Error>) -> AsicError {
    match result {
        Err(Error::Asic(error)) => error,
        other => panic!("not an asic error: {other:?}"),
    }
}

#[test]
fn an_asic_s_that_holds_a_time_stamp_takes_no_signature() {
    let token = common::read("tsa/content.tsr");
    let only = asic_s(
        "hello.txt",
        b"hello",
        Some(("META-INF/timestamp.tst", &token)),
    );
    let mut both = asic_s(
        "hello.txt",
        b"hello",
        Some((
            CADES,
            Container::open(&cades_signed()).unwrap().signature_files()[0].bytes(),
        )),
    );
    both.items
        .push(Item::deflated("META-INF/timestamp.tst", &token));
    for zip in [only, both] {
        let container = Container::open(&zip.bytes()).unwrap();
        for file in ["META-INF/timestamp.tst", CADES] {
            assert_eq!(
                asic_error(co_sign_cades(&container, file)),
                AsicError::TimeStamped
            );
        }
        assert_eq!(
            asic_error(co_sign_xades(&container, XADES, &xades::Options::default())),
            AsicError::TimeStamped
        );
        let signed = container.sign_cades(
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            &cades::Options::default(),
        );
        assert_eq!(signed.unwrap_err(), Error::Asic(AsicError::TimeStamped));
    }
}

#[test]
fn the_signature_file_has_to_be_there_and_of_the_format() {
    let container = Container::open(&cades_signed()).unwrap();
    assert_eq!(
        asic_error(co_sign_cades(&container, "META-INF/other.p7s")),
        AsicError::UnknownSignatureFile {
            name: "META-INF/other.p7s".to_owned()
        }
    );
    assert_eq!(
        asic_error(co_sign_cades(&container, "hello.txt")),
        AsicError::UnknownSignatureFile {
            name: "hello.txt".to_owned()
        }
    );
    assert_eq!(
        asic_error(co_sign_xades(&container, CADES, &xades::Options::default())),
        AsicError::WrongTarget {
            name: CADES.to_owned()
        }
    );
    let container = Container::open(&xades_signed()).unwrap();
    assert_eq!(
        asic_error(co_sign_cades(&container, XADES)),
        AsicError::WrongTarget {
            name: XADES.to_owned()
        }
    );
}

#[test]
fn an_asic_e_has_no_co_sign_verb() {
    let signature = Container::open(&cades_signed()).unwrap().signature_files()[0]
        .bytes()
        .to_vec();
    let mut zip = asic_s("hello.txt", b"hello", Some((CADES, &signature)));
    zip.items[0] = Item::stored("mimetype", b"application/vnd.etsi.asic-e+zip");
    let container = Container::open(&zip.bytes()).unwrap();
    assert!(matches!(
        asic_error(co_sign_cades(&container, CADES)),
        AsicError::WrongForm { .. }
    ));
}

#[test]
fn the_xades_options_keep_exclusive_c14n_and_no_insertion_point() {
    let container = Container::open(&xades_signed()).unwrap();
    let inclusive =
        xades::Options::default().signature_canonicalization(xades::Canonicalization::Inclusive10);
    assert_eq!(
        asic_error(co_sign_xades(&container, XADES, &inclusive)),
        AsicError::NotExclusive
    );
    let inserted = xades::Options::default().insertion_point("somewhere");
    assert_eq!(
        co_sign_xades(&container, XADES, &inserted).unwrap_err(),
        Error::InsertionPointNotSupported
    );
}

#[test]
fn a_cades_co_signature_keeps_the_mime_type_of_the_earlier_signer() {
    let container = Container::open(&cades_signed()).unwrap();
    let other = cades::Options::default().mime_type("application/pdf");
    let pending = container.co_sign_cades(
        CADES,
        &common::certificate("signer-ecdsa"),
        ECDSA_SHA256,
        time(),
        &other,
    );
    assert_eq!(
        pending.unwrap_err(),
        Error::Asic(AsicError::MimeTypeMismatch {
            options: "application/pdf".to_owned(),
            data_object: "text/plain".to_owned(),
        })
    );
    let (bytes, _) = co_sign_cades(&container, CADES).unwrap();
    let decoded = Container::open(&bytes).unwrap().signature_files()[0]
        .cades()
        .unwrap();
    for signer in decoded.signers() {
        let mime_type = signer.signed_attribute(MIME_TYPE_ATTRIBUTE).unwrap();
        assert_eq!(mime_type.values(), [b"\x0c\x0atext/plain".to_vec()]);
    }
}

#[test]
fn a_foreign_asic_s_keeps_its_extra_meta_inf_files_and_comment_byte_for_byte() {
    let signature = Container::open(&cades_signed()).unwrap().signature_files()[0]
        .bytes()
        .to_vec();
    let mut zip = asic_s("hello.txt", b"hello", Some((CADES, &signature)));
    zip.items
        .push(Item::deflated("META-INF/extra.xml", b"<extra/>"));
    zip.items.push(Item::stored("META-INF/notes.txt", b"notes"));
    zip.comment = b"made elsewhere".to_vec();
    let foreign = zip.bytes();
    let container = Container::open(&foreign).unwrap();
    assert_eq!(
        container.deviations(),
        [
            Deviation::ExtraMetaInfFile {
                name: "META-INF/extra.xml".to_owned()
            },
            Deviation::ExtraMetaInfFile {
                name: "META-INF/notes.txt".to_owned()
            },
        ]
    );
    let (bytes, _) = co_sign_cades(&container, CADES).unwrap();
    let (before, after) = (records(&foreign), records(&bytes));
    assert_eq!(after.len(), before.len());
    for i in [1, 3, 4] {
        assert_eq!(after[i], before[i], "{:?}", before[i].name);
    }
    assert_ne!(after[2], before[2]);
    assert!(bytes.ends_with(b"made elsewhere"));
    let reopened = Container::open(&bytes).unwrap();
    assert_eq!(
        reopened.signature_files()[0]
            .cades()
            .unwrap()
            .signers()
            .len(),
        2
    );
}

#[test]
fn each_cades_target_stamps_its_own_signer_after_a_co_signature() {
    let (signed, first) = cades_signed_with_target();
    let (mut bytes, second) = co_sign_cades(&Container::open(&signed).unwrap(), CADES).unwrap();
    for (target, signer, token) in [
        (first, "signer-rsa", "bt-asic-s-co-sign-rsa"),
        (second, "signer-ecdsa", "bt-asic-s-co-sign-ecdsa"),
    ] {
        let container = Container::open(&bytes).unwrap();
        let signature = container.signature_files()[0].bytes();
        let path = SignerPath::signer(common::tsa::position(signature, signer));
        let expected = cades::signature_time_stamp_request(
            signature,
            &path,
            DigestAlgorithm::Sha256,
            None,
            &mut FixedRng(0x91),
        )
        .unwrap();
        let request = container
            .signature_time_stamp_request(
                CADES,
                &target,
                DigestAlgorithm::Sha256,
                None,
                &mut FixedRng(0x91),
            )
            .unwrap();
        assert_eq!(request.as_bytes(), expected.as_bytes(), "{signer}");
        let token = common::tsa::token(token, &request);
        bytes = container
            .add_signature_time_stamp(CADES, &target, &token)
            .unwrap();
    }
    let decoded = Container::open(&bytes).unwrap().signature_files()[0]
        .cades()
        .unwrap();
    for signer in decoded.signers() {
        assert_eq!(signer.signature_time_stamps().len(), 1);
    }
}

#[test]
fn a_cades_co_signer_with_two_commitment_types_is_refused() {
    let approval = rades::CommitmentTypeIndication::new(rades::CommitmentType::ProofOfApproval);
    let options = cades::Options::default()
        .commitment_type(approval.clone())
        .commitment_type(approval);
    let signed = cades_signed();
    let result = Container::open(&signed).unwrap().co_sign_cades(
        CADES,
        &common::certificate("signer-ecdsa"),
        ECDSA_SHA256,
        time(),
        &options,
    );
    assert_eq!(result.err(), Some(Error::SeveralCommitmentTypes));
}
