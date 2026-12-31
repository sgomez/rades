//! Refusing to rewrite a file of a container that a signature or time stamp covers.

use crate::asic_validate_e_cades::{HELLO, SIGNATURE, detached, manifest};
use crate::cades_validate::NOW;
use crate::common;

use common::token::Token;
use common::zip::{Item, Zip};
use common::{FixedRng, certificate, sign_rsa_pkcs1};
use rades::asic::{AsicError, Container, DataObject, Target};
use rades::time_stamp::TimeStampToken;
use rades::xades::{self, Detached};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime, cades};

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const OUTER_MANIFEST: &str = "META-INF/ASiCManifest002.xml";
const ARCHIVE_MANIFEST: &str = "META-INF/ASiCArchiveManifest.xml";
const OUTER_SIGNATURE: &str = "META-INF/signature002.p7s";
const XADES: &str = "META-INF/signatures1.xml";
const MIMETYPE_S: &str = "application/vnd.etsi.asic-s+zip";
const MIMETYPE_E: &str = "application/vnd.etsi.asic-e+zip";

fn open(mimetype: &str, files: &[(&str, &[u8])]) -> Container {
    let mut items = vec![Item::stored("mimetype", mimetype.as_bytes())];
    items.extend(files.iter().map(|(name, bytes)| Item::deflated(name, bytes)));
    Container::open(&Zip::new(items).bytes()).unwrap()
}

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(NOW.as_secs()).unwrap()
}

fn covered(name: &str, by: &str) -> Error {
    Error::Asic(AsicError::Covered {
        name: name.to_owned(),
        by: by.to_owned(),
    })
}

/// The only signer of `signature`, and a token over its signature value.
fn stamp_of(signature: &[u8]) -> (Target, TimeStampToken) {
    let decoded = cades::decode(signature).unwrap();
    let value = decoded.signers()[0].signature_value().to_vec();
    let token = Token::over(&value, NOW.as_secs()).sign();
    let holder = open(MIMETYPE_E, &[HELLO, ("META-INF/timestamp.tst", &token)]);
    let token = holder.signature_files()[0].time_stamp().unwrap();
    (Target::Cades(value), token)
}

fn stamp(container: &Container, signature: &[u8]) -> Result<Vec<u8>, Error> {
    let (target, token) = stamp_of(signature);
    container.add_signature_time_stamp(SIGNATURE, &target, &token)
}

fn sign_xades(container: &Container) -> Result<(), Error> {
    let options = xades::Options::default();
    let signer = certificate("signer-rsa");
    container
        .sign_xades(&[HELLO.0], &signer, RSA_SHA256, time(), &options)
        .map(|_| ())
}

#[test]
fn a_signature_file_that_a_signed_manifest_lists_is_not_stamped() {
    let signature = detached(b"inner");
    for name in [OUTER_MANIFEST, ARCHIVE_MANIFEST] {
        let outer = manifest(OUTER_SIGNATURE, &[(SIGNATURE, &signature)]);
        let container = open(
            MIMETYPE_E,
            &[
                HELLO,
                (SIGNATURE, &signature),
                (name, &outer),
                (OUTER_SIGNATURE, &detached(&outer)),
            ],
        );
        let refused = covered(SIGNATURE, OUTER_SIGNATURE);
        assert_eq!(stamp(&container, &signature).unwrap_err(), refused, "{name}");
        let request = container.signature_time_stamp_request(
            SIGNATURE,
            &stamp_of(&signature).0,
            DigestAlgorithm::Sha256,
            None,
            &mut FixedRng(0x91),
        );
        assert_eq!(request.unwrap_err(), refused, "{name}");
    }
}

#[test]
fn a_manifest_without_its_signature_is_named_itself() {
    let signature = detached(b"inner");
    let outer = manifest("META-INF/none.p7s", &[(SIGNATURE, &signature)]);
    let files = [HELLO, (SIGNATURE, &signature), (OUTER_MANIFEST, &outer)];
    assert_eq!(
        stamp(&open(MIMETYPE_E, &files), &signature).unwrap_err(),
        covered(SIGNATURE, OUTER_MANIFEST)
    );
}

#[test]
fn a_signature_file_that_a_xades_signature_references_is_not_stamped() {
    let signature = detached(b"inner");
    let pending = xades::sign_detached(
        &[Detached::from_bytes(SIGNATURE, "application/pkcs7-signature", &signature)],
        &certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        &xades::Options::default(),
    )
    .unwrap();
    let value = sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let outer = pending.complete(&[value]).unwrap();
    let files = [HELLO, (SIGNATURE, &signature), (XADES, &outer)];
    assert_eq!(
        stamp(&open(MIMETYPE_E, &files), &signature).unwrap_err(),
        covered(SIGNATURE, XADES)
    );
}

#[test]
fn a_signature_file_that_nothing_covers_is_stamped_beside_a_signed_manifest() {
    let signature = detached(b"inner");
    let outer = manifest(OUTER_SIGNATURE, &[HELLO]);
    let files = [HELLO, (SIGNATURE, &signature), (OUTER_MANIFEST, &outer)];
    assert!(stamp(&open(MIMETYPE_E, &files), &signature).is_ok());
}

#[test]
fn a_listed_mimetype_is_refused_only_if_its_content_would_change() {
    let signature = detached(b"inner");
    let other = format!("{MIMETYPE_E}\n");
    for mimetype in [MIMETYPE_E, &other] {
        let outer = manifest(OUTER_SIGNATURE, &[("mimetype", mimetype.as_bytes())]);
        let files = [
            HELLO,
            (SIGNATURE, &signature),
            (OUTER_MANIFEST, &outer),
            (OUTER_SIGNATURE, &detached(&outer)),
        ];
        let container = open(mimetype, &files);
        let results = [stamp(&container, &signature).map(|_| ()), sign_xades(&container)];
        for result in results {
            if mimetype == MIMETYPE_E {
                assert_eq!(result, Ok(()));
            } else {
                assert_eq!(result, Err(covered("mimetype", OUTER_SIGNATURE)));
            }
        }
    }
}

#[test]
fn an_unlisted_mimetype_is_put_right() {
    let signature = detached(b"inner");
    let container = open(&format!("{MIMETYPE_E}\n"), &[HELLO, (SIGNATURE, &signature)]);
    let bytes = stamp(&container, &signature).unwrap();
    assert!(common::zip::records(&bytes)[0].local.ends_with(MIMETYPE_E.as_bytes()));
}

#[test]
fn a_signature_file_that_an_archive_manifest_lists_is_not_co_signed() {
    let signature = detached(HELLO.1);
    let file = "META-INF/signature.p7s";
    let archive = manifest("META-INF/timestamp.tst", &[(file, &signature)]);
    let files = [HELLO, (file, &signature), (ARCHIVE_MANIFEST, &archive)];
    let result = open(MIMETYPE_S, &files).co_sign_cades(
        file,
        &certificate("signer-ecdsa"),
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        time(),
        &cades::Options::default(),
    );
    assert_eq!(result.unwrap_err(), covered(file, ARCHIVE_MANIFEST));
}

#[test]
fn data_objects_are_refused_when_an_archive_manifest_lists_manifest_xml() {
    let archive = manifest("META-INF/timestamp.tst", &[("META-INF/manifest.xml", b"")]);
    let container = open(MIMETYPE_E, &[HELLO, (ARCHIVE_MANIFEST, &archive)]);
    let object = DataObject::new("b.txt", "text/plain", b"b".to_vec());
    assert_eq!(
        container.add_data_objects(vec![object]).unwrap_err(),
        Error::Asic(AsicError::ManifestSigned)
    );
}
