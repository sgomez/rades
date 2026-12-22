//! What `Container::validate` finds: one report for each signature file.

use crate::cades_validate::{NOW, kinds, sign};
use crate::common;

use common::token::Token;
use common::zip::{Item, Zip, asic_s};
use rades::asic::Container;
use rades::cades::Content;
use rades::validation::{
    ContainerReport, Context, FileReport, FindingKind, FormatFault, SignedObject,
};

const CADES: &str = "META-INF/signature.p7s";
const TIME_STAMP: &str = "META-INF/timestamp.tst";
const XADES: &str = "META-INF/signatures.xml";

fn validate(container: &[u8]) -> ContainerReport {
    let container = Container::open(container).unwrap();
    container.validate(&Context::new(NOW)).unwrap()
}

/// The findings of each signature of the only file, a CAdES one.
fn cades(container: &[u8]) -> Vec<Vec<FindingKind>> {
    let report = validate(container);
    let [file] = report.files() else {
        panic!("{report:?}")
    };
    let FileReport::Cades(report) = file.report() else {
        panic!("{report:?}")
    };
    report.signatures().iter().map(kinds).collect()
}

fn time_stamp(container: &[u8]) -> Vec<FindingKind> {
    let report = validate(container);
    let [file] = report.files() else {
        panic!("{report:?}")
    };
    let FileReport::TimeStamp(report) = file.report() else {
        panic!("{report:?}")
    };
    report.findings().iter().map(|f| f.kind().clone()).collect()
}

fn hash_failure() -> FindingKind {
    FindingKind::HashFailure {
        object: SignedObject::Content,
    }
}

fn not_found() -> FindingKind {
    FindingKind::SignedDataNotFound {
        object: SignedObject::Content,
    }
}

fn content() -> Vec<u8> {
    common::read("cades/content.txt")
}

fn detached() -> Vec<u8> {
    sign(Content::Detached(&content()))
}

fn extended(signature_file: &str, signature: &[u8]) -> Vec<u8> {
    Zip::new(vec![
        Item::stored("mimetype", b"application/vnd.etsi.asic-e+zip"),
        Item::deflated("content.txt", &content()),
        Item::deflated(signature_file, signature),
    ])
    .bytes()
}

#[test]
fn each_signature_of_the_signature_file_is_validated_over_the_data_object() {
    let report = validate(&common::read("asic/s-cades-cosign.asics"));
    assert_eq!(report.files()[0].name(), CADES);
    let found = cades(&common::read("asic/s-cades-cosign.asics"));
    assert_eq!(found, vec![Vec::new(); 2]);
}

#[test]
fn a_tampered_data_object_is_a_hash_failure() {
    let zip = asic_s("content.txt", b"other", Some((CADES, &detached())));
    assert_eq!(
        cades(&zip.bytes()),
        [[hash_failure()]]
    );
}

#[test]
fn the_data_object_is_judged_instead_of_an_attached_content() {
    let attached = sign(Content::Attached(&content()));
    let zip = asic_s("content.txt", b"other", Some((CADES, &attached)));
    assert_eq!(
        cades(&zip.bytes()),
        [[hash_failure()]]
    );
}

#[test]
fn the_content_of_the_context_is_ignored() {
    let zip = asic_s("content.txt", &content(), Some((CADES, &detached())));
    let container = Container::open(&zip.bytes()).unwrap();
    let context = Context::new(NOW).detached_content(b"other");
    assert_eq!(
        container.validate(&context).unwrap(),
        validate(&zip.bytes())
    );
}

#[test]
fn an_asic_s_without_exactly_one_data_object_has_no_signed_data() {
    let mut zip = asic_s("content.txt", &content(), Some((CADES, &detached())));
    zip.items.push(Item::deflated("other.txt", b"other"));
    assert_eq!(
        cades(&zip.bytes()),
        [[not_found()]]
    );
}

#[test]
fn a_cades_of_an_asic_e_with_no_manifest_naming_it_is_a_format_failure() {
    let fault = FormatFault::MissingAsicManifest;
    assert_eq!(
        cades(&extended(CADES, &detached())),
        [[not_found(), FindingKind::FormatFailure { fault }]]
    );
}

#[test]
fn the_data_objects_an_asic_manifest_lists_are_not_checked() {
    let manifest = format!(
        "<asic:ASiCManifest xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\">\
         <asic:SigReference URI=\"{CADES}\"/></asic:ASiCManifest>"
    );
    let zip = Zip::new(vec![
        Item::stored("mimetype", b"application/vnd.etsi.asic-e+zip"),
        Item::deflated("content.txt", &content()),
        Item::deflated("META-INF/ASiCManifest.xml", manifest.as_bytes()),
        Item::deflated(CADES, &detached()),
    ]);
    assert_eq!(
        cades(&zip.bytes()),
        [[not_found()]]
    );
}

#[test]
fn a_time_stamp_file_is_judged_as_a_token_over_the_data_object() {
    let token = Token::of("content", "tsa").sign();
    let sound = asic_s("content.txt", &content(), Some((TIME_STAMP, &token)));
    assert_eq!(
        time_stamp(&sound.bytes()),
        [FindingKind::NoCertificateChainFound]
    );
    let other = asic_s("content.txt", b"other", Some((TIME_STAMP, &token)));
    assert_eq!(
        time_stamp(&other.bytes()),
        [hash_failure(), FindingKind::NoCertificateChainFound]
    );
}

#[test]
fn a_time_stamp_file_of_an_asic_e_with_no_manifest_is_a_format_failure() {
    let token = Token::of("content", "tsa").sign();
    let fault = FormatFault::MissingAsicManifest;
    assert_eq!(
        time_stamp(&extended(TIME_STAMP, &token)),
        [
            not_found(),
            FindingKind::NoCertificateChainFound,
            FindingKind::FormatFailure { fault },
        ]
    );
}

#[test]
fn a_time_stamp_file_that_is_not_a_token_is_a_format_failure() {
    let zip = asic_s("content.txt", &content(), Some((TIME_STAMP, b"tst")));
    let fault = FormatFault::NotTimeStampToken;
    assert_eq!(
        time_stamp(&zip.bytes()),
        [
            FindingKind::FormatFailure { fault },
            FindingKind::NoCertificateChainFound
        ]
    );
}

#[test]
fn every_signature_file_has_an_entry_and_xades_is_not_validated() {
    let mut zip = asic_s("content.txt", &content(), Some((CADES, &detached())));
    zip.items.push(Item::deflated(XADES, b"<xades/>"));
    let report = validate(&zip.bytes());
    let [cades, xades] = report.files() else {
        panic!("{report:?}")
    };
    assert_eq!((cades.name(), xades.name()), (CADES, XADES));
    assert!(matches!(cades.report(), FileReport::Cades(_)));
    assert_eq!(xades.report(), &FileReport::Xades);
}

#[test]
fn an_asic_s_with_no_signature_file_has_no_entry() {
    let zip = asic_s("content.txt", &content(), None);
    assert_eq!(validate(&zip.bytes()).files(), []);
}

#[test]
fn a_cades_file_that_cannot_be_read_is_an_error() {
    let zip = asic_s("content.txt", &content(), Some((CADES, b"sig")));
    let container = Container::open(&zip.bytes()).unwrap();
    let error = container.validate(&Context::new(NOW)).unwrap_err();
    assert_eq!(error, rades::cades::decode(b"sig").unwrap_err());
}
