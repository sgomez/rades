//! What `Container::validate` finds of the CAdES signatures of an ASiC-E, each over its
//! `ASiCManifest` and the files that lists.

use crate::cades_validate::{NOW, kinds, sign};
use crate::common;

use std::time::Duration;

use base64ct::{Base64, Encoding as _};
use common::legacy::Hash;
use common::zip::{Item, Zip, asic_s};
use rades::asic::Container;
use rades::cades::{self, Content, Options, PendingSignature, SignerPath};
use rades::validation::{
    ContainerReport, Context, DigestCheck, FileReport, FindingKind, FormatFault, JudgedAt,
    Material, Reached, SignatureFileReport, SignatureReport, SignedObject,
};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};
use DigestCheck::{Differs, Matches, NotChecked, NotFound};

pub(crate) const SIGNATURE: &str = "META-INF/signature001.p7s";
pub(crate) const MANIFEST: &str = "META-INF/ASiCManifest001.xml";
const MIMETYPE: &[u8] = b"application/vnd.etsi.asic-e+zip";
/// 2026-12-31T00:00:00Z, after DSS signed the containers of `tests/asic/foreign`.
const DSS_NOW: Duration = Duration::from_secs(1_798_675_200);
pub(crate) const HELLO: (&str, &[u8]) = ("hello.txt", b"hello");

fn container(files: &[(&str, &[u8])]) -> Container {
    let mut items = vec![Item::stored("mimetype", MIMETYPE)];
    items.extend(files.iter().map(|(name, bytes)| Item::deflated(name, bytes)));
    Container::open(&Zip::new(items).bytes()).unwrap()
}

pub(crate) fn validate(files: &[(&str, &[u8])]) -> ContainerReport {
    container(files).validate(&Context::new(NOW)).unwrap()
}

pub(crate) const SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const MD5: &str = "http://www.w3.org/2001/04/xmldsig-more#md5";
const UNKNOWN: &str = "urn:example:digest";

/// [`validate`] for files too repetitive to deflate within the limit of the ZIP reader.
pub(crate) fn validate_stored(files: &[(&str, &[u8])]) -> ContainerReport {
    let mut items = vec![Item::stored("mimetype", MIMETYPE)];
    items.extend(files.iter().map(|(name, bytes)| Item::stored(name, bytes)));
    let container = Container::open(&Zip::new(items).bytes()).unwrap();
    container.validate(&Context::new(NOW)).unwrap()
}

/// A manifest of `signature` that lists each URI with the SHA-256 of the bytes beside it.
pub(crate) fn manifest(signature: &str, references: &[(&str, &[u8])]) -> Vec<u8> {
    let references = references.iter().map(|&(uri, bytes)| {
        let digest = Hash::Sha256.digest(bytes);
        (uri, SHA256, digest)
    });
    manifest_of(signature, &references.collect::<Vec<_>>())
}

/// A manifest of `signature` with the URI, digest algorithm and digest of each reference.
pub(crate) fn manifest_of(signature: &str, references: &[(&str, &str, Vec<u8>)]) -> Vec<u8> {
    let references = references.iter().map(|(uri, algorithm, digest)| {
        let digest = Base64::encode_string(digest);
        format!(
            "<asic:DataObjectReference URI=\"{uri}\">\
             <ds:DigestMethod Algorithm=\"{algorithm}\"/>\
             <ds:DigestValue>{digest}</ds:DigestValue></asic:DataObjectReference>"
        )
    });
    let references: String = references.collect();
    with_root(
        "asic:ASiCManifest",
        &format!("<asic:SigReference URI=\"{signature}\"/>{references}"),
    )
}

/// An XML document with the prefixes `asic` and `ds`.
pub(crate) fn with_root(root: &str, children: &str) -> Vec<u8> {
    format!(
        "<{root} xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\" \
         xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{children}</{root}>"
    )
    .into_bytes()
}

pub(crate) fn detached(content: &[u8]) -> Vec<u8> {
    sign(Content::Detached(content))
}

/// The findings of each signer of a CAdES file, but the chain that is never found.
pub(crate) fn findings(file: &SignatureFileReport) -> Vec<Vec<FindingKind>> {
    let FileReport::Cades(report) = file.report() else {
        panic!("{file:?}")
    };
    report.signatures().iter().map(kinds).collect()
}

pub(crate) fn altered(uri: &str) -> FindingKind {
    let object = SignedObject::Reference { uri: uri.to_owned() };
    FindingKind::HashFailure { object }
}

pub(crate) fn missing(uri: &str) -> FindingKind {
    let object = SignedObject::Reference { uri: uri.to_owned() };
    FindingKind::SignedDataNotFound { object }
}

/// The name of each manifest of the entry with its references.
pub(crate) fn listed(file: &SignatureFileReport) -> Vec<(&str, Vec<(&str, DigestCheck)>)> {
    let manifests = file.manifests().iter().map(|manifest| {
        let references = manifest.references().iter().map(|reference| {
            assert_eq!(*reference.reached(), Reached::ExternalDocument);
            (reference.uri().unwrap(), reference.digest())
        });
        (manifest.name(), references.collect())
    });
    manifests.collect()
}

pub(crate) fn altered_manifest() -> FindingKind {
    let object = SignedObject::Content;
    FindingKind::HashFailure { object }
}

/// The findings of a signature that no manifest names.
fn unnamed() -> [FindingKind; 2] {
    let object = SignedObject::Content;
    let fault = FormatFault::MissingAsicManifest;
    [
        FindingKind::SignedDataNotFound { object },
        FindingKind::FormatFailure { fault },
    ]
}

#[test]
fn a_signature_over_the_manifest_that_names_it_has_no_finding() {
    let manifest = manifest(SIGNATURE, &[HELLO]);
    let signature = detached(&manifest);
    let files = [HELLO, (MANIFEST, &manifest), (SIGNATURE, &signature)];
    assert_eq!(findings(&validate(&files).files()[0]), [[]]);
}

#[test]
fn an_altered_manifest_is_a_hash_failure_over_the_content() {
    let signature = detached(&manifest(SIGNATURE, &[HELLO]));
    let altered = manifest(&format!("/{SIGNATURE}"), &[HELLO]);
    let files = [HELLO, (MANIFEST, &altered), (SIGNATURE, &signature)];
    assert_eq!(findings(&validate(&files).files()[0]), [[altered_manifest()]]);
}

#[test]
fn the_manifest_is_judged_instead_of_an_attached_content() {
    let manifest = manifest(SIGNATURE, &[HELLO]);
    let signature = sign(Content::Attached(b"other"));
    let files = [HELLO, (MANIFEST, &manifest), (SIGNATURE, &signature)];
    assert_eq!(findings(&validate(&files).files()[0]), [[altered_manifest()]]);
}

#[test]
fn a_signature_whose_manifest_is_not_xml_leaves_the_others_alone() {
    let other = "META-INF/signature002.p7s";
    let manifest = manifest(other, &[HELLO]);
    let files = [
        HELLO,
        (MANIFEST, b"not xml"),
        (SIGNATURE, &detached(b"not xml")),
        ("META-INF/ASiCManifest002.xml", &manifest),
        (other, &detached(&manifest)),
    ];
    let report = validate(&files);
    assert_eq!(findings(&report.files()[0]), [unnamed()]);
    assert_eq!(findings(&report.files()[1]), [[]]);
}

#[test]
fn a_signature_that_a_manifest_only_lists_is_not_named_by_it() {
    let earlier = detached(b"other");
    let manifest = manifest("META-INF/signature002.p7s", &[(SIGNATURE, &earlier)]);
    let files = [HELLO, (MANIFEST, &manifest), (SIGNATURE, &earlier)];
    assert_eq!(findings(&validate(&files).files()[0]), [unnamed()]);
}

#[test]
fn each_file_is_checked_and_named_as_its_manifest_does() {
    let references: [(&str, &[u8]); 7] = [
        ("altered.txt", b"before"),
        ("missing.txt", b"missing"),
        ("/hello.txt", HELLO.1),
        ("../hello.txt", HELLO.1),
        ("a%20b.txt", b"a b"),
        ("/%6Fther.txt", b"before"),
        ("http://example.org/hello.txt", HELLO.1),
    ];
    let manifest = manifest(SIGNATURE, &references);
    let signature = detached(&manifest);
    let report = validate(&[
        HELLO,
        ("a b.txt", b"a b"),
        ("altered.txt", b"after"),
        ("other.txt", b"after"),
        (MANIFEST, &manifest),
        (SIGNATURE, &signature),
    ]);
    let [file] = report.files() else {
        panic!("{report:?}")
    };
    assert_eq!(
        findings(file),
        [[
            altered("altered.txt"),
            missing("missing.txt"),
            missing("../hello.txt"),
            altered("/%6Fther.txt"),
            missing("http://example.org/hello.txt"),
        ]]
    );
    let digests = [Differs, NotFound, Matches, NotFound, Matches, Differs, NotFound];
    let uris = references.iter().map(|(uri, _)| *uri);
    assert_eq!(listed(file), [(MANIFEST, uris.zip(digests).collect())]);
}

/// `signature` over `manifest`, with a second signer whom the first countersigns.
pub(crate) fn co_signed_and_countersigned(signature: &[u8], manifest: &[u8]) -> Vec<u8> {
    const ECDSA: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
    let time = SigningTime::from_unix_seconds(NOW.as_secs()).unwrap();
    let certificate = common::certificate("signer-ecdsa");
    let complete = |pending: PendingSignature| {
        let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
        pending.complete(&[value]).unwrap()
    };
    let options = Options::default();
    let content = Some(Content::Detached(manifest));
    let pending = cades::co_sign(signature, content, &certificate, ECDSA, time, &options).unwrap();
    let signature = complete(pending);
    let target = [SignerPath::signer(0)];
    let pending =
        cades::countersign(&signature, &target, &certificate, ECDSA, time, &options).unwrap();
    complete(pending)
}

#[test]
fn each_signer_has_the_findings_of_the_manifest_and_its_countersignatures_do_not() {
    let manifest = manifest(SIGNATURE, &[("hello.txt", b"before"), ("missing.txt", b"")]);
    let signature = co_signed_and_countersigned(&detached(&manifest), &manifest);
    let report = validate(&[HELLO, (MANIFEST, &manifest), (SIGNATURE, &signature)]);
    let found = [altered("hello.txt"), missing("missing.txt")];
    assert_eq!(findings(&report.files()[0]), [&found, &found]);
    let FileReport::Cades(report) = report.files()[0].report() else {
        panic!("{report:?}")
    };
    let countersignatures = report.signatures().iter().flat_map(SignatureReport::countersignatures);
    let countersignatures: Vec<_> = countersignatures.map(kinds).collect();
    assert_eq!(countersignatures, [[]]);
}

#[test]
fn a_fault_in_one_manifest_leaves_the_signature_of_the_other_alone() {
    let (other, other_manifest) = ("META-INF/signature002.p7s", "META-INF/ASiCManifest002.xml");
    let sound = manifest(other, &[HELLO]);
    let faulty = manifest(SIGNATURE, &[HELLO, ("missing.txt", b"")]);
    // Neither the order nor the names pair a manifest with its signature.
    let report = validate(&[
        HELLO,
        (MANIFEST, &sound),
        (other_manifest, &faulty),
        (SIGNATURE, &detached(&faulty)),
        (other, &detached(&sound)),
    ]);
    let [first, second] = report.files() else {
        panic!("{report:?}")
    };
    assert_eq!(findings(first), [[missing("missing.txt")]]);
    assert_eq!(findings(second), [[]]);
    let hello = ("hello.txt", Matches);
    let faulty = vec![hello, ("missing.txt", NotFound)];
    assert_eq!(listed(first), [(other_manifest, faulty)]);
    assert_eq!(listed(second), [(MANIFEST, vec![hello])]);
}

#[test]
fn an_earlier_signature_and_the_mimetype_are_checked_as_any_file() {
    let later = "META-INF/signature002.p7s";
    let inner = manifest(SIGNATURE, &[HELLO]);
    let earlier = detached(&inner);
    for (listed_as, found) in [
        ([MIMETYPE, &earlier], vec![]),
        ([b"other", b"other"], vec![altered("mimetype"), altered(SIGNATURE)]),
    ] {
        let outer = manifest(later, &[("mimetype", listed_as[0]), (SIGNATURE, listed_as[1])]);
        let report = validate(&[
            HELLO,
            (MANIFEST, &inner),
            (SIGNATURE, &earlier),
            ("META-INF/ASiCManifest002.xml", &outer),
            (later, &detached(&outer)),
        ]);
        assert_eq!(findings(&report.files()[0]), [[]]);
        assert_eq!(findings(&report.files()[1]), [found]);
    }
}

#[test]
fn the_entry_of_a_file_gives_every_manifest_that_names_it() {
    let first = manifest(SIGNATURE, &[HELLO]);
    let second = manifest(SIGNATURE, &[("hello.txt", b"other")]);
    let name = "META-INF/ASiCManifest002.xml";
    let signature = detached(&first);
    let report = validate(&[
        HELLO,
        (MANIFEST, &first),
        (name, &second),
        (SIGNATURE, &signature),
    ]);
    assert_eq!(
        listed(&report.files()[0]),
        [
            (MANIFEST, vec![("hello.txt", Matches)]),
            (name, vec![("hello.txt", Differs)]),
        ]
    );
}

#[test]
fn a_xades_file_and_those_of_an_asic_s_have_no_manifest() {
    let xades = "META-INF/signatures001.xml";
    let for_xades = manifest(xades, &[HELLO]);
    let report = validate(&[HELLO, (MANIFEST, &for_xades), (xades, b"<xades/>")]);
    assert_eq!(listed(&report.files()[0]), []);

    let in_simple = manifest(SIGNATURE, &[("hello.txt", b"other")]);
    let mut simple = asic_s(HELLO.0, HELLO.1, Some((SIGNATURE, &detached(HELLO.1))));
    simple.items.push(Item::deflated(MANIFEST, &in_simple));
    let container = Container::open(&simple.bytes()).unwrap();
    let report = container.validate(&Context::new(NOW)).unwrap();
    assert_eq!(findings(&report.files()[0]), [[]]);
    assert_eq!(listed(&report.files()[0]), []);
}

#[test]
fn a_data_object_that_no_manifest_lists_is_no_finding() {
    let manifest = manifest(SIGNATURE, &[HELLO]);
    let signature = detached(&manifest);
    let container = container(&[
        HELLO,
        ("added.txt", b"added"),
        (MANIFEST, &manifest),
        (SIGNATURE, &signature),
    ]);
    let report = container.validate(&Context::new(NOW)).unwrap();
    assert_eq!(findings(&report.files()[0]), [[]]);
    let objects = container.data_objects();
    assert_eq!(objects[0].covered_by(), [MANIFEST, SIGNATURE]);
    assert_eq!(objects[1].covered_by(), [""; 0]);
}

#[test]
fn a_b_t_signature_is_judged_with_its_time_stamp() {
    let container = Container::open(&common::read("asic/foreign/dss-e-cades-bt.asice")).unwrap();
    let report = container.validate(&Context::new(DSS_NOW)).unwrap();
    assert_eq!(findings(&report.files()[0]), [[]]);
    let FileReport::Cades(report) = report.files()[0].report() else {
        panic!("{report:?}")
    };
    let [stamp] = report.signatures()[0].signature_time_stamps() else {
        panic!("{report:?}")
    };
    let found: Vec<_> = stamp.findings().iter().map(|f| f.kind().clone()).collect();
    assert_eq!(found, [FindingKind::NoCertificateChainFound]);
}

pub(crate) fn unsupported(algorithm: &str) -> FindingKind {
    FindingKind::UnsupportedAlgorithm {
        material: Material::MessageDigest,
        algorithm: algorithm.to_owned(),
    }
}

/// SHA-1 in a digest, past its end date of 2012-07-31.
pub(crate) fn weak_sha1() -> FindingKind {
    FindingKind::WeakAlgorithm {
        material: Material::MessageDigest,
        algorithm: "SHA-1".to_owned(),
        key_size: None,
        end_date: Some(Duration::from_secs(1_343_692_800)),
    }
}

/// The report of `hello.txt` and `other.txt` under one signature over `references`.
fn of_two_objects(references: &[(&str, &str, Vec<u8>)]) -> ContainerReport {
    let manifest = manifest_of(SIGNATURE, references);
    let signature = detached(&manifest);
    let other = ("other.txt", &b"other"[..]);
    validate(&[HELLO, other, (MANIFEST, &manifest), (SIGNATURE, &signature)])
}

#[test]
fn a_digest_algorithm_rades_does_not_compute_is_unsupported_and_its_references_not_checked() {
    for algorithm in [UNKNOWN, MD5] {
        let digest = vec![0; 16];
        let report = of_two_objects(&[
            ("hello.txt", algorithm, digest.clone()),
            ("other.txt", algorithm, digest),
        ]);
        let [file] = report.files() else {
            panic!("{report:?}")
        };
        assert_eq!(findings(file), [[unsupported(algorithm)]]);
        let not_checked = vec![("hello.txt", NotChecked), ("other.txt", NotChecked)];
        assert_eq!(listed(file), [(MANIFEST, not_checked)]);
    }
}

#[test]
fn sha1_is_weak_at_the_current_time_and_its_digests_are_still_compared() {
    let report = of_two_objects(&[
        ("hello.txt", SHA1, Hash::Sha1.digest(HELLO.1)),
        ("other.txt", SHA1, Hash::Sha1.digest(b"before")),
    ]);
    let [file] = report.files() else {
        panic!("{report:?}")
    };
    assert_eq!(findings(file), [[altered("other.txt"), weak_sha1()]]);
    let digests = vec![("hello.txt", Matches), ("other.txt", Differs)];
    assert_eq!(listed(file), [(MANIFEST, digests)]);
    let FileReport::Cades(report) = file.report() else {
        panic!("{report:?}")
    };
    let weak = report.signatures()[0].findings().iter();
    let mut weak = weak.filter(|f| *f.kind() == weak_sha1());
    assert_eq!(weak.next().unwrap().judged_at(), JudgedAt::Now(NOW));
}

#[test]
fn each_algorithm_is_reported_once_for_each_manifest() {
    let other = "META-INF/signature002.p7s";
    let sha1 = |uri| (uri, SHA1, Hash::Sha1.digest(HELLO.1));
    let unknown = |uri| (uri, UNKNOWN, Vec::new());
    let references = [sha1("hello.txt"), unknown("a"), sha1("b"), unknown("c")];
    let first = manifest_of(SIGNATURE, &references);
    let second = manifest_of(other, &[sha1("hello.txt")]);
    let report = validate(&[
        HELLO,
        ("a", HELLO.1),
        ("b", HELLO.1),
        ("c", HELLO.1),
        (MANIFEST, &first),
        (SIGNATURE, &detached(&first)),
        ("META-INF/ASiCManifest002.xml", &second),
        (other, &detached(&second)),
    ]);
    assert_eq!(
        findings(&report.files()[0]),
        [[weak_sha1(), unsupported(UNKNOWN)]]
    );
    assert_eq!(findings(&report.files()[1]), [[weak_sha1()]]);
}

pub(crate) fn past_the_limit() -> FindingKind {
    let object = SignedObject::Content;
    FindingKind::WorkLimitReached { object }
}

#[test]
fn a_signer_past_the_limit_of_the_container_says_so_instead_of_looking_clean() {
    // Each signer of `manifest` would copy some three million octets of URIs.
    let uris: Vec<_> = (0..1000).map(|n| format!("{n:0>3000}")).collect();
    let references: Vec<(&str, &[u8])> = uris.iter().map(|uri| (uri.as_str(), HELLO.1)).collect();
    let manifest_1 = manifest(SIGNATURE, &references);
    let signature = co_signed_and_countersigned(&detached(&manifest_1), &manifest_1);
    let later = "META-INF/signature002.p7s";
    let manifest_2 = manifest(later, &references);
    let sound = "META-INF/signature003.p7s";
    let manifest_3 = manifest(sound, &[HELLO]);
    let report = validate_stored(&[
        HELLO,
        (MANIFEST, &manifest_1),
        (SIGNATURE, &signature),
        ("META-INF/ASiCManifest002.xml", &manifest_2),
        (later, &detached(&manifest_2)),
        ("META-INF/ASiCManifest003.xml", &manifest_3),
        (sound, &detached(&manifest_3)),
    ]);
    let found = findings(&report.files()[0]);
    assert_eq!(found[0].len(), references.len());
    assert_eq!(found[1], [past_the_limit()]);
    assert_eq!(findings(&report.files()[1]), [[past_the_limit()]]);
    assert_eq!(findings(&report.files()[2]), [[]]);
}

#[test]
fn a_sound_container_of_many_files_does_not_reach_the_limit() {
    let names: Vec<_> = (0..2000).map(|n| format!("{n:0>3000}")).collect();
    let mut files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), HELLO.1)).collect();
    let manifest = manifest(SIGNATURE, &files);
    let signature = co_signed_and_countersigned(&detached(&manifest), &manifest);
    files.extend([(MANIFEST, &manifest[..]), (SIGNATURE, &signature[..])]);
    let report = validate_stored(&files);
    assert_eq!(findings(&report.files()[0]), [[], []]);
}
