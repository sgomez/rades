//! What `Container::validate` finds of an `ASiCManifest` that does not conform (EN 319 162-1, A.4).

use crate::asic_validate_e_cades::{
    HELLO, MANIFEST, SIGNATURE, altered, detached, findings, listed, manifest, missing, validate,
    with_root,
};

use rades::validation::{DigestCheck, FindingKind, FormatFault};

const ROOT: &str = "asic:ASiCManifest";
const METHOD: &str = "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>";
const VALUE: &str = "<ds:DigestValue>AQID</ds:DigestValue>";

fn nonconformant(name: &str) -> FindingKind {
    let fault = FormatFault::NonconformantAsicManifest { name: name.into() };
    FindingKind::FormatFailure { fault }
}

fn sig_reference() -> String {
    format!("<asic:SigReference URI=\"{SIGNATURE}\"/>")
}

fn reference(attributes: &str, children: &str) -> String {
    format!("<asic:DataObjectReference {attributes}>{children}</asic:DataObjectReference>")
}

/// The findings of the only signer over `manifest`, which names its signature.
fn found(manifest: &[u8]) -> Vec<FindingKind> {
    let signature = detached(manifest);
    let report = validate(&[HELLO, (MANIFEST, manifest), (SIGNATURE, &signature)]);
    let [found] = &findings(&report.files()[0])[..] else {
        panic!("{report:?}")
    };
    found.clone()
}

#[test]
fn a_manifest_that_breaks_a_rule_is_a_format_failure_and_the_rest_is_still_checked() {
    let named = sig_reference();
    let sound = reference("URI=\"hello.txt\"", &format!("{METHOD}{VALUE}"));
    let with = |children: &str| named.clone() + &sound + &reference("URI=\"b\"", children);
    let other_root = with_root("asic:Manifest", &format!("{named}{sound}"));
    let other_namespace = with_root("ds:ASiCManifest", &format!("{named}{sound}"));
    let broken = [
        format!("{named}{named}{sound}"),
        format!("{named}<asic:SigReference/>{sound}"),
        format!("{named}{sound}{}", reference("", &format!("{METHOD}{VALUE}"))),
    ]
    .map(|children| with_root(ROOT, &children));
    for manifest in [other_root, other_namespace].iter().chain(&broken) {
        let text = String::from_utf8_lossy(manifest);
        assert_eq!(
            found(manifest),
            [nonconformant(MANIFEST), altered("hello.txt")],
            "{text}"
        );
    }
    for children in [
        VALUE.to_owned(),
        format!("<ds:DigestMethod/>{VALUE}"),
        format!("{METHOD}{METHOD}{VALUE}"),
        METHOD.to_owned(),
        format!("{METHOD}<ds:DigestValue>*</ds:DigestValue>"),
        format!("{METHOD}{VALUE}{VALUE}"),
    ] {
        assert_eq!(
            found(&with_root(ROOT, &with(&children))),
            [
                nonconformant(MANIFEST),
                altered("hello.txt"),
                missing("b")
            ],
            "{children}"
        );
    }
}

#[test]
fn a_manifest_that_lists_nothing_is_a_format_failure() {
    let manifest = manifest(SIGNATURE, &[]);
    assert_eq!(found(&manifest), [nonconformant(MANIFEST)]);
}

#[test]
fn a_file_listed_twice_is_a_format_failure_and_both_digests_are_checked() {
    for (first, second) in [
        ("hello.txt", "hello.txt"),
        ("/hello.txt", "hello.txt"),
        ("hello.txt", "%68ello.txt"),
    ] {
        let manifest = manifest(SIGNATURE, &[(first, HELLO.1), (second, b"other")]);
        let signature = detached(&manifest);
        let report = validate(&[HELLO, (MANIFEST, &manifest), (SIGNATURE, &signature)]);
        let file = &report.files()[0];
        assert_eq!(findings(file), [[nonconformant(MANIFEST), altered(second)]]);
        let digests = vec![(first, DigestCheck::Matches), (second, DigestCheck::Differs)];
        assert_eq!(listed(file), [(MANIFEST, digests)]);
    }
}

#[test]
fn a_missing_or_outside_file_listed_twice_is_a_format_failure() {
    for (first, second) in [("/none", "none"), ("http://a.example/", "http://a.example/")] {
        let manifest = manifest(SIGNATURE, &[(first, b""), (second, b"")]);
        assert_eq!(
            found(&manifest),
            [nonconformant(MANIFEST), missing(first), missing(second)]
        );
    }
}

#[test]
fn a_media_type_a_root_file_and_extensions_give_no_finding() {
    let manifest = String::from_utf8(manifest(SIGNATURE, &[HELLO])).unwrap();
    let extension = "Extension Critical=\"true\"><a xmlns=\"urn:a\"/></asic:Extension>";
    let manifest = manifest
        .replace(
            "<asic:DataObjectReference ",
            "<asic:DataObjectReference MimeType=\"text/plain\" Rootfile=\"true\" ",
        )
        .replace(
            "</asic:DataObjectReference>",
            &format!(
                "<asic:DataObjectReferenceExtensions><asic:{extension}\
                 </asic:DataObjectReferenceExtensions></asic:DataObjectReference>\
                 <asic:ASiCManifestExtensions><asic:{extension}</asic:ASiCManifestExtensions>"
            ),
        );
    assert!(manifest.contains("Rootfile") && manifest.contains("ASiCManifestExtensions"));
    assert_eq!(found(manifest.as_bytes()), []);
}
