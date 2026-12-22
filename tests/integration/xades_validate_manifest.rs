//! What `xades::Document::validate` finds of the members of a signed `ds:Manifest`.

use crate::common;
use crate::xades_validate::{NOW, altered, kinds, reference as object};

use common::plain_xmldsig::{DSIG, EXCLUSIVE, reference, report, signature, transform};
use rades::jades::Reference;
use rades::validation::{Context, FindingKind, FormatFault, Material};

const MANIFEST: &str = "http://www.w3.org/2000/09/xmldsig#Manifest";
const BASE64: &str = "http://www.w3.org/2000/09/xmldsig#base64";
const XSLT: &str = "http://www.w3.org/TR/1999/REC-xslt-19991116";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

/// A reference to the document `uri`, whose content is `octets`.
fn member(uri: &str, octets: &[u8]) -> String {
    reference(&format!("URI=\"{uri}\""), "", octets)
}

fn manifest(id: &str, members: &str) -> String {
    format!("<ds:Manifest Id=\"{id}\">{members}</ds:Manifest>")
}

/// The canonical form of that manifest, `ds` declared on it.
fn canonical(id: &str, members: &str) -> Vec<u8> {
    format!("<ds:Manifest xmlns:ds=\"{DSIG}\" Id=\"{id}\">{members}</ds:Manifest>").into_bytes()
}

fn object_of(content: &str) -> String {
    format!("<ds:Object>{content}</ds:Object>")
}

/// A signature over the manifest `m` of `members`, with `others` in objects after it.
fn signed(members: &str, others: &str) -> String {
    let attributes = format!("Type=\"{MANIFEST}\" URI=\"#m\"");
    let to_manifest = reference(&attributes, "", &canonical("m", members));
    let objects = object_of(&manifest("m", members)) + others;
    signature(&to_manifest, &objects)
}

fn findings(xml: &str, context: &Context<'_>) -> Vec<FindingKind> {
    let mut found = kinds(&report(xml, context));
    let lacked = [
        FindingKind::NoSigningCertificateReference,
        FindingKind::NoClaimedSigningTime,
    ];
    found.retain(|kind| !lacked.contains(kind));
    found
}

fn given(xml: &str, documents: &[(&str, &[u8])]) -> Vec<FindingKind> {
    let documents: Vec<_> = documents
        .iter()
        .map(|(uri, content)| Reference::new(uri, content))
        .collect();
    findings(xml, &Context::new(NOW).detached_references(&documents))
}

fn not_given(uri: &str) -> FindingKind {
    let object = object(uri);
    FindingKind::ManifestMemberNotGiven { object }
}

#[test]
fn an_altered_member_is_a_hash_failure_that_names_it() {
    let xml = signed(&[member("a", b"a"), member("b", b"b")].concat(), "");
    assert_eq!(given(&xml, &[("a", b"a"), ("b", b"b")]), []);
    assert_eq!(given(&xml, &[("a", b"a"), ("b", b"c")]), [altered("b")]);
}

#[test]
fn a_member_not_given_is_named_and_is_no_failure() {
    let xml = signed(&[member("a", b"a"), member("b", b"b")].concat(), "");
    let found = given(&xml, &[("a", b"a")]);
    assert_eq!(found, [not_given("b")]);
    assert_eq!(found[0].sub_indication(), None);
    assert_eq!(
        given(&xml, &[]),
        [not_given("a"), not_given("b")]
    );
}

#[test]
fn a_single_detached_document_serves_the_single_member() {
    let xml = signed(&member("a", b"a"), "");
    let context = Context::new(NOW).detached_content(b"a");
    assert_eq!(findings(&xml, &context), []);
    let context = Context::new(NOW).detached_content(b"b");
    assert_eq!(findings(&xml, &context), [altered("a")]);
    let two = signed(&[member("a", b"a"), member("b", b"a")].concat(), "");
    let context = Context::new(NOW).detached_content(b"a");
    assert_eq!(findings(&two, &context), [not_given("a"), not_given("b")]);
}

#[test]
fn members_inside_the_document_and_outside_are_checked_with_their_transforms() {
    let inside = reference(
        "URI=\"#o\"",
        &transform(EXCLUSIVE, ""),
        format!("<ds:Object xmlns:ds=\"{DSIG}\" Id=\"o\">Hello</ds:Object>").as_bytes(),
    );
    let outside = reference("URI=\"a\"", &transform(BASE64, ""), b"Hello");
    let data = "<ds:Object Id=\"o\">Hello</ds:Object>";
    let xml = signed(&[inside, outside].concat(), data);
    assert_eq!(given(&xml, &[("a", b"SGVsbG8=")]), []);
    assert_eq!(given(&xml, &[("a", b"SmVsbG8=")]), [altered("a")]);
    let changed = xml.replace(">Hello</ds:Object>", ">Jello</ds:Object>");
    assert_eq!(given(&changed, &[("a", b"SGVsbG8=")]), [altered("#o")]);
}

#[test]
fn a_member_that_cannot_be_evaluated_is_reported_as_a_reference_is() {
    let transformed = reference("URI=\"a\"", &transform(XSLT, ""), b"a");
    assert_eq!(
        given(&signed(&transformed, ""), &[("a", b"a")]),
        [FindingKind::UnsupportedAlgorithm {
            material: Material::Transform,
            algorithm: XSLT.to_owned(),
        }]
    );
    let digested = member("a", b"a").replace(SHA256, "urn:example:unknown");
    assert_eq!(
        given(&signed(&digested, ""), &[("a", b"a")]),
        [FindingKind::UnsupportedAlgorithm {
            material: Material::MessageDigest,
            algorithm: "urn:example:unknown".to_owned(),
        }]
    );
    let repeated = "<ds:Object><b Id=\"b\">Hello</b><b Id=\"b\">Hello</b></ds:Object>";
    let fault = FormatFault::RepeatedIdentifier {
        uri: "#b".to_owned(),
    };
    assert_eq!(
        given(&signed(&member("#b", b"a"), repeated), &[]),
        [FindingKind::FormatFailure { fault }]
    );
    assert_eq!(given(&signed(&member("#c", b"a"), ""), &[]), [not_given("#c")]);
}

#[test]
fn a_weak_digest_of_a_member_is_named() {
    let sha1 = member("a", b"a").replace(SHA256, "http://www.w3.org/2000/09/xmldsig#sha1");
    let found = given(&signed(&sha1, ""), &[]);
    assert!(found.iter().any(|kind| matches!(
        kind,
        FindingKind::WeakAlgorithm {
            material: Material::MessageDigest,
            ..
        }
    )));
}

#[test]
fn the_members_of_a_manifest_inside_a_manifest_are_not_checked() {
    let inner = member("b", b"b");
    let outer = reference(
        &format!("Type=\"{MANIFEST}\" URI=\"#n\""),
        "",
        &canonical("n", &inner),
    );
    let xml = signed(&outer, &object_of(&manifest("n", &inner)));
    assert_eq!(given(&xml, &[("b", b"altered")]), []);
}

#[test]
fn a_manifest_reached_through_its_object_is_checked() {
    let members = member("a", b"a");
    let object = format!(
        "<ds:Object xmlns:ds=\"{DSIG}\" Id=\"o\">{}</ds:Object>",
        manifest("m", &members)
    );
    let xml = signature(
        &reference("URI=\"#o\"", "", object.as_bytes()),
        &object.replace(&format!(" xmlns:ds=\"{DSIG}\""), ""),
    );
    assert_eq!(given(&xml, &[("a", b"a")]), []);
    assert_eq!(given(&xml, &[("a", b"b")]), [altered("a")]);
}

#[test]
fn a_manifest_that_no_reference_reaches_is_not_checked() {
    let unreached = object_of(&manifest("u", &member("b", b"b")));
    let xml = signed(&member("a", b"a"), &unreached);
    assert_eq!(given(&xml, &[("a", b"a"), ("b", b"altered")]), []);
}

#[test]
fn a_manifest_outside_the_signature_is_not_checked() {
    let members = member("a", b"a");
    let foreign = manifest("m", &members);
    let attributes = "URI=\"#m\"";
    let to_manifest = reference(attributes, "", &canonical("m", &members));
    let xml = format!(
        "<doc xmlns:ds=\"{DSIG}\">{foreign}{}</doc>",
        signature(&to_manifest, "")
    );
    assert_eq!(given(&xml, &[("a", b"altered")]), []);
}

#[test]
fn a_wrapped_manifest_is_not_checked_and_its_reference_finds_nothing() {
    let members = member("a", b"a");
    let attributes = format!("Type=\"{MANIFEST}\" URI=\"#m\"");
    let to_manifest = reference(&attributes, "", &canonical("m", &members));
    let xml = format!(
        "<doc xmlns:ds=\"{DSIG}\">{}{}</doc>",
        manifest("m", &members),
        signature(&to_manifest, &object_of(&manifest("decoy", &member("b", b"b"))))
    );
    let missing = object("#m");
    assert_eq!(
        given(&xml, &[("a", b"altered"), ("b", b"altered")]),
        [FindingKind::SignedDataNotFound { object: missing }]
    );
}
