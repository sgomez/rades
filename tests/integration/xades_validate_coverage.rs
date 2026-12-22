//! What `xades::Document::validate` says each signature reaches and leaves out.

use crate::common;
use crate::xades_validate::{NOW, kinds, time};

use base64ct::{Base64, Encoding as _};
use common::plain_xmldsig::{DSIG, ENVELOPED, EXCLUSIVE, reference, report, signature, transform};
use rades::jades::Reference;
use rades::validation::{Context, Coverage, DigestCheck, Reached, ReferenceCoverage};
use rades::xades::{Document, EnvelopedForm, LocatedElement, Options};
use rades::{DigestAlgorithm, SignatureAlgorithm};

use DigestCheck::{Differs, Matches, NotChecked, NotFound};

const BASE64: &str = "http://www.w3.org/2000/09/xmldsig#base64";
const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const XPATH: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
const FILTER2: &str = "http://www.w3.org/2002/06/xmldsig-filter2";
const XSLT: &str = "http://www.w3.org/TR/1999/REC-xslt-19991116";
const MANIFEST: &str = "http://www.w3.org/2000/09/xmldsig#Manifest";
const XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
const A: &[u8] = b"<a Id=\"a1\">Hello</a>";
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

fn coverages(xml: &str) -> Vec<Coverage> {
    let report = Document::open(xml.as_bytes()).unwrap().validate(&Context::new(NOW));
    let coverages = report.signatures().iter().map(|r| r.coverage().unwrap().clone());
    coverages.collect()
}

fn coverage(xml: &str) -> Coverage {
    let [coverage] = &coverages(xml)[..] else {
        panic!("one signature expected")
    };
    coverage.clone()
}

fn names(coverage: &Coverage) -> Vec<&str> {
    let elements = coverage.uncovered_elements().iter();
    elements.map(LocatedElement::name).collect()
}

/// What a reference reaches: `/`, the name of an element, `external` or nothing.
fn reached(reference: &ReferenceCoverage) -> &str {
    match reference.reached() {
        Reached::WholeDocument => "/",
        Reached::Element(element) => element.name(),
        Reached::ExternalDocument => "external",
        Reached::Nothing => "",
        other => panic!("{other:?}"),
    }
}

fn told(references: &[ReferenceCoverage]) -> Vec<(Option<&str>, &str, DigestCheck)> {
    let references = references.iter();
    references.map(|r| (r.uri(), reached(r), r.digest())).collect()
}

fn read(name: &str) -> String {
    String::from_utf8(common::read(name)).unwrap()
}

/// `xml` with `added` before the end of its last `ds:Signature`.
fn into_signature(xml: &str, added: &str) -> String {
    let at = xml.rfind("</ds:Signature>").unwrap();
    [&xml[..at], added, &xml[at..]].concat()
}

fn xpath() -> String {
    let path = "<ds:XPath>not(ancestor-or-self::ds:Signature)</ds:XPath>";
    transform(XPATH, path)
}

fn filter2(expression: &str) -> String {
    let step = format!("<f:XPath xmlns:f=\"{FILTER2}\" Filter=\"subtract\">{expression}</f:XPath>");
    transform(FILTER2, &step)
}

/// `<doc>` with `a1` and a signature with `references`, and `objects` in it.
fn beside(references: &str, objects: &str) -> String {
    format!("<doc><a Id=\"a1\">Hello</a>{}</doc>", signature(references, objects))
}

const WITHOUT: &[u8] = b"<doc><a Id=\"a1\">Hello</a></doc>";

#[test]
fn an_enveloped_signature_reaches_the_whole_document_and_its_own_properties() {
    let coverage = coverage(&read("xades/enveloped-open.xml"));
    let found: Vec<_> = coverage.references().iter().map(|r| (reached(r), r.digest())).collect();
    assert_eq!(found, [("/", Matches), ("xades:SignedProperties", Matches)]);
    assert_eq!(names(&coverage), [""; 0]);
    assert_eq!(coverage.manifests(), [[]; 0]);
}

#[test]
fn a_signature_of_one_element_leaves_out_the_others_with_no_finding() {
    let xml = format!(
        "<doc><a Id=\"a1\">Hello</a><b/><c xmlns=\"urn:c\"><d/></c>{}</doc>",
        signature(&reference("URI=\"#a1\"", "", A), "")
    );
    let coverage = coverage(&xml);
    assert_eq!(told(coverage.references()), [(Some("#a1"), "a", Matches)]);
    let Reached::Element(element) = coverage.references()[0].reached() else {
        panic!("an element expected")
    };
    assert_eq!(element.offset(), xml.find("<a ").unwrap());
    let uncovered: Vec<_> = coverage.uncovered_elements().iter().collect();
    assert_eq!(uncovered[0].name(), "b");
    assert_eq!(uncovered[0].offset(), xml.find("<b/>").unwrap());
    assert_eq!(uncovered[1].namespace(), Some("urn:c"));
    assert_eq!(uncovered.len(), 2);
    let lacked = kinds(&report(&xml, &Context::new(NOW)));
    let whole = kinds(&report(
        &beside(&reference("URI=\"\"", &transform(ENVELOPED, ""), WITHOUT), ""),
        &Context::new(NOW),
    ));
    assert_eq!(lacked, whole);
}

#[test]
fn a_second_signature_hides_nothing_of_what_the_first_leaves_out() {
    let first = signature(&reference("URI=\"#a1\"", "", A), "");
    let second = signature(&reference("URI=\"#b1\"", "", b"<b Id=\"b1\"></b>"), "");
    let xml = format!("<doc><a Id=\"a1\">Hello</a><b Id=\"b1\"></b>{first}{second}</doc>");
    let coverages = coverages(&xml);
    assert_eq!(names(&coverages[0]), ["b"]);
    assert_eq!(names(&coverages[1]), ["a"]);
    let document = Document::open(xml.as_bytes()).unwrap();
    assert_eq!(document.uncovered_elements(), []);
}

#[test]
fn offsets_are_those_of_the_file_whatever_its_encoding() {
    let xml = format!(
        "<doc><p>\u{e1}\u{20ac}</p><a Id=\"a1\">Hello</a><b/>{}</doc>",
        signature(&reference("URI=\"#a1\"", "", A), "")
    );
    let mut bytes = vec![0xff, 0xfe];
    bytes.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
    let report = Document::open(&bytes).unwrap().validate(&Context::new(NOW));
    let coverage = report.signatures()[0].coverage().unwrap();
    let offset = |tag: &str| 2 + 2 * xml[..xml.find(tag).unwrap()].encode_utf16().count();
    let found: Vec<_> = coverage.uncovered_elements().iter().map(LocatedElement::offset).collect();
    assert_eq!(found, [offset("<p>"), offset("<b/>")]);
}

/// Every way of leaving out the signatures, over octets too.
fn leaving_out_every_signature() -> Vec<String> {
    let exclusive = transform(EXCLUSIVE, "");
    vec![
        xpath(),
        filter2("/descendant::ds:Signature"),
        filter2("/*/ds:Signature"),
        filter2("/descendant::*[name()='ds:Signature']"),
        // AutoFirma's order.
        [transform(C14N, ""), transform(ENVELOPED, ""), xpath()].concat(),
        [exclusive.clone(), xpath(), exclusive.clone()].concat(),
        [exclusive.clone(), exclusive.clone(), xpath(), exclusive, xpath()].concat(),
    ]
}

#[test]
fn what_another_signature_holds_in_its_objects_is_uncovered_and_the_signature_is_not() {
    for transforms in leaving_out_every_signature() {
        let first = signature(&reference("URI=\"\"", &transforms, WITHOUT), "");
        let hidden = "<ds:Object><evil/></ds:Object>";
        let whole = reference("URI=\"\"", &transforms, WITHOUT);
        for (second, expected) in [
            (signature(&whole, ""), &[][..]),
            (signature(&whole, hidden), &["ds:Object"]),
            (into_signature(&signature(&whole, ""), "<evil/>"), &["evil"]),
        ] {
            let xml = format!("<doc><a Id=\"a1\">Hello</a>{first}{second}</doc>");
            for coverage in coverages(&xml) {
                assert_eq!(told(coverage.references()), [(Some(""), "/", Matches)]);
                assert_eq!(names(&coverage), expected, "{transforms}");
            }
        }
    }
}

#[test]
fn a_signature_that_a_transform_keeps_is_covered_with_what_it_holds() {
    let other = signature("", "<ds:Object><b></b></ds:Object>");
    let covered = format!("<doc><a Id=\"a1\">Hello</a>{other}</doc>");
    let mine = signature(
        &reference("URI=\"\"", &transform(ENVELOPED, ""), covered.as_bytes()),
        "",
    );
    // The canonical form orders the attributes and namespaces as `signature` writes them.
    let xml = covered.replace("</doc>", &format!("{mine}</doc>"));
    let coverages = coverages(&xml);
    assert_eq!(told(coverages[1].references()), [(Some(""), "/", Matches)]);
    assert_eq!(names(&coverages[1]), [""; 0]);
    assert_eq!(names(&coverages[0]), ["a", "ds:Object"]);
}

#[test]
fn what_hides_in_the_properties_of_another_signature_is_uncovered() {
    let whole = reference("URI=\"\"", &xpath(), WITHOUT);
    let nested = signature("", "<ds:Object><evil/></ds:Object>");
    let properties = |inside: &str| {
        format!(
            "<x:QualifyingProperties xmlns:x=\"{XADES}\"><x:UnsignedProperties>\
             <x:UnsignedSignatureProperties><x:CounterSignature>{inside}</x:CounterSignature>\
             </x:UnsignedSignatureProperties></x:UnsignedProperties></x:QualifyingProperties>"
        )
    };
    for (object, expected) in [
        (properties(""), &[][..]),
        (properties(&nested), &["ds:Object"]),
        (["evil", &properties("")].concat(), &["ds:Object"]),
        (["<evil/>", &properties("")].concat(), &["evil"]),
    ] {
        let xml = beside(&whole, &format!("<ds:Object>{object}</ds:Object>"));
        assert_eq!(names(&coverage(&xml)), expected, "{object}");
    }
    // Outside a signature nothing is its properties.
    let loose = format!("<ds:Object xmlns:ds=\"{DSIG}\">{}</ds:Object>", properties(""));
    let xml = beside(&reference("URI=\"#a1\"", "", A), "").replace("<doc>", &format!("<doc>{loose}"));
    assert_eq!(names(&coverage(&xml)), ["ds:Object"]);
}

#[test]
fn an_element_partly_covered_is_uncovered_for_its_own_text() {
    let signed = signature(&reference("URI=\"#a1\"", "", A), "");
    let xml = format!("<doc><p> <a Id=\"a1\">Hello</a>Bye<i/></p>\n{signed}</doc>");
    assert_eq!(names(&coverage(&xml)), ["p", "i"]);
}

#[test]
fn a_reference_that_finds_nothing_or_cannot_be_evaluated_covers_nothing() {
    let enveloped = transform(ENVELOPED, "");
    let own = "<ds:Object Id=\"o\">Hello</ds:Object>";
    for (attributes, transforms, objects, told_as, expected) in [
        ("URI=\"#none\"", "", "", (Some("#none"), "", NotFound), &["a"][..]),
        ("URI=\"\"", &transform(XSLT, ""), "", (Some(""), "/", NotChecked), &["a"]),
        ("URI=\"#o\"", &enveloped, own, (Some("#o"), "", Differs), &["a", "ds:Object"]),
        ("URI=\"#a1\"", "", "", (Some("#a1"), "a", Differs), &[]),
        ("URI=\"b.xml\"", "", "", (Some("b.xml"), "external", NotFound), &["a"]),
        ("", "", "", (None, "external", NotFound), &["a"]),
    ] {
        let xml = beside(&reference(attributes, transforms, b"other"), objects);
        let coverage = coverage(&xml);
        assert_eq!(told(coverage.references()), [told_as]);
        assert_eq!(names(&coverage), expected, "{attributes}");
    }
}

#[test]
fn a_reference_whose_transforms_leave_nothing_reaches_nothing() {
    let xml = signature(&reference("URI=\"\"", &xpath(), b""), "<ds:Object>a</ds:Object>");
    let whole = coverage(&xml);
    assert_eq!(told(whole.references()), [(Some(""), "", Matches)]);
    assert_eq!(names(&whole), ["ds:Object"]);
    // Nor does one into a signature that they leave out.
    let mine = signature(&reference("URI=\"#o\"", &xpath(), b""), "");
    let other = signature("", "<ds:Object Id=\"o\">a</ds:Object>");
    let coverages = coverages(&format!("<doc>{mine}{other}</doc>"));
    assert_eq!(told(coverages[0].references()), [(Some("#o"), "", Matches)]);
    assert_eq!(names(&coverages[0]), ["ds:Object"]);
}

#[test]
fn a_repeated_identifier_reaches_nothing_and_was_not_checked() {
    let xml = beside(&reference("URI=\"#a1\"", "", A), "");
    let xml = xml.replace("<doc>", "<doc><b Id=\"a1\"/>");
    let coverage = coverage(&xml);
    assert_eq!(told(coverage.references()), [(Some("#a1"), "", NotChecked)]);
    assert_eq!(names(&coverage), ["b", "a"]);
}

#[test]
fn a_digest_that_rades_does_not_compute_was_not_checked() {
    let signed = reference("URI=\"#a1\"", "", A);
    let signed = signed.replace("http://www.w3.org/2001/04/xmlenc#sha256", "urn:example:unknown");
    let coverage = coverage(&beside(&signed, ""));
    assert_eq!(told(coverage.references()), [(Some("#a1"), "a", NotChecked)]);
    assert_eq!(names(&coverage), [""; 0]);
}

#[test]
fn of_what_is_decoded_from_base64_only_the_text_is_covered() {
    let decoded = transform(BASE64, "");
    let to_object = reference("URI=\"#o\"", &decoded, b"Hello");
    for (object, expected) in [("SGVsbG8=", &[][..]), ("SGVs<evil/>bG8=", &["evil"])] {
        let object = format!("<ds:Object Id=\"o\">{object}</ds:Object>");
        let coverage = coverage(&signature(&to_object, &object));
        assert_eq!(told(coverage.references()), [(Some("#o"), "ds:Object", Matches)]);
        assert_eq!(names(&coverage), expected);
    }
}

#[test]
fn what_a_filter_leaves_out_of_decoded_xml_leaves_its_element_uncovered() {
    let transforms = [transform(BASE64, ""), xpath()].concat();
    let to_object = reference("URI=\"#o\"", &transforms, b"<r></r>");
    let hidden = format!("<r><s:Signature xmlns:s=\"{DSIG}\">evil</s:Signature></r>");
    for (content, expected) in [("<r></r>", &[][..]), (&hidden, &["ds:Object"])] {
        let encoded = Base64::encode_string(content.as_bytes());
        let object = format!("<ds:Object Id=\"o\">{encoded}</ds:Object>");
        let coverage = coverage(&signature(&to_object, &object));
        assert_eq!(told(coverage.references()), [(Some("#o"), "ds:Object", Matches)]);
        assert_eq!(names(&coverage), expected);
    }
}

#[test]
fn external_documents_are_told_whether_given_or_not() {
    let named = |uri: &str| reference(&format!("URI=\"{uri}\""), "", uri.as_bytes());
    let xml = signature(&[named("a"), named("b"), named("c")].concat(), "");
    let given = [Reference::new("a", b"a"), Reference::new("b", b"other")];
    let report = report(&xml, &Context::new(NOW).detached_references(&given));
    let coverage = report.coverage().unwrap();
    assert_eq!(
        told(coverage.references()),
        [
            (Some("a"), "external", Matches),
            (Some("b"), "external", Differs),
            (Some("c"), "external", NotFound),
        ]
    );
    // The signature is not content, nor is a root that only holds it.
    assert_eq!(names(coverage), [""; 0]);
    let held = format!("<holder>{xml}</holder>");
    assert_eq!(names(&self::coverage(&held)), [""; 0]);
}

/// `ds:Manifest` of `members` with the identifier `id`, and the reference to it.
fn manifest(id: &str, members: &str) -> (String, String) {
    let written = format!("<ds:Manifest Id=\"{id}\">{members}</ds:Manifest>");
    let canonical = written.replacen(' ', &format!(" xmlns:ds=\"{DSIG}\" "), 1);
    let attributes = format!("Type=\"{MANIFEST}\" URI=\"#{id}\"");
    (written, reference(&attributes, "", canonical.as_bytes()))
}

#[test]
fn the_members_of_each_signed_manifest_are_told_as_references_are() {
    let external = |uri: &str| reference(&format!("URI=\"{uri}\""), "", b"a");
    let inside = [external("a"), reference("URI=\"#a1\"", "", A), external("b")].concat();
    let (first, to_first) = manifest("m", &inside);
    let (second, to_second) = manifest("n", &external("c"));
    let (unsigned, _) = manifest("u", &external("d"));
    let objects = format!("<ds:Object>{first}{second}</ds:Object><ds:Object>{unsigned}</ds:Object>");
    let xml = beside(&[to_first, to_second].concat(), &objects);
    let given = [Reference::new("a", b"a"), Reference::new("b", b"other")];
    let report = report(&xml, &Context::new(NOW).detached_references(&given));
    let coverage = report.coverage().unwrap();
    assert_eq!(
        told(coverage.references()),
        [(Some("#m"), "ds:Manifest", Matches), (Some("#n"), "ds:Manifest", Matches)]
    );
    let manifests: Vec<_> = coverage.manifests().iter().map(|members| told(members)).collect();
    assert_eq!(
        manifests,
        [
            vec![
                (Some("a"), "external", Matches),
                (Some("#a1"), "a", Matches),
                (Some("b"), "external", Differs),
            ],
            vec![(Some("c"), "external", NotFound)],
        ]
    );
    assert_eq!(names(coverage), ["ds:Object"]);
}

#[test]
fn each_countersignature_has_its_own_coverage() {
    let xml = read("autofirma/xades-countersigned-rsa.xml");
    let report = Document::open(xml.as_bytes()).unwrap().validate(&Context::new(NOW));
    let countersignature = &report.signatures()[0].countersignatures()[0];
    let coverage = countersignature.coverage().unwrap();
    let value = &coverage.references()[0];
    assert_eq!((reached(value), value.digest()), ("ds:SignatureValue", Matches));
    assert_ne!(names(coverage), [""; 0]);
}

#[test]
fn a_signature_of_autofirma_covers_all_but_what_is_hidden_in_it() {
    let xml = read("autofirma/xades-enveloped-rsa-sha512.xml");
    let whole = coverage(&xml);
    assert_eq!((reached(&whole.references()[0]), names(&whole)), ("/", vec![]));
    let hidden = into_signature(&xml, "<ds:Object><evil/></ds:Object>");
    assert_eq!(names(&coverage(&hidden)), ["ds:Object"]);
}

#[test]
fn co_signatures_of_the_open_form_cover_the_same() {
    let sign = |xml: &[u8], signer: &str, is_first: bool| {
        let document = Document::open(xml).unwrap();
        let sign = if is_first { Document::sign_enveloped } else { Document::co_sign_enveloped };
        let certificate = common::certificate(signer);
        let options = Options::default();
        let form = EnvelopedForm::Open;
        let pending =
            sign(&document, form, "text/xml", &certificate, RSA_SHA256, time(), &options).unwrap();
        let value = common::sign_rsa_pkcs1(signer, &pending.data_to_sign()[0]);
        pending.complete(&[value]).unwrap()
    };
    let signed = sign(&sign(WITHOUT, "signer-rsa", true), "signer-rsa", false);
    let coverages = coverages(&String::from_utf8(signed).unwrap());
    assert_eq!(coverages.len(), 2);
    for coverage in &coverages {
        assert_eq!(names(coverage), [""; 0]);
    }
}

/// What the attacker adds is uncovered, or the signature has a finding that says why.
#[test]
fn what_a_wrapped_document_adds_is_uncovered_or_the_signature_has_a_finding() {
    let expected: [(&str, &[&str], bool); 9] = [
        ("wrapped-content-elsewhere", &["header", "section"], false),
        ("wrapped-content-in-signature", &["header", "section"], false),
        ("wrapped-enveloped-content", &["line", "ds:Object"], true),
        ("wrapped-foreign-manifest", &["ds:Object"], true),
        ("wrapped-foreign-object", &["ds:Object", "ds:Object"], true),
        ("wrapped-foreign-properties", &[], true),
        ("wrapped-properties-elsewhere", &["ds:Object"], true),
        ("wrapped-repeated-id", &["header", "header", "section"], true),
        ("wrapped-repeated-id-after", &["header", "header", "section"], true),
    ];
    for (name, uncovered, has_finding) in expected {
        let report = report(&read(&format!("xades/{name}.xml")), &Context::new(NOW));
        assert_eq!(names(report.coverage().unwrap()), uncovered, "{name}");
        assert_eq!(!kinds(&report).is_empty(), has_finding, "{name}");
    }
    let folder = std::fs::read_dir(common::path("xades")).unwrap();
    let files = folder.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    let wrapped = files.filter(|name| name.starts_with("wrapped-"));
    assert_eq!(wrapped.count(), expected.len());
}

#[test]
fn the_other_formats_have_no_coverage() {
    let signed = common::read("cades/autofirma-attached-ecdsa-cosign.p7m");
    let report = rades::cades::decode(&signed).unwrap().validate(&Context::new(NOW));
    assert_eq!(report.signatures()[0].coverage(), None);
}
