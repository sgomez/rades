//! What `xades::Document::validate` finds of the signature and content time stamps: each token has
//! a report of its own.

mod signed;

use crate::common;
use crate::xades_validate::{NOW, between, change, kinds, reference};

use std::fmt::Write as _;
use std::time::Duration;

use base64ct::{Base64, Encoding as _};
use common::token::{IMPRINT, Token, original};
use common::xades::{HandMade, XADES_111, XADES_122, XADES_132, property};
use rades::jades::Reference;
use rades::time_stamp::TimeStampToken;
use rades::validation::{
    Context, Finding, FindingKind, FormatFault, JudgedAt, Material, SignatureReport, SignedObject,
    TimeStampReport,
};
use rades::xades::Document;
use signed::{
    BOTH, C14N, DSIG, EXCLUSIVE, HELLO, HELLO_EXCLUSIVE, Signs, WORLD, WORLD_EXCLUSIVE, signed_by,
};

/// 2026-12-01T00:00:00Z, within the validity of `tsa`.
const DECEMBER: u64 = 1_796_083_200;
fn signed(objects: &[Signs<'_>], stamps: &str) -> String {
    signed_by("signer-rsa", "2026-10-21T12:00:00Z", objects, stamps)
}

fn includes(uris: &[&str]) -> String {
    uris.iter().fold(String::new(), |mut out, uri| {
        let _ = write!(out, "<xades:Include URI=\"{uri}\" referencedData=\"true\"></xades:Include>");
        out
    })
}

fn method(algorithm: &str) -> String {
    format!("<ds:CanonicalizationMethod Algorithm=\"{algorithm}\"></ds:CanonicalizationMethod>")
}

fn encapsulated(token: &[u8]) -> String {
    property("EncapsulatedTimeStamp", &Base64::encode_string(token))
}

fn at(data: &str, time: u64) -> Vec<u8> {
    Token::over(data.as_bytes(), time).sign()
}

fn sound(data: &str) -> Vec<u8> {
    at(data, DECEMBER)
}

fn all(content: &str) -> String {
    property("AllDataObjectsTimeStamp", content)
}

/// An `IndividualDataObjectsTimeStamp` with no canonicalization of its own.
fn individual(uris: &[&str], data: &str) -> String {
    let content = includes(uris) + &encapsulated(&sound(data));
    property("IndividualDataObjectsTimeStamp", &content)
}

/// The canonical `ds:SignatureValue` of `xml`, with the `xmlns:x` of its root or without.
fn signature_value(xml: &str, inherited: &str) -> String {
    let value = between(xml, "<ds:SignatureValue>", "<");
    format!("<ds:SignatureValue xmlns:ds=\"{DSIG}\"{inherited}>{value}</ds:SignatureValue>")
}

fn inclusive_value(xml: &str) -> String {
    signature_value(xml, " xmlns:x=\"urn:x\"")
}

fn with_unsigned(xml: &str, properties: &str) -> String {
    let unsigned = property("UnsignedSignatureProperties", properties);
    let end = "</xades:SignedProperties>";
    change(xml, end, &(end.to_owned() + &property("UnsignedProperties", &unsigned)))
}

/// `xml` with a `SignatureTimeStamp` of the token `token` makes of its canonical value.
fn stamped(xml: &str, token: impl FnOnce(&str) -> Vec<u8>) -> String {
    let token = encapsulated(&token(&inclusive_value(xml)));
    with_unsigned(xml, &property("SignatureTimeStamp", &token))
}

fn report(xml: &str, context: &Context<'_>) -> SignatureReport {
    let report = Document::open(xml.as_bytes()).unwrap().validate(context);
    let [report] = report.signatures() else {
        panic!("one signature expected")
    };
    report.clone()
}

/// The findings of a time stamp, but the chain that is never found.
fn stamp_kinds(report: &TimeStampReport) -> Vec<FindingKind> {
    let kinds = report.findings().iter().map(Finding::kind);
    let (chain, others): (Vec<_>, Vec<_>) =
        kinds.partition(|kind| **kind == FindingKind::NoCertificateChainFound);
    assert_eq!(chain.len(), 1, "one missing chain expected");
    others.into_iter().cloned().collect()
}

/// The findings of the only content time stamp of a signature with none of its own.
fn content(xml: &str) -> Vec<FindingKind> {
    let report = report(xml, &Context::new(NOW));
    assert_eq!(kinds(&report), [], "of the signature");
    let [stamp] = report.content_time_stamps() else {
        panic!("one content time stamp expected")
    };
    stamp_kinds(stamp)
}

/// The findings of the only signature time stamp of a signature with none of its own.
fn signature(xml: &str) -> Vec<FindingKind> {
    let report = report(xml, &Context::new(NOW));
    assert_eq!(kinds(&report), [], "of the signature");
    let [stamp] = report.signature_time_stamps() else {
        panic!("one signature time stamp expected")
    };
    stamp_kinds(stamp)
}

fn failure(object: SignedObject) -> FindingKind {
    FindingKind::HashFailure { object }
}

fn missing(object: SignedObject) -> FindingKind {
    FindingKind::SignedDataNotFound { object }
}

fn assert_vector(name: &str, xml: &str) {
    common::assert_golden(&format!("xades/time-stamp-{name}.xml"), xml.as_bytes());
}

#[test]
fn a_signature_time_stamp_covers_the_value_as_its_canonicalization_writes_it() {
    let xml = signed(&BOTH, "");
    let (inclusive, exclusive) = (inclusive_value(&xml), signature_value(&xml, ""));
    for (named, covered, other) in [
        (String::new(), &inclusive, &exclusive),
        (method(C14N), &inclusive, &exclusive),
        (method(EXCLUSIVE), &exclusive, &inclusive),
    ] {
        let stamp = |data: &str| {
            let stamp = named.clone() + &encapsulated(&sound(data));
            with_unsigned(&xml, &property("SignatureTimeStamp", &stamp))
        };
        assert_eq!(signature(&stamp(covered)), [], "{named}");
        let expected = [failure(SignedObject::SignatureValue)];
        assert_eq!(signature(&stamp(other)), expected, "{named}");
    }
    let xml = stamped(&xml, sound);
    let report = report(&xml, &Context::new(NOW));
    let stamp = &report.signature_time_stamps()[0];
    assert_eq!(stamp.gen_time(), Some(Duration::from_secs(DECEMBER)));
    assert_eq!(stamp.tsa_certificate(), Some(&common::certificate("tsa")));
    assert_vector("signature-default-c14n", &xml);
}

#[test]
fn the_inclusive_namespaces_of_an_exclusive_canonicalization_count() {
    let xml = signed(&BOTH, "");
    let method = change(
        &method(EXCLUSIVE),
        "></",
        &format!(
            "><ec:InclusiveNamespaces xmlns:ec=\"{EXCLUSIVE}\" PrefixList=\"x\">\
             </ec:InclusiveNamespaces></"
        ),
    );
    let stamp = method + &encapsulated(&sound(&inclusive_value(&xml)));
    let xml = with_unsigned(&xml, &property("SignatureTimeStamp", &stamp));
    assert_eq!(signature(&xml), []);
}

#[test]
fn a_token_moved_from_another_signature_is_a_hash_failure() {
    let other = signed(&BOTH[..1], "");
    let xml = stamped(&signed(&BOTH, ""), |_| sound(&inclusive_value(&other)));
    assert_eq!(signature(&xml), [failure(SignedObject::SignatureValue)]);
}

#[test]
fn a_time_stamp_of_all_data_objects_covers_every_reference_but_that_of_the_signed_properties() {
    let inclusive = [HELLO, WORLD].concat();
    let exclusive = [HELLO_EXCLUSIVE, WORLD_EXCLUSIVE].concat();
    for (named, covered, other) in [
        (String::new(), &inclusive, &exclusive),
        (method(C14N), &inclusive, &exclusive),
        (method(EXCLUSIVE), &exclusive, &inclusive),
    ] {
        let stamp =
            |data: &str| signed(&BOTH, &all(&(named.clone() + &encapsulated(&sound(data)))));
        assert_eq!(content(&stamp(covered)), [], "{named}");
        let expected = [failure(SignedObject::Content)];
        assert_eq!(content(&stamp(other)), expected, "{named}");
    }
    let named = method(EXCLUSIVE) + &encapsulated(&sound(&exclusive));
    assert_vector("all-exclusive", &signed(&BOTH, &all(&named)));
    let default = signed(&BOTH, &all(&encapsulated(&sound(&inclusive))));
    assert_vector("all-default-c14n", &default);
}

#[test]
fn the_reference_of_the_signed_properties_is_left_out_whatever_its_type() {
    let stamp = all(&encapsulated(&sound(&[HELLO, WORLD].concat())));
    let kind = "Type=\"http://uri.etsi.org/01903#SignedProperties\" ";
    let xml = change(&signed(&BOTH, &stamp), kind, "");
    let report = report(&xml, &Context::new(NOW));
    assert_eq!(kinds(&report), [FindingKind::SigCryptoFailure]);
    assert_eq!(stamp_kinds(&report.content_time_stamps()[0]), []);
}

#[test]
fn altered_content_is_a_hash_failure_of_the_time_stamps_that_cover_it() {
    let stamps = all(&encapsulated(&sound(&[HELLO, WORLD].concat())))
        + &individual(&["#r1"], HELLO)
        + &individual(&["#r2"], WORLD);
    let xml = change(&signed(&BOTH, &stamps), ">World<", ">Wor1d<");
    let report = report(&xml, &Context::new(NOW));
    assert_eq!(kinds(&report), [failure(reference("#b1"))]);
    let found: Vec<_> = report.content_time_stamps().iter().map(stamp_kinds).collect();
    let altered = vec![failure(SignedObject::Content)];
    assert_eq!(found, [altered.clone(), vec![], altered]);
    assert_vector("content-tampered", &xml);
}

#[test]
fn an_individual_time_stamp_covers_what_it_includes_in_its_order() {
    let reversed = [WORLD, HELLO].concat();
    let xml = signed(&BOTH, &individual(&["#r2", "#r1"], &reversed));
    assert_eq!(content(&xml), []);
    let xml = signed(&BOTH, &individual(&["#r1", "#r2"], &reversed));
    assert_eq!(content(&xml), [failure(SignedObject::Content)]);
    assert_vector("include-order", &xml);
    let xml = signed(&BOTH, &individual(&["#r2"], WORLD));
    assert_eq!(content(&xml), []);
}

#[test]
fn an_include_that_names_no_reference_of_the_signature_is_not_found() {
    // The second is the element that a reference points at, and the third no reference at all.
    for uri in ["#none", "#a1", "r1", ""] {
        let xml = signed(&BOTH, &individual(&["#r1", uri], HELLO));
        assert_eq!(content(&xml), [missing(reference(uri))], "{uri}");
    }
    let xml = signed(&BOTH, &individual(&["#r1", "#none"], HELLO));
    assert_vector("include-not-found", &xml);

    let same = [("r1", "#a1", HELLO), ("r1", "#b1", WORLD)];
    let xml = signed(&same, &individual(&["#r1"], HELLO));
    assert_eq!(content(&xml), [missing(reference("#r1"))]);
}

#[test]
fn an_include_of_the_reference_itself_is_not_found() {
    let sound = signed(&BOTH, &individual(&["#r1"], HELLO));
    for (attribute, expected) in [
        ("", vec![missing(reference("#r1"))]),
        (" referencedData=\"false\"", vec![missing(reference("#r1"))]),
        (" referencedData=\"1\"", vec![]),
    ] {
        let stamp = individual(&["#r1"], HELLO).replace(" referencedData=\"true\"", attribute);
        let xml = signed(&BOTH, &stamp);
        assert_ne!(xml, sound);
        assert_eq!(content(&xml), expected, "{attribute}");
    }
    let stamp = individual(&["#r1"], HELLO).replace("\"true\"", "\"false\"");
    assert_vector("include-not-referenced-data", &signed(&BOTH, &stamp));
}

#[test]
fn a_time_stamp_over_no_object_covers_nothing() {
    let expected = [missing(SignedObject::Content)];
    let xml = signed(&BOTH, &individual(&[], ""));
    assert_eq!(content(&xml), expected);

    let xml = signed(&[], &all(&encapsulated(&sound(""))));
    let report = report(&xml, &Context::new(NOW));
    assert_eq!(stamp_kinds(&report.content_time_stamps()[0]), expected);
}

#[test]
fn a_missing_detached_document_is_named_and_the_imprint_not_checked() {
    let objects = [("r1", "hello.txt", "Hello"), ("r2", "data.bin", "World")];
    let stamps = all(&encapsulated(&sound("HelloWorld")))
        + &individual(&["#r1"], "Hello")
        + &individual(&["#r2"], "Hello");
    let xml = signed(&objects, &stamps);
    let found = |documents: &[Reference<'_>]| {
        let report = report(&xml, &Context::new(NOW).detached_references(documents));
        report.content_time_stamps().iter().map(stamp_kinds).collect::<Vec<_>>()
    };
    let hello = Reference::new("hello.txt", b"Hello");
    let data = Reference::new("data.bin", b"World");
    let not_found = vec![missing(reference("data.bin"))];
    assert_eq!(found(&[hello]), [not_found.clone(), vec![], not_found]);
    let other = vec![failure(SignedObject::Content)];
    assert_eq!(found(&[hello, data]), [vec![], vec![], other]);
}

#[test]
fn a_missing_document_is_named_even_if_the_imprint_has_an_unknown_hash() {
    let mut token = Token::over(b"Hello", DECEMBER);
    let sha256 = b"\x60\x86\x48\x01\x65\x03\x04\x02\x01";
    let unknown = b"\x60\x86\x48\x01\x65\x03\x04\x02\x7f";
    token.info[IMPRINT] = common::replace(&token.info[IMPRINT], sha256, unknown);
    let xml = signed(&[("r1", "hello.txt", "Hello")], &all(&encapsulated(&token.sign())));
    let found = |context: &Context<'_>| stamp_kinds(&report(&xml, context).content_time_stamps()[0]);
    let unsupported = FindingKind::UnsupportedAlgorithm {
        material: Material::TimeStampImprint,
        algorithm: "2.16.840.1.101.3.4.2.127".to_owned(),
    };
    let not_given = missing(reference("hello.txt"));
    assert_eq!(found(&Context::new(NOW)), [not_given, unsupported.clone()]);
    assert_eq!(found(&Context::new(NOW).detached_content(b"Hello")), [unsupported]);
}

#[test]
fn an_unknown_canonicalization_leaves_the_imprint_unchecked() {
    let expected = FindingKind::UnsupportedAlgorithm {
        material: Material::TimeStampImprint,
        algorithm: "urn:c14n".to_owned(),
    };
    let stamp = method("urn:c14n") + &encapsulated(&sound(HELLO));
    let xml = signed(&BOTH, &all(&stamp));
    assert_eq!(content(&xml), std::slice::from_ref(&expected));
    let xml = with_unsigned(&signed(&BOTH, ""), &property("SignatureTimeStamp", &stamp));
    assert_eq!(signature(&xml), [expected]);
}

#[test]
fn what_is_not_a_token_is_a_format_failure() {
    let expected = FindingKind::FormatFailure {
        fault: FormatFault::NotTimeStampToken,
    };
    for value in [
        String::new(),
        property("EncapsulatedTimeStamp", "!"),
        encapsulated(b"none"),
        property("XMLTimeStamp", ""),
    ] {
        let xml = with_unsigned(&signed(&BOTH, ""), &property("SignatureTimeStamp", &value));
        assert_eq!(signature(&xml), std::slice::from_ref(&expected), "{value}");
        let xml = signed(&BOTH, &all(&value));
        assert_eq!(content(&xml), std::slice::from_ref(&expected), "{value}");
    }
    let id_data = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
    let xml = stamped(&signed(&BOTH, ""), |value| {
        let mut token = Token::over(value.as_bytes(), DECEMBER);
        token.content_type = id_data.to_vec();
        token.sign()
    });
    assert_eq!(signature(&xml), [expected]);
    assert_vector("not-token", &xml);
}

#[test]
fn a_summary_gives_the_first_signature_time_stamp_that_is_one() {
    let xml = signed(&BOTH, &all(&encapsulated(&sound(&[HELLO, WORLD].concat()))));
    let summary = |xml: &str| {
        let document = Document::open(xml.as_bytes()).unwrap();
        let summary = document.signatures()[0].summary();
        assert_eq!(report(xml, &Context::new(NOW)).summary(), &summary);
        summary.signature_time_stamp().map(TimeStampToken::time)
    };
    assert_eq!(summary(&xml), None);

    // What is not a token, then two tokens in one property.
    let value = inclusive_value(&xml);
    let tokens = encapsulated(&sound(&value)) + &encapsulated(&at(&value, DECEMBER + 1));
    let stamps = [encapsulated(b"none"), tokens].map(|s| property("SignatureTimeStamp", &s));
    let xml = with_unsigned(&xml, &stamps.concat());
    assert_eq!(summary(&xml), Some(Duration::from_secs(DECEMBER)));
    let report = report(&xml, &Context::new(NOW));
    let times = report.signature_time_stamps().iter().map(TimeStampReport::gen_time);
    let seconds = |seconds| Some(Duration::from_secs(seconds));
    let expected = [seconds(DECEMBER), seconds(DECEMBER + 1), None];
    assert_eq!(times.collect::<Vec<_>>(), expected);
}

/// The findings of the signature that are judged at a `genTime`.
fn at_gen_time(xml: &str) -> Vec<(FindingKind, JudgedAt)> {
    let report = report(xml, &Context::new(NOW));
    let findings = report.findings().iter();
    findings
        .filter(|f| matches!(f.judged_at(), JudgedAt::TimeStamp(_)))
        .map(|f| (f.kind().clone(), f.judged_at()))
        .collect()
}

fn judged(kind: FindingKind, seconds: u64) -> [(FindingKind, JudgedAt); 1] {
    [(kind, JudgedAt::TimeStamp(Duration::from_secs(seconds)))]
}

#[test]
fn a_content_time_stamp_after_a_signature_one_is_out_of_order() {
    let later = all(&encapsulated(&at(&[HELLO, WORLD].concat(), DECEMBER + 60)));
    let xml = stamped(&signed(&BOTH, &later), sound);
    let order = FindingKind::TimestampOrderFailure {
        signature_gen_time: Duration::from_secs(DECEMBER),
    };
    assert_eq!(at_gen_time(&xml), judged(order, DECEMBER + 60));
    assert_vector("order", &xml);
}

#[test]
fn a_content_time_stamp_after_the_certificate_expired_is_reported() {
    let stamp = all(&encapsulated(&sound(&[HELLO, WORLD].concat())));
    let xml = signed_by("signer-expired", "2020-06-01T00:00:00Z", &BOTH, &stamp);
    let expired = FindingKind::ExpiredBeforeContentTimeStamp;
    assert_eq!(at_gen_time(&xml), judged(expired, DECEMBER));
    assert_vector("content-expired", &xml);
}

#[test]
fn a_signature_time_stamp_before_the_certificate_was_valid_is_reported() {
    let xml = signed_by("signer-not-yet-valid", "2026-10-21T12:00:00Z", &BOTH, "");
    let xml = stamped(&xml, sound);
    let not_yet = FindingKind::NotYetValidAtSignatureTimeStamp;
    assert_eq!(at_gen_time(&xml), judged(not_yet, DECEMBER));
    assert_vector("signature-not-yet-valid", &xml);
}

#[test]
fn the_time_stamps_of_older_generations_are_not_judged() {
    let stamp = encapsulated(&original("content"));
    for (namespace, judged) in [(XADES_111, 0), (XADES_122, 0), (XADES_132, 1)] {
        let mut made = HandMade::new(namespace);
        made.unsigned = property("SignatureTimeStamp", &stamp);
        let xml = made.build();
        let xml = change(
            &xml,
            "</xades:SignedSignatureProperties>",
            &("</xades:SignedSignatureProperties>".to_owned()
                + &property("SignedDataObjectProperties", &all(&stamp))),
        );
        let document = Document::open(xml.as_bytes()).unwrap();
        let named = |name| document.signatures()[0].properties().iter().any(|p| p.name() == name);
        assert!(named("SignatureTimeStamp") && named("AllDataObjectsTimeStamp"));
        let report = report(&xml, &Context::new(NOW));
        assert_eq!(report.signature_time_stamps().len(), judged, "{namespace}");
        assert_eq!(report.content_time_stamps().len(), judged, "{namespace}");
        let first = document.signatures()[0].summary().signature_time_stamp().is_some();
        assert_eq!(first, judged == 1, "{namespace}");
    }
}

#[test]
fn the_time_stamp_of_a_countersignature_is_judged_over_its_own_value() {
    let bytes = common::read("xades/enveloped-open-countersign.xml");
    let xml = String::from_utf8(bytes).unwrap();
    let at_value = xml.rfind("<ds:SignatureValue ").unwrap();
    let (tag, rest) = xml[at_value..].split_once('>').unwrap();
    let value = rest.split_once('<').unwrap().0;
    let id = between(tag, "Id=\"", "\"");
    let covered = format!(
        "<ds:SignatureValue xmlns:ds=\"{DSIG}\" Id=\"{id}\">{value}</ds:SignatureValue>"
    );
    let stamp = method(EXCLUSIVE) + &encapsulated(&sound(&covered));
    let unsigned = property("SignatureTimeStamp", &stamp);
    let unsigned = property("UnsignedSignatureProperties", &unsigned);
    let end = xml.rfind("</xades:SignedProperties>").unwrap() + "</xades:SignedProperties>".len();
    let xml = format!("{}{}{}", &xml[..end], property("UnsignedProperties", &unsigned), &xml[end..]);

    let report = report(&xml, &Context::new(NOW));
    let [child] = report.countersignatures() else {
        panic!("one countersignature expected")
    };
    assert_eq!(kinds(child), []);
    assert_eq!(report.signature_time_stamps(), []);
    let [stamp] = child.signature_time_stamps() else {
        panic!("one time stamp expected")
    };
    assert_eq!(stamp_kinds(stamp), []);
    assert!(child.summary().signature_time_stamp().is_some());
}
