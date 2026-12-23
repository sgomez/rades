//! Reading signatures built by hand: the signer tree, the generations, raw properties and
//! transforms, and the content no signature covers.

use std::fmt::Write;

use rades::xades::{Document, Generation, Signature, Transform};
use rades::{DigestAlgorithm, SignatureAlgorithm, SignaturePolicy, SigningTime};

const DS: &str = r#"xmlns:ds="http://www.w3.org/2000/09/xmldsig#""#;
const XADES_132: &str = "http://uri.etsi.org/01903/v1.3.2#";

/// A `ds:Signature` with `Id` `id`, a value with `Id` `{id}-value`, and a reference to each URI.
fn signature(id: &str, uris: &[&str], object: &str) -> String {
    let mut references = String::new();
    for uri in uris {
        write!(
            references,
            r#"<ds:Reference URI="{uri}"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>"#
        )
        .unwrap();
    }
    format!(
        r#"<ds:Signature {DS} Id="{id}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2006/12/xml-c14n11"/><ds:SignatureMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1"/>{references}</ds:SignedInfo><ds:SignatureValue Id="{id}-value">AAAA</ds:SignatureValue>{object}</ds:Signature>"#
    )
}

/// A `ds:Object` with qualifying properties in `namespace`, signed and unsigned.
fn qualifying(namespace: &str, signed: &str, unsigned: &str) -> String {
    format!(
        r#"<ds:Object><x:QualifyingProperties xmlns:x="{namespace}"><x:SignedProperties><x:SignedSignatureProperties>{signed}</x:SignedSignatureProperties></x:SignedProperties><x:UnsignedProperties><x:UnsignedSignatureProperties>{unsigned}</x:UnsignedSignatureProperties></x:UnsignedProperties></x:QualifyingProperties></ds:Object>"#
    )
}

fn open(xml: &str) -> Document {
    Document::open(xml.as_bytes()).unwrap()
}

fn ids(signatures: &[Signature]) -> Vec<&str> {
    signatures.iter().map(|s| s.id().unwrap()).collect()
}

#[test]
fn a_detached_countersignature_reads_under_the_signature_whose_value_it_references() {
    let xml = format!(
        "<r>{}{}{}</r>",
        signature("counter", &["#first-value"], ""),
        signature("first", &[""], ""),
        signature("other", &["#first"], ""),
    );
    let document = open(&xml);
    assert_eq!(ids(document.signatures()), ["first", "other"]);
    assert_eq!(
        ids(document.signatures()[0].countersignatures()),
        ["counter"]
    );
}

#[test]
fn an_enveloped_countersignature_of_a_detached_one_nests_twice() {
    let nested = signature("third", &["#second-value"], "");
    let object = qualifying(
        XADES_132,
        "",
        &format!("<x:CounterSignature>{nested}</x:CounterSignature>"),
    );
    let xml = format!(
        "<r>{}{}</r>",
        signature("first", &[""], ""),
        signature("second", &["#first-value"], &object),
    );
    let document = open(&xml);
    let [first] = document.signatures() else {
        panic!("one root expected");
    };
    let [second] = first.countersignatures() else {
        panic!("one countersignature expected");
    };
    assert_eq!(ids(second.countersignatures()), ["third"]);
}

#[test]
fn signatures_that_countersign_each_other_are_all_listed() {
    let xml = format!(
        "<r>{}{}</r>",
        signature("a", &["#b-value"], ""),
        signature("b", &["#a-value"], ""),
    );
    let document = open(&xml);
    assert_eq!(ids(document.signatures()), ["b"]);
    assert_eq!(ids(document.signatures()[0].countersignatures()), ["a"]);
}

#[test]
fn a_long_chain_of_countersignatures_reads_without_exhausting_the_stack() {
    let mut xml = String::from("<r>");
    xml.push_str(&signature("s0", &[""], ""));
    for i in 1..10_000 {
        xml.push_str(&signature(
            &format!("s{i}"),
            &[&format!("#s{}-value", i - 1)],
            "",
        ));
    }
    xml.push_str("</r>");
    let document = open(&xml);
    let mut count = 0;
    let mut pending: Vec<&Signature> = document.signatures().iter().collect();
    while let Some(signature) = pending.pop() {
        count += 1;
        pending.extend(signature.countersignatures());
    }
    assert_eq!(count, 10_000);
    assert!(document.signatures().len() > 1);
}

#[test]
fn a_transform_rades_does_not_know_comes_back_as_data() {
    let unknown = r#"<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116"><xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0"/></ds:Transform>"#;
    let xml = format!(
        r#"<ds:Signature {DS}><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="urn:rades:c14n"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha3-256"/><ds:Reference URI="http://unreachable.invalid/content"><ds:Transforms>{unknown}<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"><ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="a #default"/></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="urn:rades:digest"/><ds:DigestValue>not base64!</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>"#
    );
    let document = open(&xml);
    let signature = &document.signatures()[0];
    assert_eq!(signature.generation(), Generation::XmlDsig);
    assert_eq!(signature.canonicalization(), None);
    assert_eq!(signature.canonicalization_method(), "urn:rades:c14n");
    assert_eq!(signature.signature_algorithm(), None);
    let reference = &signature.references()[0];
    assert_eq!(
        reference.transforms(),
        [
            Transform::Other {
                algorithm: "http://www.w3.org/TR/1999/REC-xslt-19991116".into(),
                xml: unknown.into(),
            },
            Transform::Canonicalization {
                method: rades::xades::Canonicalization::Exclusive,
                inclusive_prefixes: vec!["a".into(), "#default".into()],
            },
        ]
    );
    assert_eq!(reference.digest_method(), "urn:rades:digest");
    assert_eq!(reference.digest_algorithm(), None);
    assert_eq!(reference.digest_value(), None);
    assert_eq!(signature.properties(), []);
}

#[test]
fn older_xades_generations_list_their_properties_raw() {
    for (namespace, generation) in [
        ("http://uri.etsi.org/01903/v1.1.1#", Generation::Xades111),
        ("http://uri.etsi.org/01903/v1.2.2#", Generation::Xades122),
    ] {
        let time = "<x:SigningTime>2026-11-02T03:04:05Z</x:SigningTime>";
        let stamp = "<x:SignatureTimeStamp/>";
        let xml = signature("s", &[""], &qualifying(namespace, time, stamp));
        let document = open(&xml);
        let signature = &document.signatures()[0];
        assert_eq!(signature.generation(), generation);
        assert!(signature.signing_time().is_some());
        let properties: Vec<_> = signature
            .properties()
            .iter()
            .map(|p| (p.name(), p.namespace(), p.is_signed(), p.xml()))
            .collect();
        assert_eq!(
            properties,
            [
                ("SigningTime", Some(namespace), true, time),
                ("SignatureTimeStamp", Some(namespace), false, stamp),
            ]
        );
    }
}

#[test]
fn xades_132_decodes_an_implied_policy_a_zoned_time_and_raw_certified_roles() {
    let certified = "<x:CertifiedRole><x:X509AttributeCertificate>AAAA</x:X509AttributeCertificate></x:CertifiedRole>";
    let signed = format!(
        "<x:SigningTime>2026-11-02T04:04:05.250+01:00</x:SigningTime><x:SignaturePolicyIdentifier><x:SignaturePolicyImplied/></x:SignaturePolicyIdentifier><x:SignerRoleV2><x:ClaimedRoles><x:ClaimedRole>supplier</x:ClaimedRole><x:ClaimedRole><any/></x:ClaimedRole></x:ClaimedRoles><x:CertifiedRolesV2>{certified}</x:CertifiedRolesV2></x:SignerRoleV2>"
    );
    let xml = signature("s", &[""], &qualifying(XADES_132, &signed, ""));
    let document = open(&xml);
    let signature = &document.signatures()[0];
    assert_eq!(
        signature.signing_time(),
        Some(SigningTime::from_unix_seconds(1_793_588_645).unwrap())
    );
    assert_eq!(
        signature.signature_policy(),
        Some(&SignaturePolicy::Implied)
    );
    assert_eq!(signature.signer_attributes().unwrap().roles(), ["supplier"]);
    assert_eq!(signature.certified_roles(), [certified]);
    assert_eq!(signature.signature_value_id(), Some("s-value"));
}

#[test]
fn an_unsigned_signing_time_is_not_the_signing_time() {
    let time = "<x:SigningTime>2026-11-02T03:04:05Z</x:SigningTime>";
    let document = open(&signature("s", &[""], &qualifying(XADES_132, "", time)));
    let signature = &document.signatures()[0];
    assert_eq!(signature.signing_time(), None);
    assert_eq!(signature.properties().len(), 1);
}

#[test]
fn content_no_reference_points_at_is_reported() {
    let xml = format!(
        r#"<r><a Id="a"><in/></a><b/><c><d Id="d"/><e/></c>{}</r>"#,
        signature(
            "s",
            &[
                "#a",
                "#d",
                "#xpointer(id('missing'))",
                "http://example.org/"
            ],
            ""
        )
    );
    let document = open(&xml);
    let uncovered: Vec<_> = document
        .uncovered_elements()
        .iter()
        .map(|e| (e.name(), e.offset()))
        .collect();
    assert_eq!(
        uncovered,
        [
            ("b", xml.find("<b/>").unwrap()),
            ("e", xml.find("<e/>").unwrap())
        ]
    );
}

#[test]
fn a_reference_to_the_whole_document_covers_every_element() {
    let xml = format!("<r><a/>{}</r>", signature("s", &[""], ""));
    assert_eq!(open(&xml).uncovered_elements(), []);
}

#[test]
fn a_reference_by_xpointer_covers_its_target_and_a_repeated_id_covers_nothing() {
    let xml = format!(
        r#"<r><a Id="a"/><b Id="b"/><c Id="b"/>{}</r>"#,
        signature("s", &["#xpointer(id('a'))", "#b"], "")
    );
    let document = open(&xml);
    let names: Vec<_> = document
        .uncovered_elements()
        .iter()
        .map(rades::xades::UncoveredElement::name)
        .collect();
    assert_eq!(names, ["b", "c"]);
}

#[test]
fn an_unreferenced_object_of_an_enveloping_signature_is_uncovered() {
    let xml = signature(
        "s",
        &["#signed"],
        r#"<ds:Object Id="signed">a</ds:Object><ds:Object><ds:Manifest/></ds:Object>"#,
    );
    let names: Vec<_> = open(&xml)
        .uncovered_elements()
        .iter()
        .map(|e| (e.name().to_owned(), e.namespace().map(str::to_owned)))
        .collect();
    assert_eq!(
        names,
        [(
            "ds:Object".to_owned(),
            Some("http://www.w3.org/2000/09/xmldsig#".to_owned())
        )]
    );
}

#[test]
fn a_document_with_no_signature_is_all_uncovered() {
    let document = open("<r><a/></r>");
    assert_eq!(document.signatures(), []);
    assert_eq!(document.uncovered_elements()[0].name(), "r");
}

#[test]
fn an_enveloped_countersignature_nests_without_referencing_its_target() {
    let nested = signature("counter", &["#elsewhere"], "");
    let object = qualifying(
        XADES_132,
        "",
        &format!("<x:CounterSignature>{nested}</x:CounterSignature>"),
    );
    let document = open(&signature("s", &[""], &object));
    assert_eq!(ids(document.signatures()), ["s"]);
    assert_eq!(
        ids(document.signatures()[0].countersignatures()),
        ["counter"]
    );
}

#[test]
fn a_signature_held_by_anything_but_a_xades_counter_signature_is_a_root() {
    for holder in [
        r#"o:CounterSignature xmlns:o="urn:rades:other""#,
        r#"o:Holder xmlns:o="http://uri.etsi.org/01903/v1.3.2#""#,
    ] {
        let name = holder.split(' ').next().unwrap();
        let inner = signature("inner", &[""], "");
        let object = format!("<ds:Object><{holder}>{inner}</{name}></ds:Object>");
        let document = open(&signature("outer", &[""], &object));
        assert_eq!(ids(document.signatures()), ["outer", "inner"], "{holder}");
    }
}

#[test]
fn countersignatures_deeper_than_a_hundred_levels_are_listed_as_roots() {
    let mut xml = String::from("<r>");
    xml.push_str(&signature("s0", &[""], ""));
    for i in 1..=101 {
        xml.push_str(&signature(
            &format!("s{i}"),
            &[&format!("#s{}-value", i - 1)],
            "",
        ));
    }
    xml.push_str("</r>");
    assert_eq!(ids(open(&xml).signatures()), ["s0", "s101"]);
}

#[test]
fn the_qualifying_properties_that_target_the_signature_win_over_the_first() {
    let properties = |namespace: &str, target: &str| {
        format!(r#"<ds:Object><x:QualifyingProperties xmlns:x="{namespace}"{target}/></ds:Object>"#)
    };
    let objects = format!(
        "{}{}",
        properties("http://uri.etsi.org/01903/v1.1.1#", r##" Target="#other""##),
        properties(XADES_132, r##" Target="#s""##),
    );
    let document = open(&signature("s", &[""], &objects));
    assert_eq!(document.signatures()[0].generation(), Generation::Xades132);
}

#[test]
fn a_signature_with_no_id_takes_its_first_qualifying_properties() {
    let xml = format!(
        r##"<ds:Signature {DS}><ds:SignedInfo/><ds:Object><x:QualifyingProperties xmlns:x="http://uri.etsi.org/01903/v1.1.1#" Target="#other"/></ds:Object><ds:Object><x:QualifyingProperties xmlns:x="{XADES_132}"/></ds:Object></ds:Signature>"##
    );
    assert_eq!(open(&xml).signatures()[0].generation(), Generation::Xades111);
}

#[test]
fn the_unsigned_properties_of_a_signature_are_not_content() {
    let object = format!(
        r#"<ds:Object><x:QualifyingProperties xmlns:x="{XADES_132}"><x:SignedProperties Id="sp"/><x:UnsignedProperties/></x:QualifyingProperties></ds:Object>"#
    );
    let xml = format!("<r>{}</r>", signature("s", &["#sp"], &object));
    assert_eq!(open(&xml).uncovered_elements(), []);
}

#[test]
fn an_unreferenced_element_beside_a_referenced_one_in_an_object_is_uncovered() {
    let xml = signature(
        "s",
        &["#a"],
        r#"<ds:Object><a Id="a"/><b/></ds:Object>"#,
    );
    let names: Vec<_> = open(&xml)
        .uncovered_elements()
        .iter()
        .map(|e| e.name().to_owned())
        .collect();
    assert_eq!(names, ["b"]);
}

#[test]
fn every_sha2_and_sha3_algorithm_uri_decodes() {
    for (signature_method, digest_method, digest) in [
        (
            "http://www.w3.org/2007/05/xmldsig-more#sha3-256-rsa-MGF1",
            "http://www.w3.org/2007/05/xmldsig-more#sha3-256",
            DigestAlgorithm::Sha3_256,
        ),
        (
            "http://www.w3.org/2007/05/xmldsig-more#sha3-384-rsa-MGF1",
            "http://www.w3.org/2007/05/xmldsig-more#sha3-384",
            DigestAlgorithm::Sha3_384,
        ),
        (
            "http://www.w3.org/2007/05/xmldsig-more#sha3-512-rsa-MGF1",
            "http://www.w3.org/2007/05/xmldsig-more#sha3-512",
            DigestAlgorithm::Sha3_512,
        ),
        (
            "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1",
            "http://www.w3.org/2001/04/xmldsig-more#sha384",
            DigestAlgorithm::Sha384,
        ),
    ] {
        let xml = format!(
            r#"<ds:Signature {DS}><ds:SignedInfo><ds:SignatureMethod Algorithm="{signature_method}"/><ds:Reference URI=""><ds:DigestMethod Algorithm="{digest_method}"/></ds:Reference></ds:SignedInfo></ds:Signature>"#
        );
        let document = open(&xml);
        let signature = &document.signatures()[0];
        assert_eq!(signature.signature_method(), signature_method);
        assert_eq!(
            signature.signature_algorithm(),
            Some(SignatureAlgorithm::RsaPss(digest))
        );
        assert_eq!(
            signature.references()[0].digest_algorithm(),
            Some(digest),
            "{digest_method}"
        );
    }
}

#[test]
fn a_signing_certificate_reads_each_cert_digest() {
    let signed = r#"<x:SigningCertificateV2><x:Cert><x:CertDigest><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAEC</ds:DigestValue></x:CertDigest></x:Cert></x:SigningCertificateV2>"#;
    let document = open(&signature("s", &[""], &qualifying(XADES_132, signed, "")));
    let [cert] = document.signatures()[0]
        .signing_certificate()
        .unwrap()
        .certificates()
    else {
        panic!("one Cert expected");
    };
    assert_eq!(cert.digest(), Some([0, 1, 2].as_slice()));
}

#[test]
fn a_signing_time_takes_its_zone_into_account() {
    let at = |seconds| Some(SigningTime::from_unix_seconds(seconds).unwrap());
    for (text, expected) in [
        ("2026-11-02T04:34:05+01:30", at(1_793_588_645)),
        ("2026-11-02T02:04:05-01:00", at(1_793_588_645)),
        ("2026-11-02T03:04:05+01:000", None),
        ("2026-11-02T03:04:05+01-00", None),
    ] {
        let signed = format!("<x:SigningTime>{text}</x:SigningTime>");
        let document = open(&signature("s", &[""], &qualifying(XADES_132, &signed, "")));
        assert_eq!(document.signatures()[0].signing_time(), expected, "{text}");
    }
}
