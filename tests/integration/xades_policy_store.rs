//! The `SignaturePolicyStore` of XAdES (TS 119 134-2, `XAdES/BB/16` and `/17`), added to finished
//! signatures.

use crate::common;

use common::FixedRng;
use common::tsa::token;
use rades::cades::SignerPath;
use rades::xades::{
    self, Canonicalization, CountersignatureForm, Document, EnvelopedForm, Options,
};
use rades::{
    DigestAlgorithm, DocSpecification, Error, ExplicitPolicy, PolicyDocument, PolicyHashAlgorithm,
    SignatureAlgorithm, SignaturePolicyStore, SigningTime,
};
use sha2::Digest as _;

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const SIGNING_TIME: u64 = 1_792_584_000;
const POLICY_OID: &str = "1.2.3.4.5.6";
const LOCAL_URI: &str = "file:///policies/rades.txt";
const XADES_141: &str = "http://uri.etsi.org/01903/v1.4.1#";

fn policy_document() -> Vec<u8> {
    common::read("xades/hello.txt")
}

fn policy_over(document: &[u8]) -> ExplicitPolicy {
    ExplicitPolicy::new(
        POLICY_OID.parse::<rades::ObjectIdentifier>().unwrap(),
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        sha2::Sha256::digest(document).to_vec(),
    )
}

fn options(policy: ExplicitPolicy) -> Options {
    Options::default().signature_policy(policy)
}

fn time(seconds: u64) -> SigningTime {
    SigningTime::from_unix_seconds(SIGNING_TIME + seconds).unwrap()
}

fn signed(options: &Options) -> Vec<u8> {
    let pending = xades::sign_enveloping(
        b"hello",
        "text/plain",
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(0),
        options,
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn signature() -> Vec<u8> {
    signed(&options(policy_over(&policy_document())))
}

fn store(document: &[u8]) -> SignaturePolicyStore {
    SignaturePolicyStore::new(
        DocSpecification::Oid(POLICY_OID.parse().unwrap()),
        PolicyDocument::Encoded(document.to_vec()),
    )
}

fn local_store() -> SignaturePolicyStore {
    SignaturePolicyStore::new(
        DocSpecification::Uri("urn:x?a=1&b=2".to_owned()),
        PolicyDocument::LocalUri(LOCAL_URI.to_owned()),
    )
}

fn first() -> SignerPath {
    SignerPath::signer(0)
}

fn add(xml: &[u8], path: &SignerPath, store: &SignaturePolicyStore) -> Result<Vec<u8>, Error> {
    Document::open(xml)
        .unwrap()
        .add_signature_policy_store(path, store)
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}

/// `xml` without the element `<qname …>…</qname>` that starts at its first `<start`.
fn without(xml: &str, start: &str, qname: &str) -> String {
    let from = xml.find(start).unwrap();
    let close = format!("</{qname}>");
    let to = from + xml[from..].find(&close).unwrap() + close.len();
    format!("{}{}", &xml[..from], &xml[to..])
}

#[test]
fn the_document_goes_in_new_unsigned_properties_after_the_signed_ones() {
    let before = text(signature());
    let after = text(add(before.as_bytes(), &first(), &store(&policy_document())).unwrap());
    let start = after.find("<xades:UnsignedProperties>").unwrap();
    assert!(after[..start].ends_with("</xades:SignedProperties>"));
    let encoded = <base64ct::Base64 as base64ct::Encoding>::encode_string(&policy_document());
    let inserted = &after[start..];
    assert!(inserted.starts_with(&format!(
        "<xades:UnsignedProperties><xades:UnsignedSignatureProperties>\
         <xades141:SignaturePolicyStore xmlns:xades141=\"{XADES_141}\" \
         Id=\"signature-policy-store-id-"
    )));
    assert!(inserted.contains(&format!(
        "\"><xades141:SPDocSpecification><xades:Identifier>urn:oid:{POLICY_OID}\
         </xades:Identifier></xades141:SPDocSpecification>\
         <xades141:SignaturePolicyDocument>{encoded}</xades141:SignaturePolicyDocument>\
         </xades141:SignaturePolicyStore></xades:UnsignedSignatureProperties>\
         </xades:UnsignedProperties>"
    )));
    assert_eq!(
        without(
            &after,
            "<xades:UnsignedProperties>",
            "xades:UnsignedProperties"
        ),
        before
    );
}

#[test]
fn a_local_uri_is_written_in_place_of_the_document() {
    let after = text(add(&signature(), &first(), &local_store()).unwrap());
    assert!(after.contains(
        "<xades:Identifier>urn:x?a=1&amp;b=2</xades:Identifier></xades141:SPDocSpecification>\
         <xades141:SigPolDocLocalURI>file:///policies/rades.txt</xades141:SigPolDocLocalURI>\
         </xades141:SignaturePolicyStore>"
    ));
    assert!(!after.contains("SignaturePolicyDocument"));
}

#[test]
fn the_same_inputs_give_the_same_bytes() {
    let once = add(&signature(), &first(), &local_store()).unwrap();
    assert_eq!(once, add(&signature(), &first(), &local_store()).unwrap());
}

#[test]
fn reading_returns_the_store_and_its_specification() {
    let read = |xml: &[u8]| {
        Document::open(xml).unwrap().signatures()[0]
            .signature_policy_store()
            .cloned()
    };
    assert_eq!(read(&signature()), None);
    for store in [store(&policy_document()), local_store()] {
        let after = add(&signature(), &first(), &store).unwrap();
        assert_eq!(read(&after), Some(store));
    }
}

#[test]
fn reading_lists_the_store_as_an_unsigned_property() {
    let after = add(&signature(), &first(), &local_store()).unwrap();
    let document = Document::open(&after).unwrap();
    let property = document.signatures()[0]
        .properties()
        .iter()
        .find(|p| p.name() == "SignaturePolicyStore")
        .unwrap();
    assert!(!property.is_signed());
    assert_eq!(property.namespace(), Some(XADES_141));
}

#[test]
fn a_malformed_store_reads_as_none() {
    let after = text(add(&signature(), &first(), &local_store()).unwrap());
    for broken in [
        after.replace("SigPolDocLocalURI", "SigPolDocLocalUri"),
        after.replace("SPDocSpecification", "SPDocSpecificaton"),
    ] {
        let document = Document::open(broken.as_bytes()).unwrap();
        assert_eq!(document.signatures()[0].signature_policy_store(), None);
    }
}

#[test]
fn a_store_in_the_signed_properties_is_not_read() {
    let after = text(add(&signature(), &first(), &local_store()).unwrap());
    let from = after.find("<xades141:SignaturePolicyStore").unwrap();
    let to = after.find("</xades:UnsignedSignatureProperties>").unwrap();
    let store = &after[from..to];
    let moved = after.replace(store, "").replace(
        "</xades:SignedSignatureProperties>",
        &format!("{store}</xades:SignedSignatureProperties>"),
    );
    let document = Document::open(moved.as_bytes()).unwrap();
    assert_eq!(document.signatures()[0].signature_policy_store(), None);
}

#[test]
fn an_identifier_with_a_qualifier_reads_as_an_oid() {
    let after = text(add(&signature(), &first(), &store(&policy_document())).unwrap()).replace(
        &format!("<xades:Identifier>urn:oid:{POLICY_OID}"),
        &format!("<xades:Identifier Qualifier=\"OIDAsURI\">{POLICY_OID}"),
    );
    let document = Document::open(after.as_bytes()).unwrap();
    assert_eq!(
        document.signatures()[0].signature_policy_store(),
        Some(&store(&policy_document()))
    );
}

#[test]
fn the_store_goes_after_a_signature_time_stamp_and_before_the_next_one() {
    let stamped = common::read("xades/bt-age.xml");
    let with_store = text(add(&stamped, &first(), &store(b"unchecked under SHA-1")).unwrap());
    let stamp = with_store.find("</xades:SignatureTimeStamp>").unwrap();
    assert!(with_store[stamp..].starts_with("</xades:SignatureTimeStamp><xades141:Signature"));
    let age = common::read("xades/age-enveloped-open.xml");
    let document = Document::open(&age).unwrap();
    let request = document
        .signature_time_stamp_request(
            &first(),
            Canonicalization::Exclusive,
            DigestAlgorithm::Sha256,
            None,
            &mut FixedRng(0x91),
        )
        .unwrap();
    let before_stamp = add(&age, &first(), &store(b"x")).unwrap();
    let both = text(
        Document::open(&before_stamp)
            .unwrap()
            .add_signature_time_stamp(
                &first(),
                Canonicalization::Exclusive,
                &token("bt-xades-age", &request),
            )
            .unwrap(),
    );
    assert!(both.contains("</xades141:SignaturePolicyStore><xades:SignatureTimeStamp Id="));
}

#[test]
fn a_document_that_is_not_the_one_the_policy_hashes_is_refused() {
    assert_eq!(
        add(&signature(), &first(), &store(b"another document")).unwrap_err(),
        Error::PolicyDocumentMismatch
    );
}

#[test]
fn what_cannot_be_checked_is_added_unchecked() {
    let sha1 = common::read("xades/enveloping-policy-age.xml");
    assert!(add(&sha1, &first(), &store(b"anything")).is_ok());
    let machine_readable = b"<?xml version=\"1.0\"?><SignaturePolicy \
        xmlns=\"http://uri.etsi.org/19172/v1.1.1#\"/>";
    assert!(add(&signature(), &first(), &store(machine_readable)).is_ok());
    assert!(add(&signature(), &first(), &local_store()).is_ok());
}

#[test]
fn a_signature_without_an_explicit_policy_is_refused() {
    let plain = common::read("xades/enveloping-rsa-sha256.xml");
    assert_eq!(
        add(&plain, &first(), &local_store()).unwrap_err(),
        Error::UnknownPolicyHash
    );
}

#[test]
fn a_zero_policy_hash_is_refused() {
    let zero = ExplicitPolicy::new(
        POLICY_OID.parse::<rades::ObjectIdentifier>().unwrap(),
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        vec![0; 32],
    );
    assert_eq!(
        add(&signed(&options(zero)), &first(), &local_store()).unwrap_err(),
        Error::UnknownPolicyHash
    );
}

#[test]
fn a_signature_with_a_store_is_refused() {
    let once = add(&signature(), &first(), &local_store()).unwrap();
    assert_eq!(
        add(&once, &first(), &local_store()).unwrap_err(),
        Error::SignaturePolicyStorePresent
    );
}

#[test]
fn a_signature_that_is_not_there_is_refused() {
    assert_eq!(
        add(&signature(), &SignerPath::signer(1), &local_store()).unwrap_err(),
        Error::SignerNotFound {
            signer: 1,
            signers: 1
        }
    );
}

#[test]
fn a_signature_with_an_archive_time_stamp_is_refused() {
    let xml = text(signature()).replace(
        "</xades:SignedProperties>",
        "</xades:SignedProperties><xades:UnsignedProperties><xades:UnsignedSignatureProperties>\
         <xades141:ArchiveTimeStamp xmlns:xades141=\"http://uri.etsi.org/01903/v1.4.1#\">\
         </xades141:ArchiveTimeStamp></xades:UnsignedSignatureProperties>\
         </xades:UnsignedProperties>",
    );
    assert_eq!(
        add(xml.as_bytes(), &first(), &local_store()).unwrap_err(),
        Error::ArchiveTimeStamp
    );
}

#[test]
fn an_empty_element_tag_where_the_store_goes_is_refused() {
    let xml = text(signature()).replace(
        "</xades:SignedProperties>",
        "</xades:SignedProperties><xades:UnsignedProperties/>",
    );
    assert_eq!(
        add(xml.as_bytes(), &first(), &local_store()).unwrap_err(),
        Error::EmptyElement {
            element: "xades:UnsignedProperties".to_owned()
        }
    );
}

fn enveloped(options: &Options) -> Vec<u8> {
    let pending = Document::open(&common::read("xades/document.xml"))
        .unwrap()
        .sign_enveloped(
            EnvelopedForm::Open,
            "text/xml",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(0),
            options,
        )
        .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn co_signed(form: EnvelopedForm) -> Vec<u8> {
    let pending = Document::open(&enveloped(&options(policy_over(&policy_document()))))
        .unwrap()
        .co_sign_enveloped(
            form,
            "text/xml",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(3600),
            &options(policy_over(&policy_document())),
        )
        .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

#[test]
fn a_co_signature_gets_its_own_store_and_the_first_signature_keeps_its_bytes() {
    let before = co_signed(EnvelopedForm::Open);
    let after = text(add(&before, &SignerPath::signer(1), &local_store()).unwrap());
    let document = Document::open(after.as_bytes()).unwrap();
    assert_eq!(document.signatures()[0].signature_policy_store(), None);
    assert_eq!(
        document.signatures()[1].signature_policy_store(),
        Some(&local_store())
    );
    let first_end = after.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
    assert_eq!(after[..first_end], text(before)[..first_end]);
}

#[test]
fn a_store_that_a_later_signature_covers_is_refused() {
    let both = co_signed(EnvelopedForm::Alone);
    assert!(matches!(
        add(&both, &first(), &local_store()).unwrap_err(),
        Error::EarlierSignatureBroken { signature: 2, .. }
    ));
    assert!(add(&both, &SignerPath::signer(1), &local_store()).is_ok());
}

#[test]
fn a_countersignature_gets_the_store_in_its_own_properties() {
    let base = signature();
    let pending = Document::open(&base)
        .unwrap()
        .countersign(
            &[first()],
            CountersignatureForm::Enveloped,
            &common::certificate("signer-ecdsa"),
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            time(10_800),
            &options(policy_over(&policy_document())),
        )
        .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    let countersigned = pending.complete(&[value]).unwrap();
    let path = first().countersignature(0);
    let after = add(&countersigned, &path, &local_store()).unwrap();
    let document = Document::open(&after).unwrap();
    let outer = &document.signatures()[0];
    assert_eq!(outer.signature_policy_store(), None);
    assert_eq!(
        outer.countersignatures()[0].signature_policy_store(),
        Some(&local_store())
    );
}
