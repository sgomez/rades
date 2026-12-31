//! What `xades::Document::validate` finds of each signature of a document: its references, its
//! value and its certificate.

use crate::common;

use std::time::Duration;

use base64ct::{Base64, Encoding as _};
use rades::validation::{
    Context, FindingKind, HashFunction, JudgedAt, Material, ReadAlgorithm, SignatureReport,
    SignedObject,
};
use rades::xades::{self, Document, EnvelopedForm, Options, PendingSignature};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

const TIME: u64 = 1_792_584_000;
/// 2026-10-21T12:00:00Z, the signing time of every signature.
pub(crate) const NOW: Duration = Duration::from_secs(TIME);
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ECDSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const RSA_SHA256_URI: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SHA256_URI: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const DOCUMENT: &[u8] = b"<doc xmlns=\"urn:example\"><a Id=\"a1\">Hello</a><b>World</b></doc>";

pub(crate) fn time() -> SigningTime {
    SigningTime::from_unix_seconds(TIME).unwrap()
}

fn complete(pending: PendingSignature, signer: &str) -> String {
    let data = &pending.data_to_sign()[0];
    let value = match data.algorithm() {
        SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1(signer, data),
        SignatureAlgorithm::RsaPss(_) => common::sign_rsa_pss(signer, data),
        _ => common::sign_ecdsa(signer, data),
    };
    String::from_utf8(pending.complete(&[value]).unwrap()).unwrap()
}

fn enveloping_with(signer: &str, algorithm: SignatureAlgorithm, options: &Options) -> String {
    let certificate = common::certificate(signer);
    let pending =
        xades::sign_enveloping(b"Hello", "text/plain", &certificate, algorithm, time(), options);
    complete(pending.unwrap(), signer)
}

fn enveloping() -> String {
    enveloping_with("signer-rsa", RSA_SHA256, &Options::default())
}

fn enveloped(form: EnvelopedForm) -> String {
    let certificate = common::certificate("signer-rsa");
    let pending = Document::open(DOCUMENT).unwrap().sign_enveloped(
        form,
        "text/xml",
        &certificate,
        RSA_SHA256,
        time(),
        &Options::default(),
    );
    complete(pending.unwrap(), "signer-rsa")
}

fn internally_detached() -> String {
    let certificate = common::certificate("signer-rsa");
    let pending = Document::open(DOCUMENT).unwrap().sign_internally_detached(
        "a1",
        "text/xml",
        &certificate,
        RSA_SHA256,
        time(),
        &Options::default(),
    );
    complete(pending.unwrap(), "signer-rsa")
}

fn reports(xml: &str) -> Vec<SignatureReport> {
    let report = Document::open(xml.as_bytes()).unwrap().validate(&Context::new(NOW));
    report.signatures().to_vec()
}

/// The findings of a signature, but the chain that is never found.
pub(crate) fn kinds(report: &SignatureReport) -> Vec<FindingKind> {
    let (chain, others): (Vec<_>, Vec<_>) = report
        .findings()
        .iter()
        .map(|finding| finding.kind().clone())
        .partition(|kind| *kind == FindingKind::NoCertificateChainFound);
    assert_eq!(chain.len(), 1, "one missing chain expected");
    others
}

fn findings(xml: &str) -> Vec<FindingKind> {
    let reports = reports(xml);
    let [report] = &reports[..] else {
        panic!("one signature expected")
    };
    kinds(report)
}

pub(crate) fn reference(uri: &str) -> SignedObject {
    SignedObject::Reference {
        uri: uri.to_owned(),
    }
}

pub(crate) fn altered(uri: &str) -> FindingKind {
    let object = reference(uri);
    FindingKind::HashFailure { object }
}

fn unsupported(material: Material, algorithm: &str) -> FindingKind {
    FindingKind::UnsupportedAlgorithm {
        material,
        algorithm: algorithm.to_owned(),
    }
}

/// `text` with its one `from` changed to `to`.
pub(crate) fn change(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "{from}");
    text.replace(from, to)
}

/// The text between `start` and the next `end`, both left out.
pub(crate) fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let (_, rest) = text.split_once(start).unwrap();
    rest.split_once(end).unwrap().0
}

fn value(xml: &str) -> &str {
    between(between(xml, "<ds:SignatureValue", "/ds:SignatureValue>"), ">", "<")
}

fn with_value(xml: &str, new: &str) -> String {
    change(xml, value(xml), new)
}

fn uris(xml: &str) -> Vec<String> {
    let document = Document::open(xml.as_bytes()).unwrap();
    let references = document.signatures()[0].references();
    references.iter().map(|r| r.uri().unwrap().to_owned()).collect()
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    Base64::encode_string(&sha2::Sha256::digest(bytes))
}

fn method(name: &str, uri: &str) -> String {
    format!("<ds:{name} Algorithm=\"{uri}\"></ds:{name}>")
}

/// A plain XMLDSig signature of `signer-rsa` over `references`, whose `ds:SignedInfo` is written
/// in its exclusive canonical form.
fn xmldsig(canonicalization: &str, algorithm: &str, references: &str) -> String {
    let info = format!(
        "{}{}{references}</ds:SignedInfo>",
        method("CanonicalizationMethod", canonicalization),
        method("SignatureMethod", algorithm),
    );
    let canonical = format!("<ds:SignedInfo xmlns:ds=\"{DSIG}\">{info}");
    let value = Base64::encode_string(&common::sign_rsa_sha256(canonical.as_bytes()));
    let certificate = Base64::encode_string(&common::certificate_der("signer-rsa"));
    format!(
        "<doc><a Id=\"a1\">Hello</a><ds:Signature xmlns:ds=\"{DSIG}\"><ds:SignedInfo>{info}\
         <ds:SignatureValue>{value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>\
         <ds:X509Certificate>{certificate}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>\
         </ds:Signature></doc>"
    )
}

fn xmldsig_reference(uri: &str, digest_method: &str, digest: &str) -> String {
    format!(
        "<ds:Reference URI=\"{uri}\">{}<ds:DigestValue>{digest}</ds:DigestValue></ds:Reference>",
        method("DigestMethod", digest_method)
    )
}

/// What a signature with no qualifying properties lacks.
fn plain() -> [FindingKind; 2] {
    [
        FindingKind::NoSigningCertificateReference,
        FindingKind::NoClaimedSigningTime,
    ]
}

/// The findings of a plain XMLDSig signature besides those every one has.
pub(crate) fn plain_findings(xml: &str) -> Vec<FindingKind> {
    let mut found = findings(xml);
    for lacked in plain() {
        let at = found.iter().position(|kind| *kind == lacked).unwrap();
        found.remove(at);
    }
    found
}

#[test]
fn a_correct_signature_of_every_algorithm_only_lacks_its_chain() {
    use DigestAlgorithm::{Sha3_256, Sha3_384, Sha3_512, Sha256, Sha384, Sha512};
    use SignatureAlgorithm::{Ecdsa, RsaPkcs1v15, RsaPss};
    for (signer, algorithm) in [
        ("signer-rsa", RsaPkcs1v15(Sha256)),
        ("signer-rsa", RsaPkcs1v15(Sha384)),
        ("signer-rsa", RsaPkcs1v15(Sha512)),
        ("signer-rsa", RsaPss(Sha256)),
        ("signer-rsa", RsaPss(Sha384)),
        ("signer-rsa", RsaPss(Sha512)),
        ("signer-rsa", RsaPss(Sha3_256)),
        ("signer-rsa", RsaPss(Sha3_384)),
        ("signer-rsa", RsaPss(Sha3_512)),
        ("signer-ecdsa", Ecdsa(Sha256)),
        ("signer-ecdsa", Ecdsa(Sha3_256)),
        ("signer-ecdsa-p384", Ecdsa(Sha384)),
        ("signer-ecdsa-p384", Ecdsa(Sha3_384)),
        ("signer-ecdsa-p521", Ecdsa(Sha512)),
        ("signer-ecdsa-p521", Ecdsa(Sha3_512)),
    ] {
        let xml = enveloping_with(signer, algorithm, &Options::default());
        let reports = reports(&xml);
        let [finding] = reports[0].findings() else {
            panic!("{signer}, {algorithm}: {:?}", reports[0].findings())
        };
        assert_eq!(finding.kind(), &FindingKind::NoCertificateChainFound);
        assert_eq!(finding.judged_at(), JudgedAt::Now(NOW));

        let mut other = Base64::decode_vec(value(&xml)).unwrap();
        other[20] ^= 1;
        let other = with_value(&xml, &Base64::encode_string(&other));
        assert_eq!(findings(&other), [FindingKind::SigCryptoFailure], "{algorithm}");
    }
}

#[test]
fn a_sha1_signature_is_verified_and_weak() {
    let sha1 = DigestAlgorithm::Sha1;
    let options = Options::default().legacy_digests([sha1]);
    for (signer, algorithm) in [
        ("signer-rsa", SignatureAlgorithm::RsaPkcs1v15(sha1)),
        ("signer-rsa", SignatureAlgorithm::RsaPss(sha1)),
        ("signer-ecdsa", SignatureAlgorithm::Ecdsa(sha1)),
    ] {
        let found = findings(&enveloping_with(signer, algorithm, &options));
        let weak: Vec<_> = found
            .iter()
            .map(|kind| match kind {
                FindingKind::WeakAlgorithm { material, .. } => *material,
                other => panic!("{algorithm}: {other:?}"),
            })
            .collect();
        // One for each of the two references.
        let digests = [Material::MessageDigest; 2];
        assert_eq!(weak[0], Material::SignatureValue, "{algorithm}");
        assert!(weak[1..].starts_with(&digests), "{algorithm}: {weak:?}");
    }
}

#[test]
fn altered_content_is_a_hash_failure_of_its_reference_in_every_packaging() {
    let hello = Base64::encode_string(b"Hello");
    let jello = Base64::encode_string(b"Jello");
    for (xml, from, to) in [
        (enveloped(EnvelopedForm::Alone), "World", "Wor1d"),
        (enveloped(EnvelopedForm::Open), "World", "Wor1d"),
        (enveloping(), &hello[..], &jello[..]),
        (internally_detached(), ">Hello<", ">Jello<"),
    ] {
        assert_eq!(findings(&xml), [], "{xml}");
        let content = &uris(&xml)[0];
        assert_eq!(findings(&change(&xml, from, to)), [altered(content)]);
    }
}

#[test]
fn what_an_internally_detached_signature_does_not_cover_may_change() {
    assert_eq!(findings(&change(&internally_detached(), "World", "Wor1d")), []);
}

#[test]
fn altered_signed_properties_are_a_hash_failure_of_their_reference() {
    for xml in [enveloped(EnvelopedForm::Open), enveloping(), internally_detached()] {
        let properties = &uris(&xml)[1];
        let other = change(&xml, "2026-10-21T12:00:00Z", "2026-10-21T12:00:01Z");
        assert_eq!(findings(&other), [altered(properties)]);
    }
}

#[test]
fn a_value_that_is_not_base64_or_is_missing_is_a_failure_of_the_value() {
    let xml = enveloping();
    let id = between(&xml, "<ds:SignatureValue Id=\"", "\"");
    let element = format!("<ds:SignatureValue Id=\"{id}\">{}</ds:SignatureValue>", value(&xml));
    for other in [
        with_value(&xml, "not base64"),
        with_value(&xml, ""),
        change(&xml, &element, ""),
    ] {
        assert_eq!(findings(&other), [FindingKind::SigCryptoFailure]);
    }
}

#[test]
fn an_ecdsa_value_has_the_width_of_the_curve() {
    let xml = enveloping_with("signer-ecdsa", ECDSA_SHA256, &Options::default());
    let raw = Base64::decode_vec(value(&xml)).unwrap();
    let padded = [&[0][..], &raw[..32], &[0], &raw[32..]].concat();
    let padded = with_value(&xml, &Base64::encode_string(&padded));
    assert_eq!(findings(&padded), [FindingKind::SigCryptoFailure]);
}

#[test]
fn the_signer_is_the_certificate_the_signed_digest_names_whatever_the_order() {
    let other = Base64::encode_string(&common::certificate_der("signer-ecdsa"));
    let first = format!(
        "<ds:X509Data><ds:X509Certificate>{other}</ds:X509Certificate></ds:X509Data><ds:X509Data>"
    );
    let xml = change(&enveloping(), "<ds:X509Data>", &first);
    let reports = reports(&xml);
    assert_eq!(kinds(&reports[0]), []);
    let signer = common::certificate("signer-rsa");
    assert_eq!(reports[0].summary().signing_certificate(), Some(&signer));
}

#[test]
fn a_replaced_certificate_is_not_the_signers() {
    let xml = enveloping();
    let own = Base64::encode_string(&common::certificate_der("signer-rsa"));
    let other = Base64::encode_string(&common::certificate_der("signer-ecdsa"));
    assert_eq!(
        findings(&change(&xml, &own, &other)),
        [
            FindingKind::NoSigningCertificateFound,
            FindingKind::SigCryptoFailure
        ]
    );
    let none = change(&xml, &own, "");
    assert_eq!(findings(&none), [FindingKind::NoSigningCertificateFound]);
    assert_eq!(reports(&none)[0].summary().signing_certificate(), None);
}

#[test]
fn a_signature_outside_the_validity_of_its_certificate_has_findings_about_time() {
    let now = Duration::from_secs(1);
    let xml = enveloping();
    let report = Document::open(xml.as_bytes()).unwrap().validate(&Context::new(now));
    assert_eq!(kinds(&report.signatures()[0]), [FindingKind::OutsideCertificateValidity]);
}

#[test]
fn altering_one_co_signature_leaves_the_other_without_findings() {
    let first = enveloped(EnvelopedForm::Open);
    let certificate = common::certificate("signer-ecdsa");
    let pending = Document::open(first.as_bytes()).unwrap().co_sign_enveloped(
        EnvelopedForm::Open,
        "text/xml",
        &certificate,
        ECDSA_SHA256,
        SigningTime::from_unix_seconds(TIME + 60).unwrap(),
        &Options::default(),
    );
    let both = complete(pending.unwrap(), "signer-ecdsa");
    let clean = |xml: &str| -> Vec<bool> {
        reports(xml).iter().map(|report| kinds(report).is_empty()).collect()
    };
    assert_eq!(clean(&both), [true, true]);
    for (time, expected) in [
        ("2026-10-21T12:00:00Z", [false, true]),
        ("2026-10-21T12:01:00Z", [true, false]),
    ] {
        assert_eq!(clean(&change(&both, time, "2026-10-21T12:00:30Z")), expected);
    }
    assert_eq!(clean(&change(&both, "World", "Wor1d")), [false, false]);
}

#[test]
fn a_plain_xmldsig_signature_is_validated_and_lacks_what_xades_adds() {
    let digest = sha256(b"<a Id=\"a1\">Hello</a>");
    let xml = xmldsig(
        EXCLUSIVE,
        RSA_SHA256_URI,
        &xmldsig_reference("#a1", SHA256_URI, &digest),
    );
    assert_eq!(findings(&xml), plain());
    let summary = Document::open(xml.as_bytes()).unwrap().signatures()[0].summary();
    let signer = common::certificate("signer-rsa");
    assert_eq!(summary.signing_certificate(), Some(&signer));
    assert_eq!(summary.claimed_signing_time(), None);
    let other = change(&xml, ">Hello<", ">Jello<");
    assert_eq!(plain_findings(&other), [altered("#a1")]);
}

#[test]
fn a_digest_that_is_not_base64_differs() {
    let xml = xmldsig(
        EXCLUSIVE,
        RSA_SHA256_URI,
        &xmldsig_reference("#a1", SHA256_URI, "not base64"),
    );
    assert_eq!(plain_findings(&xml), [altered("#a1")]);
}

#[test]
fn a_reference_that_reaches_nothing_is_not_found() {
    let digest = sha256(b"Hello");
    let named = xmldsig_reference("#missing", SHA256_URI, &digest);
    let unnamed = named.replace(" URI=\"#missing\"", "");
    let xml = xmldsig(EXCLUSIVE, RSA_SHA256_URI, &format!("{named}{unnamed}"));
    let missing = |object| FindingKind::SignedDataNotFound { object };
    assert_eq!(
        plain_findings(&xml),
        [missing(reference("#missing")), missing(SignedObject::Content)]
    );
}

#[test]
fn an_algorithm_rades_does_not_compute_is_named_and_never_a_failure() {
    let unknown = "urn:example:unknown";
    let digest = sha256(b"<a Id=\"a1\">Hello</a>");
    let known = xmldsig_reference("#a1", SHA256_URI, &digest);
    for (xml, material) in [
        (xmldsig(unknown, RSA_SHA256_URI, &known), Material::SignatureValue),
        (xmldsig(EXCLUSIVE, unknown, &known), Material::SignatureValue),
        (
            xmldsig(EXCLUSIVE, RSA_SHA256_URI, &xmldsig_reference("#a1", unknown, &digest)),
            Material::MessageDigest,
        ),
    ] {
        assert_eq!(plain_findings(&xml), [unsupported(material, unknown)]);
    }
    let xml = enveloping();
    let properties = &uris(&xml)[1];
    let method = format!("<xades:CertDigest>{}", method("DigestMethod", SHA256_URI));
    let other = change(&xml, &method, &method.replace(SHA256_URI, unknown));
    let material = Material::SigningCertificateReference;
    assert_eq!(
        findings(&other),
        [altered(properties), unsupported(material, unknown)]
    );
}

#[test]
fn a_summary_gives_what_the_signature_says_without_verifying_it() {
    let xml = with_value(&enveloping(), "AAAA");
    let summary = Document::open(xml.as_bytes()).unwrap().signatures()[0].summary();
    let signer = common::certificate("signer-rsa");
    assert_eq!(summary.signing_certificate(), Some(&signer));
    assert_eq!(summary.claimed_signing_time(), Some(NOW));
    assert_eq!(
        summary.algorithm(),
        &ReadAlgorithm::RsaPkcs1v15 {
            digest: HashFunction::Sha256,
            key_size: Some(3072)
        }
    );
    assert_eq!(reports(&xml)[0].summary(), &summary);
}

#[test]
fn the_same_input_at_the_same_time_gives_the_same_report() {
    let xml = change(&enveloped(EnvelopedForm::Open), "World", "Wor1d");
    assert_eq!(reports(&xml), reports(&xml));
}
