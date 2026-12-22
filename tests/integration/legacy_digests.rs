//! A-14: a digest past its end date is created only from a legacy list.

use std::time::Duration;

use crate::common;

use common::pdf::one_page;
use common::{FixedRng, assert_golden, certificate};
use rades::asic::{Container, DataObject};
use rades::cades::{self, Content, SignerPath};
use rades::jades::{self, Payload, Serialization};
use rades::pades::Document;
use rades::time_stamp::TimeStampRequest;
use rades::validation::{Context, FindingKind, HashFunction, Material, SubIndication};
use rades::xades::{self, CountersignatureForm};
use rades::{
    DataToSign, DigestAlgorithm, Error, Pending, SignatureAlgorithm, SignatureValue, SigningTime,
    pades,
};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const TIME: u64 = 1_792_584_000;
const SHA1: DigestAlgorithm = DigestAlgorithm::Sha1;
const RSA_SHA1: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(SHA1);
const PSS_SHA1: SignatureAlgorithm = SignatureAlgorithm::RsaPss(SHA1);
const ECDSA_SHA1: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(SHA1);
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const REFUSED: Error = Error::LegacyDigestAlgorithm { algorithm: SHA1 };

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(TIME).unwrap()
}

fn complete<P: Pending>(signer: &str, pending: P) -> P::Output {
    let values: Vec<SignatureValue> = pending
        .data_to_sign()
        .iter()
        .map(|data: &DataToSign| match data.algorithm() {
            SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1(signer, data),
            SignatureAlgorithm::RsaPss(_) => common::sign_rsa_pss(signer, data),
            _ => SignatureValue::new(common::sign_ecdsa_prehash(signer, &data.digest().unwrap())),
        })
        .collect();
    pending.complete(&values).unwrap()
}

fn legacy() -> cades::Options {
    cades::Options::default().legacy_digests([SHA1])
}

fn cades_sign(
    content: Content<'_>,
    algorithm: SignatureAlgorithm,
    options: &cades::Options,
) -> Result<cades::PendingSignature, Error> {
    let signer = match algorithm {
        SignatureAlgorithm::Ecdsa(_) => "signer-ecdsa",
        _ => "signer-rsa",
    };
    cades::sign(content, &certificate(signer), algorithm, time(), options)
}

fn detached_cades() -> Vec<u8> {
    let content = common::read("cades/content.txt");
    let pending = cades_sign(Content::Detached(&content), RSA_SHA1, &legacy());
    complete("signer-rsa", pending.unwrap())
}

#[test]
fn cades_refuses_sha1_without_the_legacy_list() {
    let content = Content::Detached(b"hello");
    for algorithm in [RSA_SHA1, PSS_SHA1, ECDSA_SHA1] {
        let refused = cades_sign(content, algorithm, &cades::Options::default());
        assert_eq!(refused.unwrap_err(), REFUSED, "{algorithm}");
    }
    let signer = certificate("signer-rsa");
    let bare = cades::sign_bare(content, &signer, RSA_SHA1, time(), &cades::Certificates::default());
    assert_eq!(bare.unwrap_err(), REFUSED);

    let signature = complete(
        "signer-rsa",
        cades_sign(Content::Attached(b"hello"), RSA_SHA256, &cades::Options::default()).unwrap(),
    );
    let options = cades::Options::default();
    let second = cades::co_sign(&signature, None, &signer, RSA_SHA1, time(), &options);
    assert_eq!(second.unwrap_err(), REFUSED);
    let targets = [SignerPath::signer(0)];
    let nested =
        cades::countersign(&signature, &targets, &signer, RSA_SHA1, time(), &options);
    assert_eq!(nested.unwrap_err(), REFUSED);
}

#[test]
fn a_sha1_cades_from_the_legacy_list_is_weak_and_nothing_else() {
    let content = common::read("cades/content.txt");
    for (signer, algorithm) in [
        ("signer-rsa", RSA_SHA1),
        ("signer-rsa", PSS_SHA1),
        ("signer-ecdsa", ECDSA_SHA1),
    ] {
        let pending = cades_sign(Content::Detached(&content), algorithm, &legacy());
        let signed = complete(signer, pending.unwrap());
        let at_signing = Context::new(Duration::from_secs(TIME)).detached_content(&content);
        let report = cades::decode(&signed).unwrap().validate(&at_signing);
        let kinds: Vec<_> = report.signatures()[0]
            .findings()
            .iter()
            .map(|finding| finding.kind().clone())
            .filter(|kind| *kind != FindingKind::NoCertificateChainFound)
            .collect();
        let weak = |material| FindingKind::WeakAlgorithm {
            material,
            algorithm: HashFunction::Sha1.to_string(),
            key_size: None,
            // 2012-07-31T00:00:00Z.
            end_date: Some(Duration::from_secs(1_343_692_800)),
        };
        assert_eq!(
            kinds,
            [weak(Material::SignatureValue), weak(Material::MessageDigest)],
            "{algorithm}"
        );
        assert_eq!(
            kinds[0].sub_indication(),
            Some(SubIndication::CryptoConstraintsFailureNoPoe)
        );
    }
}

#[test]
fn a_co_signature_and_a_countersignature_take_sha1_from_the_legacy_list() {
    let signature = detached_cades();
    let content = common::read("cades/content.txt");
    let signer = certificate("signer-rsa");
    let co_signed = cades::co_sign(
        &signature,
        Some(Content::Detached(&content)),
        &signer,
        RSA_SHA1,
        time(),
        &legacy(),
    );
    let co_signed = complete("signer-rsa", co_signed.unwrap());
    assert_eq!(cades::decode(&co_signed).unwrap().signers().len(), 2);
    let targets = [SignerPath::signer(0)];
    let countersigned =
        cades::countersign(&signature, &targets, &signer, RSA_SHA1, time(), &legacy());
    let countersigned = complete("signer-rsa", countersigned.unwrap());
    let decoded = cades::decode(&countersigned).unwrap();
    assert_eq!(decoded.signers()[0].countersignatures().len(), 1);
}

#[test]
fn a_co_signature_over_other_content_than_a_sha1_signer_is_refused() {
    let co_signed = cades::co_sign(
        &detached_cades(),
        Some(Content::Detached(b"other")),
        &certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        &cades::Options::default(),
    );
    assert_eq!(co_signed.unwrap_err(), Error::ContentMismatch);
}

fn blank() -> Vec<u8> {
    one_page("", &[]).build()
}

fn pades_sign(options: &pades::Options) -> Result<pades::PendingSignature, Error> {
    let pdf = blank();
    let document = Document::open(&pdf).unwrap();
    document.sign(
        &certificate("signer-rsa"),
        RSA_SHA1,
        time(),
        options,
        &mut FixedRng(1),
    )
}

fn legacy_pdf() -> Vec<u8> {
    let options = pades::Options::default().legacy_digests([SHA1]);
    complete("signer-rsa", pades_sign(&options).unwrap())
}

#[test]
fn pades_takes_sha1_only_from_the_legacy_list() {
    let refused = pades_sign(&pades::Options::default());
    assert_eq!(refused.unwrap_err(), REFUSED);
    let signed = legacy_pdf();
    let document = Document::open(&signed).unwrap();
    let field = &document.signature_fields()[0];
    let signature = field.signature().unwrap();
    let [first, second] = signature.byte_range().unwrap() else {
        panic!("two ranges expected");
    };
    let covered = [&signed[first.clone()], &signed[second.clone()]].concat();
    let context = Context::new(Duration::from_secs(TIME)).detached_content(&covered);
    let (_, _, rest) = common::split(signature.contents());
    let cms = &signature.contents()[..signature.contents().len() - rest.len()];
    let report = cades::decode(cms).unwrap().validate(&context);
    let findings = report.signatures()[0].findings();
    assert!(findings.iter().any(|finding| matches!(
        finding.kind(),
        FindingKind::WeakAlgorithm { algorithm, .. } if algorithm == "SHA-1"
    )));
}

fn xades_sign(
    signer: &str,
    algorithm: SignatureAlgorithm,
    options: &xades::Options,
) -> Result<xades::PendingSignature, Error> {
    xades::sign_enveloping(
        b"hello",
        "text/plain",
        &certificate(signer),
        algorithm,
        time(),
        options,
    )
}

fn legacy_xml() -> Vec<u8> {
    let options = xades::Options::default().legacy_digests([SHA1]);
    let pending = xades_sign("signer-rsa", RSA_SHA1, &options);
    complete("signer-rsa", pending.unwrap())
}

#[test]
fn xades_takes_sha1_only_from_the_legacy_list() {
    let legacy = xades::Options::default().legacy_digests([SHA1]);
    for (signer, algorithm, method) in [
        ("signer-rsa", RSA_SHA1, "2000/09/xmldsig#rsa-sha1"),
        ("signer-rsa", PSS_SHA1, "2007/05/xmldsig-more#sha1-rsa-MGF1"),
        (
            "signer-ecdsa",
            ECDSA_SHA1,
            "2001/04/xmldsig-more#ecdsa-sha1",
        ),
    ] {
        let refused = xades_sign(signer, algorithm, &xades::Options::default());
        assert_eq!(refused.unwrap_err(), REFUSED, "{algorithm}");
        let signed = complete(signer, xades_sign(signer, algorithm, &legacy).unwrap());
        let signed = String::from_utf8(signed).unwrap();
        assert!(signed.contains(method), "{algorithm}");
        assert!(signed.contains("http://www.w3.org/2000/09/xmldsig#sha1"));
    }

    let document = xades::Document::open(&legacy_xml()).unwrap();
    let targets = [SignerPath::signer(0)];
    let countersign = |options: &xades::Options| {
        document.countersign(
            &targets,
            CountersignatureForm::Enveloped,
            &certificate("signer-rsa"),
            RSA_SHA1,
            time(),
            options,
        )
    };
    let refused = countersign(&xades::Options::default());
    assert_eq!(refused.unwrap_err(), REFUSED);
    assert!(countersign(&legacy).is_ok());
}

#[test]
fn the_age_recipe_takes_sha1_only_from_the_legacy_list() {
    let document = xades::Document::open(b"<a><b Id=\"t\">x</b></a>").unwrap();
    let sign = |options: &xades::AgeOptions| {
        document.sign_age(
            xades::AgePackaging::Enveloped(xades::EnvelopedForm::Open),
            "text/xml",
            &certificate("signer-rsa"),
            RSA_SHA1,
            time(),
            options,
        )
    };
    let refused = sign(&xades::AgeOptions::default());
    assert_eq!(refused.unwrap_err(), REFUSED);
    assert!(sign(&xades::AgeOptions::default().legacy_digests([SHA1])).is_ok());
}

fn container() -> Container {
    let data = DataObject::new("hello.txt", "text/plain", b"hello".to_vec());
    Container::new_s(data).unwrap()
}

#[test]
fn asic_takes_sha1_only_from_the_legacy_list() {
    let signer = certificate("signer-rsa");
    let with_cades = |options: &cades::Options| {
        container().sign_cades(&signer, RSA_SHA1, time(), options)
    };
    assert_eq!(with_cades(&cades::Options::default()).unwrap_err(), REFUSED);
    assert!(with_cades(&legacy()).is_ok());
    let sign_xades = |options: &xades::Options| {
        container().sign_xades(&["hello.txt"], &signer, RSA_SHA1, time(), options)
    };
    assert_eq!(sign_xades(&xades::Options::default()).unwrap_err(), REFUSED);
    assert!(sign_xades(&xades::Options::default().legacy_digests([SHA1])).is_ok());
}

#[test]
fn jades_refuses_sha1_whatever_the_list_holds() {
    let signer = certificate("signer-rsa");
    let listed = jades::Options::default().legacy_digests([SHA1]);
    for options in [jades::Options::default(), listed.clone()] {
        let refused = jades::sign(
            Payload::Attached(b"hello"),
            Serialization::Compact,
            &signer,
            RSA_SHA1,
            time(),
            &options,
        );
        assert_eq!(
            refused.unwrap_err(),
            Error::NoJwsAlgorithm {
                algorithm: RSA_SHA1
            }
        );
    }
    let digest_of_certificate = jades::sign(
        Payload::Attached(b"hello"),
        Serialization::Compact,
        &signer,
        RSA_SHA256,
        time(),
        &listed.clone().x5t_o(SHA1),
    );
    assert_eq!(
        digest_of_certificate.unwrap_err(),
        Error::JwsCertificateDigestIsSha1
    );
    let request = jades::content_time_stamp_request(
        Payload::Attached(b"hello"),
        &listed,
        SHA1,
        None,
        &mut FixedRng(1),
    );
    assert_eq!(request.unwrap_err(), REFUSED);
}

#[test]
fn a_time_stamp_is_never_requested_over_sha1() {
    let request = TimeStampRequest::new(SHA1, &[0; 20], None, &mut FixedRng(1));
    assert_eq!(request.unwrap_err(), REFUSED);
}

/// The signatures the oracles judge; the manifests give their verdicts.
#[test]
fn the_legacy_signatures_match_their_golden_vectors() {
    assert_golden("cades/bb-legacy-rsa-sha1.p7m", &detached_cades());
    assert_golden("pades/bb-legacy-rsa-sha1.pdf", &legacy_pdf());
    assert_golden("xades/legacy-enveloping-rsa-sha1.xml", &legacy_xml());
    let options = legacy();
    let pending = container().sign_cades(&certificate("signer-rsa"), RSA_SHA1, time(), &options);
    let (asics, _) = complete("signer-rsa", pending.unwrap());
    assert_golden("asic/s-cades-legacy-rsa-sha1.asics", &asics);
}
