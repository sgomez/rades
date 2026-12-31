//! What a report asks the caller to fetch, for which certificate and from where.

use crate::cades_validate_chronology::time_stamped;
use crate::chain::sign;
use crate::common;

use std::sync::Arc;
use std::time::Duration;

use common::cms::tlv;
use common::crl::CrlBuilder;
use common::issue::{ISSUER, SUBJECT, UTF8, extension, issue_der, name, set_extensions};
use common::ocsp::{OcspBuilder, answers_ocsp, nocheck};
use common::token::Token;
use rades::ocsp::OcspResponse;
use rades::cades::Content;
use rades::validation::{
    Context, Indication, MissingMaterial, SubIndication, ValidationMaterial, ValidationReport,
};
use rades::{Certificate, Crl, DigestAlgorithm, SignatureAlgorithm, SigningTime, cades};

/// 2026-12-31T00:00:00Z.
pub(crate) const NOW: Duration = Duration::from_secs(1_798_675_200);
/// 2026-12-20T00:00:00Z, as a `GeneralizedTime` and as [`DECEMBER_20`].
const REVOKED: &str = "20261220000000Z";
const DECEMBER_20: Duration = Duration::from_secs(1_797_724_800);
const KEY_COMPROMISE: Option<u8> = Some(1);
const CERTIFICATE_HOLD: Option<u8> = Some(6);
const RESPONDER_KEY: &str = "signer-ecdsa";
const CA_ISSUERS: &[u8] = b"\x06\x08\x2b\x06\x01\x05\x05\x07\x30\x02";
const OCSP: &[u8] = b"\x06\x08\x2b\x06\x01\x05\x05\x07\x30\x01";

fn uri(url: &str) -> Vec<u8> {
    tlv(0x86, url.as_bytes())
}

/// An `authorityInfoAccess` with these URLs of `caIssuers` and of OCSP responders.
pub(crate) fn access(ca_issuers: &[&str], ocsp: &[&str]) -> Vec<u8> {
    let of = |method: &'static [u8]| move |url: &&str| tlv(0x30, &[method, &uri(url)].concat());
    let all = ca_issuers.iter().map(of(CA_ISSUERS)).chain(ocsp.iter().map(of(OCSP)));
    extension("1.3.6.1.5.5.7.1.1", false, &tlv(0x30, &all.collect::<Vec<_>>().concat()))
}

/// A `cRLDistributionPoints` with one point for each of `urls`.
pub(crate) fn points(urls: &[&str]) -> Vec<u8> {
    let point = |url: &&str| tlv(0x30, &tlv(0xa0, &tlv(0xa0, &uri(url))));
    let points: Vec<_> = urls.iter().map(point).collect();
    extension("2.5.29.31", false, &tlv(0x30, &points.concat()))
}

pub(crate) fn with(name: &str, issuer: &str, extensions: &[Vec<u8>]) -> Certificate {
    read(&issue_der(name, issuer, |tbs| set_extensions(tbs, extensions)))
}

fn read(der: &[u8]) -> Certificate {
    Certificate::from_der(der).unwrap()
}

fn signer() -> Certificate {
    common::certificate("signer-rsa")
}

fn ca() -> Certificate {
    common::certificate("intermediate")
}

/// What is asked for, without its URLs.
#[derive(Debug, Clone, PartialEq)]
enum Asked {
    Issuer(String),
    /// Of a certificate, with that of its issuer.
    Status(String, String),
}

fn label(certificate: &Certificate) -> String {
    let id = common::hex(&certificate.sha256()[..4]);
    format!("{} {id}", certificate.subject())
}

fn issuer(certificate: &Certificate) -> Asked {
    Asked::Issuer(label(certificate))
}

fn status(certificate: &Certificate, issuer: &Certificate) -> Asked {
    Asked::Status(label(certificate), label(issuer))
}

fn asked(missing: &[MissingMaterial]) -> Vec<Asked> {
    let what = missing.iter().map(|entry| match entry {
        MissingMaterial::Issuer { certificate, .. } => issuer(certificate),
        MissingMaterial::RevocationData { certificate, issuer, .. } => status(certificate, issuer),
        other => panic!("{other:?}"),
    });
    what.collect()
}

#[derive(Default)]
struct Given(ValidationMaterial);

impl Given {
    fn certificates(mut self, certificates: &[Certificate]) -> Self {
        for certificate in certificates {
            self.0.add_certificate(certificate.clone());
        }
        self
    }

    fn crls(mut self, crls: &[Crl]) -> Self {
        for crl in crls {
            self.0.add_crl(crl.clone());
        }
        self
    }

    fn responses(mut self, responses: &[OcspResponse]) -> Self {
        for response in responses {
            self.0.add_ocsp_response(response.clone());
        }
        self
    }

    /// The report of `signature`, with the root as the anchor.
    fn validate(&self, signature: &[u8]) -> ValidationReport {
        let anchors = [common::certificate("root")];
        let context = Context::new(NOW).trust_anchors(&anchors).material(&self.0);
        cades::decode(signature).unwrap().validate(&context)
    }

    /// What is asked for a signature of the test signer.
    fn asks(&self) -> Vec<Asked> {
        asked(&self.validate(&sign(&signer(), Vec::new())).missing())
    }
}

/// With the intermediate CA and the good CRL of the root.
fn under_ca() -> Given {
    Given::default().certificates(&[ca()]).crls(&[CrlBuilder::of("root").sign()])
}

fn of_signer() -> Asked {
    status(&signer(), &ca())
}

#[test]
fn the_issuer_is_asked_for_with_its_urls_as_written() {
    let urls = ["http://ca.test/ca.crt", "ldap://ca.test/cn=CA,o=rades%20test?cACertificate"];
    let certificate = with("signer-rsa", "intermediate", &[access(&urls, &["http://ocsp.test"])]);
    let report = Given::default().validate(&sign(&certificate, Vec::new()));
    let expected = MissingMaterial::Issuer {
        certificate: Arc::new(certificate),
        urls: urls.map(str::to_owned).to_vec(),
    };
    assert_eq!(report.missing(), [expected]);
}

#[test]
fn revocation_data_is_asked_for_with_its_urls_as_written() {
    let ocsp = ["http://ocsp.test/", "HTTP://Other.test"];
    let crls = ["ldap://ca.test/cn=CA?certificateRevocationList", "http://ca.test/ca.crl"];
    let extensions = [access(&["http://ca.test/ca.crt"], &ocsp), points(&crls)];
    let certificate = with("signer-rsa", "intermediate", &extensions);
    let report = under_ca().validate(&sign(&certificate, Vec::new()));
    let expected = MissingMaterial::RevocationData {
        certificate: Arc::new(certificate),
        issuer: Arc::new(ca()),
        ocsp_urls: ocsp.map(str::to_owned).to_vec(),
        crl_urls: crls.map(str::to_owned).to_vec(),
    };
    assert_eq!(report.missing(), [expected]);
}

#[test]
fn a_certificate_without_urls_or_with_unreadable_ones_is_asked_for_with_none() {
    let broken = [extension("1.3.6.1.5.5.7.1.1", false, b"\x05\x00"), extension("2.5.29.31", false, b"\x05\x00")];
    for certificate in [signer(), with("signer-rsa", "intermediate", &broken)] {
        let signature = sign(&certificate, Vec::new());
        let certificate = Arc::new(certificate);
        let issuer = MissingMaterial::Issuer { certificate: certificate.clone(), urls: Vec::new() };
        assert_eq!(Given::default().validate(&signature).missing(), [issuer]);
        let status = MissingMaterial::RevocationData {
            certificate,
            issuer: Arc::new(ca()),
            ocsp_urls: Vec::new(),
            crl_urls: Vec::new(),
        };
        assert_eq!(under_ca().validate(&signature).missing(), [status]);
    }
}

#[test]
fn revocation_data_is_asked_for_every_certificate_but_the_anchor_once_the_chain_reaches_it() {
    let given = Given::default();
    assert_eq!(given.asks(), [issuer(&signer())]);
    let given = given.certificates(&[ca()]);
    let of_ca = status(&ca(), &common::certificate("root"));
    assert_eq!(given.asks(), [of_signer(), of_ca]);
    let given = given.crls(&[CrlBuilder::of("root").sign()]);
    assert_eq!(given.asks(), [of_signer()]);
    let given = given.crls(&[CrlBuilder::of("intermediate").sign()]);
    assert_eq!(given.asks(), []);
}

#[test]
fn the_issuer_is_asked_for_at_each_end_that_is_not_its_own() {
    let named = |issuer: &str, subject: &str, key| {
        read(&issue_der("intermediate", key, |tbs| {
            tbs[ISSUER] = name(UTF8, "rades test", issuer);
            tbs[SUBJECT] = name(UTF8, "rades test", subject);
        }))
    };
    let certificate = read(&issue_der("signer-rsa", "intermediate", |tbs| {
        tbs[ISSUER] = name(UTF8, "rades test", "CA");
    }));
    let signature = sign(&certificate, Vec::new());
    let crossed = named("other CA", "CA", "root");
    let own = named("CA", "CA", "intermediate");
    let given = Given::default().certificates(&[own.clone(), crossed.clone()]);
    assert_eq!(asked(&given.validate(&signature).missing()), [issuer(&crossed)]);
    // A root that nobody trusts lacks nothing.
    let given = Given::default().certificates(&[own]);
    assert_eq!(asked(&given.validate(&signature).missing()), []);
    // One of the same name whose key did not sign is no issuer.
    let impostor = read(&issue_der("root", "root", |tbs| {
        tbs[SUBJECT] = name(UTF8, "rades test", "CA");
    }));
    let given = Given::default().certificates(&[impostor]);
    assert_eq!(asked(&given.validate(&signature).missing()), [issuer(&certificate)]);
}

#[test]
fn a_self_signed_signer_that_nobody_trusts_lacks_nothing() {
    let certificate = read(&issue_der("intermediate", "intermediate", |tbs| {
        tbs[ISSUER] = tbs[SUBJECT].clone();
    }));
    let pending = cades::sign(
        Content::Attached(b"hello"),
        &certificate,
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
        SigningTime::from_unix_seconds(DECEMBER_20.as_secs()).unwrap(),
        &cades::Options::default(),
    )
    .unwrap();
    let value = common::sign_ecdsa("intermediate", &pending.data_to_sign()[0]);
    let report = Given::default().validate(&pending.complete(&[value]).unwrap());
    let indication = Indication::Indeterminate(SubIndication::NoCertificateChainFound);
    assert_eq!(report.signatures()[0].verdict().indication(), indication);
    assert_eq!(asked(&report.missing()), []);
}

#[test]
fn nothing_is_asked_for_a_signature_made_before_its_certificate() {
    let anchors = [common::certificate("root")];
    let given = Given::default().certificates(&[ca()]);
    let context = Context::new(NOW).trust_anchors(&anchors).material(&given.0);
    let early = signer().not_before().checked_sub(Duration::from_secs(1)).unwrap();
    let signature = cades::decode(&sign(&signer(), Vec::new())).unwrap();
    let report = signature.validate(&context.existed_at(early));
    let indication = Indication::TotalFailed(SubIndication::NotYetValid);
    assert_eq!(report.signatures()[0].verdict().indication(), indication);
    assert_eq!(asked(&report.missing()), []);
}

#[test]
fn what_several_nodes_need_is_asked_for_once() {
    let value = |value: &[u8]| Token::over(value, DECEMBER_20.as_secs()).sign();
    let signature = time_stamped(&sign(&signer(), Vec::new()), &[&value, &value]);
    let tsa = common::certificate("tsa");
    let asks = |given: &Given| asked(&given.validate(&signature).missing());
    let given = Given::default();
    assert_eq!(asks(&given), [issuer(&signer()), issuer(&tsa)]);
    let given = given.certificates(&[ca()]);
    let of_ca = status(&ca(), &common::certificate("root"));
    assert_eq!(asks(&given), [of_signer(), of_ca, status(&tsa, &ca())]);
}

#[test]
fn nothing_is_asked_for_without_anchors_that_could_end_the_chain() {
    let value = |value: &[u8]| Token::over(value, DECEMBER_20.as_secs()).sign();
    let signature = time_stamped(&sign(&signer(), Vec::new()), &[&value]);
    let signature = cades::decode(&signature).unwrap();
    let missing = |context: &Context<'_>| asked(&signature.validate(context).missing());
    assert_eq!(missing(&Context::new(NOW)), []);
    let anchors = [common::certificate("root")];
    let of_signers = Context::new(NOW).trust_anchors(&anchors).tsa_trust_anchors(&[]);
    assert_eq!(missing(&of_signers), [issuer(&signer())]);
    let of_tsas = Context::new(NOW).tsa_trust_anchors(&anchors);
    assert_eq!(missing(&of_tsas), [issuer(&common::certificate("tsa"))]);
    // An anchor needs neither its issuer nor revocation data.
    let own = [signer()];
    assert_eq!(missing(&Context::new(NOW).trust_anchors(&own).tsa_trust_anchors(&[])), []);
}

#[test]
fn nothing_is_asked_for_a_node_that_failed_but_it_is_for_its_time_stamp() {
    let value = |value: &[u8]| Token::over(value, DECEMBER_20.as_secs()).sign();
    let signature = time_stamped(&sign(&signer(), Vec::new()), &[&value]);
    let altered = common::replace(&signature, b"hello", b"jello");
    let report = Given::default().validate(&altered);
    let indication = report.signatures()[0].verdict().indication();
    assert!(matches!(indication, Indication::TotalFailed(_)));
    assert_eq!(asked(&report.missing()), [issuer(&common::certificate("tsa"))]);
}

#[test]
fn nothing_is_asked_for_if_what_was_signed_cannot_be_checked() {
    let anchors = [common::certificate("root")];
    let context = Context::new(NOW).trust_anchors(&anchors);
    let detached = cades::decode(&common::read("cades/bb-detached-rsa-sha256.p7m")).unwrap();
    assert_eq!(asked(&detached.validate(&context).missing()), []);
    let signed_bytes = common::read("cades/content.txt");
    let missing = detached.validate(&context.detached_content(&signed_bytes)).missing();
    assert_eq!(asked(&missing), [issuer(&signer())]);
}

#[test]
fn nothing_is_asked_for_a_revoked_certificate_but_it_is_for_one_revoked_later() {
    let anchors = [common::certificate("root")];
    let signature = cades::decode(&sign(&signer(), Vec::new())).unwrap();
    let of_ca = status(&ca(), &common::certificate("root"));
    for (reason, at_once) in [(KEY_COMPROMISE, vec![]), (CERTIFICATE_HOLD, vec![of_ca.clone()])] {
        let crl = CrlBuilder::of("intermediate").revoking(&signer(), REVOKED, reason).sign();
        let given = Given::default().certificates(&[ca()]).crls(&[crl]);
        let context = Context::new(NOW).trust_anchors(&anchors).material(&given.0);
        let missing = |context: &Context<'_>| asked(&signature.validate(context).missing());
        assert_eq!(missing(&context), at_once);
        let before = DECEMBER_20.checked_sub(Duration::from_secs(1)).unwrap();
        assert_eq!(missing(&context.existed_at(before)), std::slice::from_ref(&of_ca));
    }
    // Nor for what is below a revoked CA.
    let crl = CrlBuilder::of("root").revoking(&ca(), REVOKED, KEY_COMPROMISE).sign();
    let given = Given::default().certificates(&[ca()]);
    assert_eq!(given.crls(&[crl]).asks(), []);
}

#[test]
fn stale_data_is_asked_for_again_unless_it_was_fresh_in_time() {
    let stale = CrlBuilder::of("intermediate").next_update(Some(REVOKED)).sign();
    let given = under_ca().crls(&[stale]);
    assert_eq!(given.asks(), [of_signer()]);
    let anchors = [common::certificate("root")];
    let before = DECEMBER_20.checked_sub(Duration::from_secs(1)).unwrap();
    let context = Context::new(NOW).trust_anchors(&anchors).material(&given.0);
    let signature = cades::decode(&sign(&signer(), Vec::new())).unwrap();
    assert_eq!(asked(&signature.validate(&context.existed_at(before)).missing()), []);
}

#[test]
fn rejected_data_is_asked_for_again_unless_other_data_counts() {
    let forged = CrlBuilder::named(&subject("intermediate"), "root").sign();
    let given = under_ca().crls(&[forged]);
    assert_eq!(given.asks(), [of_signer()]);
    assert_eq!(given.crls(&[CrlBuilder::of("intermediate").sign()]).asks(), []);
}

pub(crate) fn subject(name: &str) -> Vec<u8> {
    let tbs = common::cms::children(&common::certificate_der(name))[0].clone();
    common::cms::children(&tbs)[SUBJECT].clone()
}

/// An OCSP responder of the CA and its response about the signer.
fn responder(extensions: &[Vec<u8>]) -> (Certificate, Vec<u8>, OcspResponse) {
    let der = issue_der(RESPONDER_KEY, "intermediate", |tbs| answers_ocsp(tbs, extensions));
    let about = common::certificate_der("signer-rsa");
    let response = OcspBuilder::by(RESPONDER_KEY, &der, "intermediate", &about);
    (read(&der), der.clone(), response.embedding(&der).sign())
}

#[test]
fn revocation_data_of_a_responder_is_asked_for_unless_it_has_nocheck() {
    let (_, _, unchecked) = responder(&[nocheck()]);
    assert_eq!(under_ca().responses(&[unchecked]).asks(), []);

    let (certificate, der, response) = responder(&[]);
    let given = under_ca().responses(&[response]);
    let of_responder = status(&certificate, &ca());
    assert_eq!(given.asks(), [of_signer(), of_responder.clone()]);
    let own = OcspBuilder::of("intermediate", &der);
    let stale = own.clone().next_update(Some(REVOKED)).sign();
    let given = given.responses(&[stale]);
    assert_eq!(given.asks(), [of_responder]);
    assert_eq!(given.responses(&[own.issued("20261216000000Z").sign()]).asks(), []);
}

#[test]
fn revocation_data_of_each_responder_is_asked_for() {
    let named = |key, common_name| {
        let der = issue_der(key, "intermediate", |tbs| {
            tbs[SUBJECT] = name(UTF8, "rades test", common_name);
            answers_ocsp(tbs, &[]);
        });
        let about = common::certificate_der("signer-rsa");
        let response = OcspBuilder::by(key, &der, "intermediate", &about);
        (status(&read(&der), &ca()), response.embedding(&der).sign())
    };
    let (one, by_one) = named(RESPONDER_KEY, "one");
    let (two, by_two) = named("signer-ecdsa-p384", "two");
    let given = under_ca().responses(&[by_one, by_two]);
    assert_eq!(given.asks(), [of_signer(), one, two]);
}

#[test]
fn a_response_is_asked_for_again_if_its_responder_has_expired_since() {
    let der = issue_der(RESPONDER_KEY, "intermediate", |tbs| {
        let validity = [tlv(0x17, b"261021114038Z"), tlv(0x17, b"261220000000Z")];
        tbs[common::issue::VALIDITY] = tlv(0x30, &validity.concat());
        answers_ocsp(tbs, &[nocheck()]);
    });
    let about = common::certificate_der("signer-rsa");
    let response = OcspBuilder::by(RESPONDER_KEY, &der, "intermediate", &about);
    let given = under_ca().responses(&[response.embedding(&der).sign()]);
    assert_eq!(given.asks(), [of_signer()]);
}

#[test]
fn nothing_newer_is_asked_of_a_ca_that_has_expired_since() {
    let expired = read(&issue_der("intermediate", "root", |tbs| {
        let validity = [tlv(0x17, b"261021114038Z"), tlv(0x17, b"261220000000Z")];
        tbs[common::issue::VALIDITY] = tlv(0x30, &validity.concat());
    }));
    let given = Given::default().certificates(std::slice::from_ref(&expired));
    let given = given.crls(&[CrlBuilder::of("root").sign()]);
    assert_eq!(given.asks(), [status(&signer(), &expired)]);
    assert_eq!(given.crls(&[CrlBuilder::of("intermediate").sign()]).asks(), []);
}

#[test]
fn a_signing_certificate_that_the_signature_does_not_carry_is_not_asked_for() {
    let anchors = [common::certificate("root")];
    let context = Context::new(NOW).trust_anchors(&anchors);
    let signed_bytes = common::read("cades/content.txt");
    let context = context.detached_content(&signed_bytes);
    let signature = common::read("cades/bb-detached-rsa-sha256-nocert.p7m");
    let signature = cades::decode(&signature).unwrap();
    assert_eq!(asked(&signature.validate(&context).missing()), []);
    let given = Given::default().certificates(&[signer()]);
    let missing = signature.validate(&context.material(&given.0)).missing();
    assert_eq!(asked(&missing), [issuer(&signer())]);
}
