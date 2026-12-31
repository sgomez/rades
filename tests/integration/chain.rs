//! The chains to a trust anchor, which every format builds in the same way.

use crate::common;

use std::time::Duration;

use common::cms::{children, tlv};
use common::crl::CrlBuilder;
use common::issue::{ISSUER, PRINTABLE, SERIAL, SUBJECT, UTF8, VALIDITY, issue, name};
use common::token::Token;
use rades::cades::{self, Certificates, Content, SignerPath};
use rades::validation::{
    CertificateChain, Context, Finding, FindingKind, SignatureReport, TimeStampReport, ValidationMaterial,
};
use rades::{Certificate, Crl, DigestAlgorithm, SignatureAlgorithm, SigningTime};

/// 2026-10-21T12:00:00Z, within the validity of the test PKI.
const TIME: u64 = 1_792_584_000;
const NOW: Duration = Duration::from_secs(TIME);

pub(crate) fn sign(certificate: &Certificate, embedded: Vec<Certificate>) -> Vec<u8> {
    let pending = cades::sign(
        Content::Attached(b"hello"),
        certificate,
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        SigningTime::from_unix_seconds(TIME).unwrap(),
        &cades::Options::default().certificates(Certificates::Chain(embedded)),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

/// With a signature time stamp of the test TSA.
pub(crate) fn stamped(signature: &[u8]) -> Vec<u8> {
    let value = cades::decode(signature).unwrap().signers()[0]
        .signature_value()
        .to_vec();
    let token = Token::over(&value, TIME).sign();
    let info = common::cms::signer_infos(signature).remove(0);
    let oid = b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x0e";
    let info = common::cms::with_unsigned(&info, &common::cms::attribute(oid, &token));
    common::cms::with_signer_infos(signature, &[info])
}

/// With the CRLs of the test PKI.
pub(crate) fn material(certificates: impl IntoIterator<Item = Certificate>) -> ValidationMaterial {
    let mut material = ValidationMaterial::new();
    for certificate in certificates {
        material.add_certificate(certificate);
    }
    for crl in common::standing_crls() {
        material.add_crl(crl);
    }
    material
}

pub(crate) fn report(signature: &[u8], context: &Context<'_>) -> SignatureReport {
    let report = cades::decode(signature).unwrap().validate(context);
    report.signatures()[0].clone()
}

pub(crate) fn certificates(chain: Option<&CertificateChain>) -> Vec<Certificate> {
    chain.map_or_else(Vec::new, |chain| chain.certificates().cloned().collect())
}

fn pki<const N: usize>(names: [&str; N]) -> [Certificate; N] {
    names.map(common::certificate)
}

/// Asserts that the only finding is the missing chain or, with a `chain`, that there is none.
fn assert_node(found: Option<&CertificateChain>, findings: &[Finding], chain: &[Certificate]) {
    assert_eq!(certificates(found), chain);
    let kinds: Vec<_> = findings.iter().map(Finding::kind).collect();
    if chain.is_empty() {
        assert_eq!(kinds, [&FindingKind::NoCertificateChainFound]);
    } else {
        assert!(kinds.is_empty(), "{kinds:?}");
    }
}

fn assert_chain(report: &SignatureReport, chain: &[Certificate]) {
    assert_node(report.chain(), report.findings(), chain);
}

fn assert_stamp_chain(stamp: &TimeStampReport, chain: &[Certificate]) {
    assert_node(stamp.chain(), stamp.findings(), chain);
}

/// Checks the chain of a signature with `signer`, given the root and `intermediates` as material.
fn assert_reaches_root(signer: &Certificate, intermediates: &[Certificate], through: usize) {
    assert_reaches_root_with(signer, intermediates, through, None);
}

/// The same with one more CRL.
fn assert_reaches_root_with(
    signer: &Certificate,
    intermediates: &[Certificate],
    through: usize,
    crl: Option<Crl>,
) {
    let anchors = pki(["root"]);
    let mut material = material(intermediates.to_vec());
    if let Some(crl) = crl {
        material.add_crl(crl);
    }
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let [root] = anchors.clone();
    let chain = [signer.clone(), intermediates[through].clone(), root];
    assert_chain(&report(&sign(signer, Vec::new()), &context), &chain);
}

#[test]
fn a_chain_goes_through_the_material_or_the_certificates_of_the_signature() {
    let crls = material([]);
    let [signer, intermediate, root] = pki(["signer-rsa", "intermediate", "root"]);
    assert_reaches_root(&signer, std::slice::from_ref(&intermediate), 0);

    let anchors = [root.clone()];
    let context = Context::new(NOW).trust_anchors(&anchors).material(&crls);
    let chain = [signer.clone(), intermediate.clone(), root];
    let embedding = sign(&signer, vec![intermediate]);
    assert_chain(&report(&embedding, &context), &chain);
    assert_chain(&report(&sign(&signer, Vec::new()), &context), &[]);
    assert_chain(&report(&embedding, &Context::new(NOW)), &[]);
}

#[test]
fn a_chain_goes_through_the_certificates_of_what_is_no_time_stamp_token() {
    let crls = material([]);
    let [signer, intermediate, root] = pki(["signer-rsa", "intermediate", "root"]);
    let no_token = sign(&signer, vec![intermediate.clone()]);
    let oid = b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x0e";
    let signature = sign(&signer, Vec::new());
    let info = common::cms::signer_infos(&signature).remove(0);
    let info = common::cms::with_unsigned(&info, &common::cms::attribute(oid, &no_token));
    let signature = common::cms::with_signer_infos(&signature, &[info]);

    let anchors = [root.clone()];
    let context = Context::new(NOW).trust_anchors(&anchors).material(&crls);
    assert_chain(&report(&signature, &context), &[signer, intermediate, root]);
}

#[test]
fn a_countersignature_and_a_time_stamp_have_their_own_chains() {
    let [signer, countersigner, tsa] = pki(["signer-rsa", "signer-ecdsa", "tsa"]);
    let [intermediate, root] = pki(["intermediate", "root"]);
    let pending = cades::countersign(
        &sign(&signer, Vec::new()),
        &[SignerPath::signer(0)],
        &countersigner,
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        SigningTime::from_unix_seconds(TIME).unwrap(),
        &cades::Options::default(),
    )
    .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    let signature = pending.complete(&[value]).unwrap();

    let anchors = [root.clone()];
    let material = material([intermediate.clone()]);
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let report_of = report(&signature, &context);
    let to_root = |certificate| [certificate, intermediate.clone(), root.clone()];
    assert_chain(&report_of, &to_root(signer.clone()));
    assert_chain(&report_of.countersignatures()[0], &to_root(countersigner));

    let report = report(&stamped(&sign(&signer, Vec::new())), &context);
    assert_stamp_chain(&report.signature_time_stamps()[0], &to_root(tsa));
}

#[test]
fn a_signature_uses_the_certificates_of_its_time_stamps() {
    let crls = material([]);
    let [signer, intermediate, root] = pki(["signer-rsa", "intermediate", "root"]);
    let signature = stamped(&sign(&signer, Vec::new()));
    let tsa = common::certificate_der("tsa");
    let both = [&tsa[..], &common::certificate_der("intermediate")].concat();
    let found = signature.windows(tsa.len()).position(|w| w == tsa).unwrap();
    assert!(found > 0);
    let with_intermediate = common::substitute(&signature, &tlv(0xa0, &tsa), &tlv(0xa0, &both));
    let anchors = [root.clone()];
    let context = Context::new(NOW).trust_anchors(&anchors).material(&crls);
    assert_chain(&report(&signature, &context), &[]);
    let chain = [signer, intermediate, root];
    assert_chain(&report(&with_intermediate, &context), &chain);
}

#[test]
fn the_anchors_of_the_tsas_replace_the_others_for_time_stamps() {
    let crls = material([]);
    let [signer, tsa, intermediate, root] = pki(["signer-rsa", "tsa", "intermediate", "root"]);
    let signature = stamped(&sign(&signer, vec![intermediate.clone()]));
    let anchors = [root.clone()];
    let of_signer = [signer, intermediate.clone(), root];
    let of_tsa = [tsa, intermediate.clone()];
    let tsa_anchors = [intermediate];
    let context = Context::new(NOW).material(&crls);

    let both = context.trust_anchors(&anchors).tsa_trust_anchors(&tsa_anchors);
    let found = report(&signature, &both);
    assert_chain(&found, &of_signer);
    assert_stamp_chain(&found.signature_time_stamps()[0], &of_tsa);

    let none = context.trust_anchors(&anchors).tsa_trust_anchors(&[]);
    let found = report(&signature, &none);
    assert_chain(&found, &of_signer);
    assert_stamp_chain(&found.signature_time_stamps()[0], &[]);

    let only_tsa = context.tsa_trust_anchors(&tsa_anchors);
    let found = report(&signature, &only_tsa);
    assert_chain(&found, &[]);
    assert_stamp_chain(&found.signature_time_stamps()[0], &of_tsa);
}

#[test]
fn an_intermediate_ca_or_the_signing_certificate_can_be_the_anchor() {
    let crls = material([]);
    let [signer, intermediate] = pki(["signer-rsa", "intermediate"]);
    let signature = sign(&signer, Vec::new());
    let anchors = [intermediate.clone()];
    let context = Context::new(NOW).trust_anchors(&anchors).material(&crls);
    assert_chain(
        &report(&signature, &context),
        &[signer.clone(), intermediate],
    );
    let anchors = [signer.clone()];
    let context = Context::new(NOW).trust_anchors(&anchors).material(&crls);
    assert_chain(&report(&signature, &context), &[signer]);
}

#[test]
fn a_certificate_of_the_signature_or_the_material_is_never_trusted() {
    let [signer, intermediate, root] = pki(["signer-rsa", "intermediate", "root"]);
    let anchors = pki(["intermediate-ed25519"]);
    let material = material([signer.clone(), intermediate.clone(), root.clone()]);
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let signature = sign(&signer, vec![intermediate, root]);
    assert_chain(&report(&signature, &context), &[]);
}

#[test]
fn another_path_is_tried_when_one_does_not_reach_an_anchor() {
    let [signer, intermediate] = pki(["signer-rsa", "intermediate"]);
    // The same name and key, certified by a CA that nobody trusts.
    let crossed = issue("intermediate", "intermediate", |tbs| {
        tbs[ISSUER] = name(UTF8, "rades test", "unknown CA");
    });
    let unknown = issue("intermediate", "intermediate", |tbs| {
        tbs[SUBJECT] = name(UTF8, "rades test", "unknown CA");
        tbs[ISSUER] = tbs[SUBJECT].clone();
    });
    let first = [crossed.clone(), unknown.clone(), intermediate.clone()];
    assert_reaches_root(&signer, &first, 2);
    assert_reaches_root(&signer, &[intermediate, unknown, crossed], 0);
}

#[test]
fn a_ca_of_the_same_name_and_another_key_is_no_issuer() {
    let [signer, intermediate] = pki(["signer-rsa", "intermediate"]);
    let impostor = issue("root", "root", |tbs| {
        tbs[SUBJECT] = children(&children(&common::certificate_der("intermediate"))[0])[SUBJECT].clone();
    });
    assert_reaches_root(&signer, &[impostor.clone(), intermediate], 1);
    let anchors = [impostor];
    let context = Context::new(NOW).trust_anchors(&anchors);
    assert_chain(&report(&sign(&signer, Vec::new()), &context), &[]);
}

/// The signing certificate naming its issuer with `issuer`, and that CA naming itself `subject`.
fn named(issuer: &[u8], subject: &[u8]) -> (Certificate, Certificate) {
    let signer = issue("signer-rsa", "intermediate", |tbs| tbs[ISSUER] = issuer.to_vec());
    let ca = issue("intermediate", "root", |tbs| tbs[SUBJECT] = subject.to_vec());
    (signer, ca)
}

#[test]
fn names_match_whatever_their_string_type_case_and_spacing() {
    let subject = name(UTF8, "rades test", "The test CA");
    let crl = CrlBuilder::named(&subject, "intermediate").sign();
    for issuer in [
        name(PRINTABLE, "rades test", "The test CA"),
        name(UTF8, "RADES Test", "the TEST ca"),
        name(PRINTABLE, " rades  test ", "The   test CA  "),
        name(UTF8, "rades\u{a0}test", "The te\u{ad}st CA"),
    ] {
        let (signer, ca) = named(&issuer, &subject);
        assert_reaches_root_with(&signer, &[ca], 0, Some(crl.clone()));
    }
    let subject = name(UTF8, "straße", "ñandú");
    let crl = CrlBuilder::named(&name(UTF8, "Strasse", "Ñandú"), "intermediate").sign();
    let (signer, ca) = named(&name(UTF8, "STRASSE", "ÑANDÚ"), &subject);
    assert_reaches_root_with(&signer, &[ca], 0, Some(crl));
}

#[test]
fn names_with_other_words_or_attributes_do_not_match() {
    let subject = name(UTF8, "rades test", "The test CA");
    let reversed = children(&subject).into_iter().rev().collect::<Vec<_>>();
    for issuer in [
        name(UTF8, "rades test", "The testCA"),
        name(UTF8, "The test CA", "rades test"),
        tlv(0x30, &reversed.concat()),
        tlv(0x30, &children(&subject)[1]),
    ] {
        let (signer, ca) = named(&issuer, &subject);
        let anchors = [ca];
        let context = Context::new(NOW).trust_anchors(&anchors);
        assert_chain(&report(&sign(&signer, Vec::new()), &context), &[]);
    }
}

#[test]
fn the_signature_of_a_certificate_is_over_the_received_bytes() {
    // rades would encode this date as a `UTCTime`.
    let ca = issue("intermediate", "root", |tbs| {
        let mut validity = children(&tbs[VALIDITY]);
        validity[0] = tlv(0x18, &[b"20", &validity[0][2..]].concat());
        tbs[VALIDITY] = tlv(0x30, &validity.concat());
    });
    assert_reaches_root(&common::certificate("signer-rsa"), &[ca], 0);
}

#[test]
fn a_certificate_altered_after_it_was_issued_has_no_chain() {
    let der = common::certificate_der("intermediate");
    let serial = &children(&children(&der)[0])[SERIAL];
    let altered = common::substitute(&der, serial, &tlv(0x02, &[7]));
    let anchors = pki(["root"]);
    let material = material([Certificate::from_der(&altered).unwrap()]);
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let signature = sign(&common::certificate("signer-rsa"), Vec::new());
    assert_chain(&report(&signature, &context), &[]);
}
