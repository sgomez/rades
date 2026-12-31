//! The end dates of algorithms that the caller moves.

use crate::cades_validate_chronology::time_stamped;
use crate::chain::{certificates, report, sign as sign_with_rsa_3072};
use crate::common;
use crate::ocsp_status::kinds;

use std::time::Duration;

use common::cms::tlv;
use common::crl::CrlBuilder;
use common::issue::{
    ALGORITHM, ISSUER, PUBLIC_KEY, SUBJECT, UTF8, extension, issue, issue_der, name, set_extensions,
};
use common::legacy::{Hash, identifier};
use common::ocsp::{OcspBuilder, nocheck, responder};
use common::token::{IMPRINT, Token};
use rades::cades::{self, Certificates, Content};
use rades::ocsp::OcspResponse;
use rades::validation::{
    Constraints, Context, DatedAlgorithm, FindingKind, Material, SignatureReport, ValidationMaterial,
};
use rades::{Certificate, Crl, DigestAlgorithm, SignatureAlgorithm, SigningTime};

const DAY: Duration = Duration::from_secs(86_400);
const SECOND: Duration = Duration::from_secs(1);
/// 2026-10-21T12:00:00Z, when the signatures say they were made.
const SIGNED: u64 = 1_792_584_000;
/// 2026-12-31T00:00:00Z, the last day of RSA under 3000 bits.
const RSA_END: Duration = Duration::from_secs(1_798_675_200);
/// 2028-12-31T00:00:00Z.
const SHA224_END: Duration = Duration::from_secs(1_861_833_600);
/// 2030-12-31T00:00:00Z.
const IN_2030: Duration = Duration::from_secs(1_924_905_600);
/// 2026-12-10T00:00:00Z.
const DECEMBER_10: Duration = Duration::from_secs(1_796_860_800);
const PASSED: &str = "TOTAL-PASSED";
const WEAK: &str = "INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE";
const RSA_2048: &str = "signer-rsa-2048";
const VALASSURED_ST_CERTS: &str = "0.4.0.194121.2.1";
const RSA: DatedAlgorithm = DatedAlgorithm::Rsa1900To2999;
const SHA224: DatedAlgorithm = DatedAlgorithm::Sha224;

fn far(crl: CrlBuilder<'static>) -> Crl {
    crl.next_update(Some("21000101000000Z")).sign()
}

fn needs_no_data() -> Vec<u8> {
    extension(VALASSURED_ST_CERTS, false, b"\x05\x00")
}

/// The extensions of a CA with any path length that needs no revocation data.
fn of_ca() -> [Vec<u8>; 2] {
    [extension("2.5.29.19", true, b"\x30\x03\x01\x01\xff"), needs_no_data()]
}

fn rsa_ca_name() -> Vec<u8> {
    name(UTF8, "rades test", "RSA CA")
}

/// A CA below the root with an RSA key of 2048 bits.
fn rsa_ca() -> Certificate {
    issue("intermediate", "root", |tbs| {
        tbs[SUBJECT] = rsa_ca_name();
        tbs[PUBLIC_KEY] = common::certificate_spki(RSA_2048);
        set_extensions(tbs, &of_ca());
    })
}

/// The certificate `name` that this CA issues.
fn by_rsa_ca(name: &str, extensions: &[Vec<u8>]) -> Certificate {
    let algorithm = identifier("1.2.840.113549.1.1.11");
    let der = issue_der(name, "root", |tbs| {
        tbs[ALGORITHM].clone_from(&algorithm);
        tbs[ISSUER] = rsa_ca_name();
        set_extensions(tbs, extensions);
    });
    let tbs = common::cms::children(&der)[0].clone();
    let value = common::sign_rsa_sha256_with(RSA_2048, &tbs);
    let value = tlv(0x03, &[&[0], &value[..]].concat());
    Certificate::from_der(&tlv(0x30, &[tbs, algorithm, value].concat())).unwrap()
}

fn material(cas: &[Certificate], responses: &[OcspResponse]) -> ValidationMaterial {
    let mut material = ValidationMaterial::new();
    for ca in cas {
        material.add_certificate(ca.clone());
    }
    if responses.is_empty() {
        material.add_crl(far(CrlBuilder::of("intermediate")));
    }
    material.add_crl(far(CrlBuilder::of("root")));
    for response in responses {
        material.add_ocsp_response(response.clone());
    }
    material
}

/// A signature of the certificate `signer`, which has the RSA key of 2048 bits.
fn sign_with_rsa_2048(signer: &Certificate) -> Vec<u8> {
    let pending = cades::sign(
        Content::Attached(b"hello"),
        signer,
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        SigningTime::from_unix_seconds(SIGNED).unwrap(),
        &cades::Options::default().certificates(Certificates::Chain(Vec::new())),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1(RSA_2048, &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn judged(
    signature: &[u8],
    material: &ValidationMaterial,
    now: Duration,
    moved: Option<(DatedAlgorithm, Duration)>,
) -> SignatureReport {
    let anchors = [common::certificate("root")];
    let context = Context::new(now).trust_anchors(&anchors).material(material);
    let context = moved.map_or(context, |(algorithm, last_day)| {
        context.constraints(Constraints::new().with_end_date(algorithm, last_day))
    });
    report(signature, &context)
}

fn indication(report: &SignatureReport) -> String {
    report.verdict().indication().to_string()
}

/// What each weak algorithm of `kinds` protects, all of them with that end date.
fn weak(kinds: &[FindingKind], end: Duration) -> Vec<Material> {
    let materials = kinds.iter().map(|kind| match kind {
        FindingKind::WeakAlgorithm { material, end_date, .. } => {
            assert_eq!(*end_date, Some(end));
            *material
        }
        other => panic!("{other:?}"),
    });
    materials.collect()
}

/// A signature with RSA of 2048 bits in its value and in that of its certificate, and one with it
/// in the certificate of a CA and in an OCSP response, each with its material and what is weak.
fn uses() -> [(Vec<u8>, ValidationMaterial, Vec<Material>); 2] {
    let signer = by_rsa_ca(RSA_2048, &[needs_no_data()]);
    let of_value = vec![Material::SignatureValue, Material::SigningCertificateSignature];

    let ca = by_rsa_ca("intermediate", &of_ca());
    let answering = responder(RSA_2048, "intermediate", &[nocheck()]);
    let about = common::certificate_der("signer-rsa");
    let response = OcspBuilder::by(RSA_2048, &answering, "intermediate", &about);
    let response = response.embedding(&answering).next_update(Some("21000101000000Z")).sign();
    let of_chain = vec![
        Material::CaCertificateSignature { certificate: ca.sha256() },
        Material::RevocationDataSignature { data: response.sha256() },
    ];
    let signature = sign_with_rsa_3072(&common::certificate("signer-rsa"), Vec::new());
    [
        (sign_with_rsa_2048(&signer), material(&[rsa_ca()], &[]), of_value),
        (signature, material(&[rsa_ca(), ca], &[response]), of_chain),
    ]
}

#[test]
fn rsa_2048_passes_until_a_later_date_of_the_caller_and_is_waived() {
    for (signature, material, of) in uses() {
        let judged = |now, moved| judged(&signature, &material, now, moved);
        let sorted = |kinds: &[FindingKind]| {
            let mut found = weak(kinds, RSA_END);
            found.sort_by_key(|material| of.iter().position(|other| other == material));
            found
        };
        let now = RSA_END + DAY;
        let strict = judged(now, None);
        assert_eq!(indication(&strict), WEAK);
        assert_eq!(sorted(&kinds(strict.verdict().causes())), of);
        assert_eq!(strict.verdict().waived(), []);
        for now in [now, IN_2030 + DAY.checked_sub(SECOND).unwrap()] {
            let relaxed = judged(now, Some((RSA, IN_2030)));
            assert_eq!(kinds(relaxed.findings()), kinds(strict.findings()));
            assert_eq!(indication(&relaxed), PASSED);
            assert_eq!(relaxed.verdict().causes(), []);
            assert_eq!(sorted(&kinds(relaxed.verdict().waived())), of);
        }
        let late = judged(IN_2030 + DAY, Some((RSA, IN_2030)));
        assert_eq!(indication(&late), WEAK);
        assert_eq!(sorted(&kinds(late.verdict().causes())), of);
        assert_eq!(late.verdict().waived(), []);
        // The date is a whole day, whatever the time.
        let at_noon = Some((RSA, IN_2030 + DAY / 2));
        assert_eq!(judged(IN_2030 + DAY, at_noon), late);
        assert_eq!(indication(&judged(now, Some((RSA, Duration::MAX)))), PASSED);
    }
}

#[test]
fn rsa_2048_is_weak_after_an_earlier_date_of_the_caller() {
    let moved = Some((RSA, DECEMBER_10));
    for (signature, material, of) in uses() {
        let judged = |now| judged(&signature, &material, now, moved);
        let found = judged(DECEMBER_10 + DAY * 10);
        assert_eq!(indication(&found), WEAK);
        let mut causes = weak(&kinds(found.verdict().causes()), DECEMBER_10);
        causes.sort_by_key(|material| of.iter().position(|other| other == material));
        assert_eq!(causes, of);
        assert_eq!(found.verdict().waived(), []);
    }
    let (signature, material, _) = &uses()[0];
    let last = DECEMBER_10 + DAY.checked_sub(SECOND).unwrap();
    assert_eq!(judged(signature, material, last, moved).findings(), []);
}

#[test]
fn an_earlier_date_goes_on_if_the_signature_existed_by_then() {
    let anchors = [common::certificate("root")];
    let material = material(&[common::certificate("intermediate")], &[]);
    let signature = sign_with_rsa_2048(&common::certificate(RSA_2048));
    let constraints = Constraints::new().with_end_date(RSA, DECEMBER_10);
    let context = Context::new(DECEMBER_10 + DAY * 10).trust_anchors(&anchors).material(&material);
    let judged = |at| report(&signature, &context.constraints(constraints).existed_at(at));
    let found = judged(DECEMBER_10);
    assert_eq!(found.findings().len(), 1);
    assert_eq!(indication(&found), PASSED);
    // The caller's date is no waiver: it is not later.
    assert_eq!(found.verdict().waived(), []);
    assert_eq!(indication(&judged(DECEMBER_10 + DAY)), WEAK);
}

#[test]
fn a_date_put_off_waives_nothing_that_a_time_already_makes_up_for() {
    let anchors = [common::certificate("root")];
    let material = material(&[common::certificate("intermediate")], &[]);
    let signature = sign_with_rsa_2048(&common::certificate(RSA_2048));
    let constraints = Constraints::new().with_end_date(RSA, IN_2030);
    let context = Context::new(IN_2030).trust_anchors(&anchors).material(&material);
    let context = context.constraints(constraints);
    let proven = report(&signature, &context.existed_at(RSA_END));
    assert_eq!((proven.findings().len(), indication(&proven)), (1, PASSED.to_owned()));
    assert_eq!(proven.verdict().waived(), []);
    let late = report(&signature, &context.existed_at(RSA_END + DAY));
    assert_eq!(indication(&late), PASSED);
    assert_eq!(weak(&kinds(late.verdict().waived()), RSA_END), [Material::SignatureValue]);
}

#[test]
fn sha224_moves_either_way() {
    let signature = common::read("cades/bb-attached-rsa-sha224.p7m");
    let material = material(&[common::certificate("intermediate")], &[]);
    let both = [Material::SignatureValue, Material::MessageDigest];
    let judged = |now, date| judged(&signature, &material, now, Some((SHA224, date)));

    let late = judged(IN_2030, IN_2030);
    assert_eq!(indication(&late), PASSED);
    assert_eq!(weak(&kinds(late.verdict().waived()), SHA224_END), both);
    let early = judged(RSA_END, DECEMBER_10);
    assert_eq!(indication(&early), WEAK);
    assert_eq!(weak(&kinds(early.verdict().causes()), DECEMBER_10), both);
}

#[test]
fn a_date_is_of_one_algorithm_only() {
    let material = material(&[common::certificate("intermediate")], &[]);
    let sha224 = common::read("cades/bb-attached-rsa-sha224.p7m");
    let found = judged(&sha224, &material, IN_2030, Some((RSA, IN_2030)));
    assert_eq!(weak(&kinds(found.verdict().causes()), SHA224_END).len(), 2);
    let rsa = sign_with_rsa_2048(&common::certificate(RSA_2048));
    let found = judged(&rsa, &material, IN_2030, Some((SHA224, IN_2030)));
    assert_eq!(weak(&kinds(found.verdict().causes()), RSA_END).len(), 1);
}

/// A token of a TSA with the RSA key of 2048 bits over the SHA-224 of `data`, made at `time`.
fn token(data: &[u8], time: Duration) -> Vec<u8> {
    let tsa = issue_der("tsa", "intermediate", |tbs| {
        tbs[PUBLIC_KEY] = common::certificate_spki(RSA_2048);
    });
    let stamped = Token::over(data, time.as_secs());
    let mut token = Token::with_certificate("content", RSA_2048, tsa);
    let digest = tlv(0x04, &Hash::Sha224.digest(data));
    token.info[2..5].clone_from_slice(&stamped.info[2..5]);
    token.info[IMPRINT] = tlv(0x30, &[identifier(Hash::Sha224.oid()), digest].concat());
    token.sign()
}

#[test]
fn a_time_stamp_is_held_to_the_same_dates() {
    let material = material(&[common::certificate("intermediate")], &[]);
    let anchors = [common::certificate("root")];
    let signature = sign_with_rsa_3072(&common::certificate("signer-rsa"), Vec::new());
    let judged = |time, now, last_day| {
        let stamped = time_stamped(&signature, &[&|value| token(value, time)]);
        let constraints = Constraints::new().with_end_date(RSA, last_day);
        let constraints = constraints.with_end_date(SHA224, last_day);
        let context = Context::new(now).trust_anchors(&anchors).material(&material);
        let found = report(&stamped, &context.constraints(constraints));
        let verdict = found.signature_time_stamps()[0].verdict().clone();
        (verdict.indication().to_string(), kinds(verdict.causes()), kinds(verdict.waived()))
    };
    let imprint = Material::TimeStampImprint;
    // The imprint is judged at the time of the stamp.
    let (indication, causes, waived) = judged(SHA224_END + DAY, IN_2030, IN_2030);
    assert_eq!((indication.as_str(), causes), (PASSED, vec![]));
    let [sha224, rsa] = &waived[..] else { panic!("{waived:?}") };
    assert_eq!(weak(std::slice::from_ref(sha224), SHA224_END), [imprint]);
    assert_eq!(weak(std::slice::from_ref(rsa), RSA_END), [Material::SignatureValue]);

    let (indication, causes, waived) = judged(DECEMBER_10 + DAY, RSA_END, DECEMBER_10);
    assert_eq!((indication.as_str(), waived), (WEAK, vec![]));
    assert_eq!(weak(&causes, DECEMBER_10), [imprint, Material::SignatureValue]);
    let (_, causes, _) = judged(DECEMBER_10, RSA_END, DECEMBER_10);
    assert_eq!(weak(&causes, DECEMBER_10), [Material::SignatureValue]);
}

#[test]
fn an_algorithm_weak_at_a_content_time_stamp_is_judged_by_the_date_of_the_caller() {
    let file = common::read("cades/content.txt");
    let stamped_at = DECEMBER_10 + DAY;
    let token = Token::over(&file, stamped_at.as_secs()).sign();
    let signature = crate::cades_validate_chronology::signed(RSA_2048, stamped_at.as_secs(), Some(&token));
    let anchors = [common::certificate("root")];
    let material = material(&[], &[]);
    let context = Context::new(RSA_END).trust_anchors(&anchors).material(&material);
    let context = context.detached_content(&file);
    let judged = |last_day| {
        report(&signature, &context.constraints(Constraints::new().with_end_date(RSA, last_day)))
    };
    assert_eq!(indication(&judged(DECEMBER_10)), "INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE");
    assert_eq!(indication(&judged(stamped_at)), WEAK);
}

#[test]
fn a_ca_with_a_date_put_off_goes_before_a_revoked_one() {
    let ca = common::certificate("intermediate");
    let crossed = by_rsa_ca("intermediate", &of_ca());
    let anchors = [common::certificate("root")];
    let revoking = CrlBuilder::of("root").issued("20261216000000Z").revoking(&ca, "20261216000000Z", Some(1));
    let signature = sign_with_rsa_3072(&common::certificate("signer-rsa"), Vec::new());
    let mut material = material(&[ca, rsa_ca(), crossed.clone()], &[]);
    material.add_crl(far(revoking));
    let context = Context::new(IN_2030).trust_anchors(&anchors).material(&material);
    let constraints = Constraints::new().with_end_date(RSA, IN_2030);
    let found = report(&signature, &context.constraints(constraints));
    assert_eq!(certificates(found.chain())[1], crossed);
    assert_eq!(indication(&found), PASSED);
    assert_eq!(found.verdict().waived().len(), 1);
}

#[test]
fn a_ca_with_nothing_to_forgive_goes_before_one_with_a_date_put_off() {
    let ca = common::certificate("intermediate");
    let crossed = by_rsa_ca("intermediate", &of_ca());
    let anchors = [common::certificate("root"), rsa_ca()];
    let signature = sign_with_rsa_3072(&common::certificate("signer-rsa"), Vec::new());
    let constraints = Constraints::new().with_end_date(RSA, IN_2030);
    for cas in [[ca.clone(), crossed.clone()], [crossed, ca.clone()]] {
        let material = material(&cas, &[]);
        let context = Context::new(IN_2030).trust_anchors(&anchors).material(&material);
        let found = report(&signature, &context.constraints(constraints));
        assert_eq!(certificates(found.chain())[1], ca);
        assert_eq!((indication(&found), found.verdict().waived()), (PASSED.to_owned(), &[][..]));
    }
}

#[test]
fn a_path_is_found_whatever_a_date_put_off_forgives_of_its_revocation_data() {
    let ca = common::certificate("intermediate");
    let exempt = issue("intermediate", "root", |tbs| set_extensions(tbs, &[needs_no_data()]));
    let anchors = [common::certificate("root")];
    let answering = responder(RSA_2048, "intermediate", &[nocheck()]);
    let about = common::certificate_der("signer-rsa");
    let response = OcspBuilder::by(RSA_2048, &answering, "intermediate", &about);
    let response = response.embedding(&answering).next_update(Some("21000101000000Z")).sign();
    let signature = sign_with_rsa_3072(&common::certificate("signer-rsa"), Vec::new());
    let constraints = Constraints::new().with_end_date(RSA, IN_2030);
    for cas in [[ca.clone(), exempt.clone()], [exempt.clone(), ca]] {
        let mut material = ValidationMaterial::new();
        for ca in cas {
            material.add_certificate(ca);
        }
        material.add_ocsp_response(response.clone());
        let context = Context::new(IN_2030).trust_anchors(&anchors).material(&material);
        let found = report(&signature, &context.constraints(constraints));
        assert_eq!(certificates(found.chain())[1], exempt);
        assert_eq!((indication(&found), found.verdict().waived().len()), (PASSED.to_owned(), 1));
    }
}
