//! Countersignatures: signatures over the values of a signer tree (EN 319 122-1, section 5.2.7).

use crate::common;

use common::cms::{
    assert_der, attribute, children, signed_data, signer_infos, tlv, with_signer_infos,
    with_unsigned,
};
use rades::cades::{
    self, Certificates, ContentHints, Options, PendingSignature, Signer, SignerPath,
};
use rades::{
    CommitmentType, CommitmentTypeIndication, DigestAlgorithm, Error, ObjectIdentifier,
    SignatureAlgorithm, SignatureValue, SigningTime,
};
use sha2::Digest;

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ECDSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
const ECDSA_SHA384: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384);
/// 2026-10-21T14:00:00Z, after the signers and co-signers of the golden vectors.
const TIME: u64 = 1_792_584_000 + 7200;
const COUNTERSIGNATURE_TLV: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x06";
const CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";

fn attached() -> Vec<u8> {
    common::read("cades/bb-attached-rsa-sha256.p7m")
}

/// Two independent signers, RSA with SHA-256 and P-256.
fn co_signed() -> Vec<u8> {
    common::read("cades/bb-attached-rsa-cosign-ecdsa.p7m")
}

fn start(
    signature: &[u8],
    targets: &[SignerPath],
    (signer, algorithm): (&str, SignatureAlgorithm),
    options: &Options,
) -> Result<PendingSignature, Error> {
    cades::countersign(
        signature,
        targets,
        &common::certificate(signer),
        algorithm,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        options,
    )
}

fn values(signer: &str, pending: &PendingSignature) -> Vec<SignatureValue> {
    let sign = if signer == "signer-rsa" {
        common::sign_rsa_pkcs1
    } else {
        common::sign_ecdsa
    };
    pending
        .data_to_sign()
        .iter()
        .map(|data| sign(signer, data))
        .collect()
}

fn countersign_as(
    signature: &[u8],
    targets: &[SignerPath],
    (signer, algorithm): (&str, SignatureAlgorithm),
    options: &Options,
) -> Vec<u8> {
    let pending = start(signature, targets, (signer, algorithm), options).unwrap();
    let values = values(signer, &pending);
    pending.complete(&values).unwrap()
}

const P256: (&str, SignatureAlgorithm) = ("signer-ecdsa", ECDSA_SHA256);
const P384: (&str, SignatureAlgorithm) = ("signer-ecdsa-p384", ECDSA_SHA384);
const RSA: (&str, SignatureAlgorithm) = ("signer-rsa", RSA_SHA256);

fn countersign(signature: &[u8], targets: &[SignerPath]) -> Vec<u8> {
    countersign_as(signature, targets, P384, &Options::default())
}

fn signers(signature: &[u8]) -> Vec<Signer> {
    cades::decode(signature).unwrap().signers().to_vec()
}

/// The position of the signer with this certificate among those of one level.
fn position(signers: &[Signer], certificate: &str) -> usize {
    let certificate = common::certificate(certificate);
    let is_it = |s: &Signer| s.certificate() == Some(&certificate);
    assert_eq!(signers.iter().filter(|s| is_it(s)).count(), 1);
    signers.iter().position(is_it).unwrap()
}

/// `countersigner` covers the signature value of `target`.
fn assert_covers(countersigner: &Signer, target: &Signer) {
    let value = target.signature_value();
    let digest = match countersigner.digest_algorithm().oid().to_string().as_str() {
        "2.16.840.1.101.3.4.2.1" => sha2::Sha256::digest(value).to_vec(),
        "2.16.840.1.101.3.4.2.2" => sha2::Sha384::digest(value).to_vec(),
        other => panic!("unexpected digest algorithm {other}"),
    };
    assert_eq!(countersigner.message_digest(), Some(digest.as_slice()));
}

#[test]
fn a_countersigner_signs_the_signature_value_with_its_own_choices() {
    let before = attached();
    let options = Options::default().commitment_type(CommitmentTypeIndication::new(
        CommitmentType::ProofOfApproval,
    ));
    let pending = start(&before, &[SignerPath::signer(0)], P384, &options).unwrap();
    assert_eq!(pending.data_to_sign().len(), 1);
    let values = values(P384.0, &pending);
    let after = pending.complete(&values).unwrap();
    assert_der(&after);
    let [signer] = &signers(&after)[..] else {
        panic!("one signer expected")
    };
    let [countersigner] = signer.countersignatures() else {
        panic!("one countersignature expected")
    };
    assert_covers(countersigner, signer);
    assert_eq!(
        countersigner.certificate(),
        Some(&common::certificate(P384.0))
    );
    assert_eq!(
        countersigner.signing_time(),
        Some(SigningTime::from_unix_seconds(TIME).unwrap())
    );
    assert!(countersigner.signing_certificate().is_some());
    assert_ne!(countersigner.commitment_types(), []);
    assert!(
        countersigner
            .signed_attribute(CONTENT_TYPE.parse().unwrap())
            .is_none()
    );
    assert_eq!(
        SignatureValue::new(countersigner.signature_value().to_vec()),
        values[0]
    );
}

#[test]
fn several_targets_are_signed_in_one_operation_and_matched_by_position() {
    let before = countersign_as(
        &co_signed(),
        &[SignerPath::signer(0)],
        P256,
        &Options::default(),
    );
    let tree = signers(&before);
    let with = usize::from(tree[0].countersignatures().is_empty());
    let targets = [
        SignerPath::signer(with).countersignature(0),
        SignerPath::signer(1 - with),
        SignerPath::signer(with),
    ];
    let pending = start(&before, &targets, P384, &Options::default()).unwrap();
    assert_eq!(pending.data_to_sign().len(), 3);
    let covered = [
        &tree[with].countersignatures()[0],
        &tree[1 - with],
        &tree[with],
    ];
    for (data, target) in pending.data_to_sign().iter().zip(covered) {
        let digest = sha2::Sha384::digest(target.signature_value());
        assert!(data.bytes().windows(48).any(|w| w == digest.as_slice()));
    }
    let values = values(P384.0, &pending);
    let after = pending.complete(&values).unwrap();
    assert_der(&after);

    let of = |value: &[u8], level: &[Signer]| {
        let at = level.iter().position(|s| s.signature_value() == value);
        level[at.unwrap()].clone()
    };
    let by = |signer: &Signer, name| {
        let level = signer.countersignatures();
        level[position(level, name)].clone()
    };
    let after = signers(&after);
    let first = of(tree[with].signature_value(), &after);
    let second = of(tree[1 - with].signature_value(), &after);
    let nested = by(&first, P256.0);
    assert_eq!(first.countersignatures().len(), 2);
    assert_eq!(second.countersignatures().len(), 1);
    assert_eq!(nested.countersignatures().len(), 1);
    for (target, value) in [(&nested, 0), (&second, 1), (&first, 2)] {
        let countersigner = by(target, P384.0);
        assert_covers(&countersigner, target);
        assert_eq!(
            SignatureValue::new(countersigner.signature_value().to_vec()),
            values[value]
        );
    }
}

#[test]
fn a_wrong_number_of_values_is_refused() {
    let targets = [SignerPath::signer(0), SignerPath::signer(1)];
    let pending = || start(&co_signed(), &targets, P384, &Options::default()).unwrap();
    let value = values(P384.0, &pending()).remove(0);
    for actual in [0, 1, 3] {
        assert_eq!(
            pending().complete(&vec![value.clone(); actual]),
            Err(Error::SignatureValueCount {
                expected: 2,
                actual
            })
        );
    }
    assert!(matches!(
        pending().complete(&[value, SignatureValue::new(vec![0; 96])]),
        Err(Error::InvalidEcdsaSignature(_))
    ));
}

#[test]
fn content_hints_mime_type_and_content_time_stamp_are_refused() {
    let stamp = common::time_stamp_request("content")
        .check(&common::read("tsa/content.tsr"))
        .unwrap();
    let hints = ContentHints::new(None, ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1"));
    for (attribute, options) in [
        ("mime-type", Options::default().mime_type("text/plain")),
        ("content-hints", Options::default().content_hints(hints)),
        (
            "content-time-stamp",
            Options::default().content_time_stamp(stamp),
        ),
    ] {
        assert_eq!(
            start(&attached(), &[SignerPath::signer(0)], P384, &options).unwrap_err(),
            Error::NotInCountersignature { attribute }
        );
    }
}

#[test]
fn targets_must_exist_once_each() {
    let error = |targets: &[SignerPath]| {
        start(&co_signed(), targets, P384, &Options::default()).unwrap_err()
    };
    assert_eq!(error(&[]), Error::NoCountersignatureTarget);
    assert_eq!(
        error(&[
            SignerPath::signer(1),
            SignerPath::signer(0),
            SignerPath::signer(1)
        ]),
        Error::RepeatedCountersignatureTarget
    );
    assert_eq!(
        error(&[SignerPath::signer(2)]),
        Error::SignerNotFound {
            signer: 2,
            signers: 2
        }
    );
    assert_eq!(
        error(&[SignerPath::signer(0).countersignature(1)]),
        Error::SignerNotFound {
            signer: 1,
            signers: 0
        }
    );
}

/// Every `SignerInfo` field before the unsigned attributes.
fn signed_part(info: &[u8]) -> Vec<Vec<u8>> {
    let mut fields = children(info);
    fields.retain(|field| field[0] != 0xa1);
    fields
}

fn contains(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|w| w == part)
}

#[test]
fn what_was_there_keeps_its_bytes() {
    let mut fields = children(&signer_infos(&attached())[0]);
    let mut attributes = children(&fields[3]);
    attributes.reverse();
    fields[3] = tlv(0xa0, &attributes.concat());
    let signer = tlv(0x30, &fields.concat());
    *fields.last_mut().unwrap() = tlv(0x04, b"other");
    let target = tlv(0x30, &fields.concat());
    let unknown = attribute(b"\x06\x02\x2a\x03", b"\x24\x80\x04\x01a\x00\x00");
    let sibling = with_unsigned(&signer, &unknown);
    let both = attribute(
        COUNTERSIGNATURE_TLV,
        &[&sibling[..], &with_unsigned(&target, &unknown)].concat(),
    );
    let in_ber = common::indefinite(&attribute(COUNTERSIGNATURE_TLV, &signer), &[]);
    let info = with_unsigned(&signer, &[&both[..], &in_ber, &unknown].concat());
    let before = with_signer_infos(&attached(), &[info]);
    assert_eq!(signers(&before)[0].countersignatures().len(), 3);

    let after = countersign(&before, &[SignerPath::signer(0).countersignature(1)]);
    let info = &signer_infos(&after)[0];
    assert_eq!(signed_part(info), signed_part(&signer));
    assert!(contains(&after, &sibling));
    assert!(contains(&after, &signed_part(&target).concat()));
    assert!(contains(&after, &in_ber));
    assert_eq!(
        after
            .windows(unknown.len())
            .filter(|w| *w == unknown)
            .count(),
        3
    );
    let tree = signers(&after);
    assert_eq!(tree[0].countersignatures().len(), 3);
    for countersigner in tree[0].countersignatures() {
        let is_target = countersigner.signature_value() == b"other";
        let found = countersigner.countersignatures();
        assert_eq!(found.len(), usize::from(is_target));
        if is_target {
            assert_covers(&found[0], countersigner);
        }
    }
}

#[test]
fn the_countersigner_adds_its_certificates_and_digest_algorithm() {
    let options = Options::default().certificates(Certificates::Chain(vec![
        common::certificate("intermediate"),
        common::certificate("signer-rsa"),
    ]));
    let after = countersign_as(&attached(), &[SignerPath::signer(0)], P384, &options);
    let mut expected = [P384.0, "intermediate", "signer-rsa"].map(common::certificate_der);
    expected.sort();
    let fields = signed_data(&after);
    assert_eq!(children(&fields[3]), expected);
    assert_eq!(children(&fields[1]).len(), 2);
    assert_eq!(fields[0], [2, 1, 1]);
    assert_eq!(fields[2], signed_data(&attached())[2]);
}

#[test]
fn a_detached_signature_stays_detached_and_needs_no_content() {
    let after = countersign(
        &common::read("cades/bb-detached-rsa-sha256.p7m"),
        &[SignerPath::signer(0)],
    );
    assert_eq!(cades::decode(&after).unwrap().content(), None);
}

#[test]
fn a_signature_with_an_archive_time_stamp_is_refused() {
    let info = &signer_infos(&attached())[0];
    let archive = b"\x06\x06\x04\x00\x8d\x45\x02\x04";
    let stamped = with_unsigned(info, &attribute(archive, b"\x04\x01x"));
    let countersigned = with_unsigned(info, &attribute(COUNTERSIGNATURE_TLV, &stamped));
    for info in [stamped, countersigned] {
        let signature = with_signer_infos(&attached(), &[info]);
        assert_eq!(
            start(
                &signature,
                &[SignerPath::signer(0)],
                P384,
                &Options::default()
            )
            .unwrap_err(),
            Error::ArchiveTimeStamp
        );
    }
}

/// Every countersignature rades accepts to add can be read and countersigned again.
#[test]
fn a_chain_of_countersignatures_stops_before_it_cannot_be_decoded() {
    let mut signature = attached();
    let mut target = SignerPath::signer(0);
    for depth in 0..64 {
        match start(
            &signature,
            std::slice::from_ref(&target),
            P256,
            &Options::default(),
        ) {
            Ok(pending) => {
                let values = values(P256.0, &pending);
                signature = pending.complete(&values).unwrap();
                cades::decode(&signature).unwrap();
                target = target.countersignature(0);
            }
            Err(error) => {
                assert_eq!(error, Error::CountersignatureTooDeep);
                assert!(depth > 5);
                return;
            }
        }
    }
    panic!("the chain has no end");
}

/// The path of every signer of a tree, each before its countersignatures.
fn every_path(level: &[Signer], path: &dyn Fn(usize) -> SignerPath) -> Vec<SignerPath> {
    let mut paths = Vec::new();
    for (position, signer) in level.iter().enumerate() {
        let path = path(position);
        paths.push(path.clone());
        paths.extend(every_path(signer.countersignatures(), &|p| {
            path.clone().countersignature(p)
        }));
    }
    paths
}

fn countersign_all(signature: &[u8], by: (&str, SignatureAlgorithm)) -> Vec<u8> {
    let targets = every_path(&signers(signature), &SignerPath::signer);
    countersign_as(signature, &targets, by, &Options::default())
}

/// `file` and a copy with the signing time of the first countersignature made at [`TIME`] changed.
fn assert_golden(file: &str, signature: &[u8]) {
    common::assert_golden(&format!("cades/{file}.p7m"), signature);
    let time = b"261021140000Z";
    let at = signature.windows(time.len()).position(|w| w == time);
    let mut tampered = signature.to_vec();
    tampered[at.unwrap() + 9] = b'1';
    common::assert_golden(&format!("cades/{file}-tampered.p7m"), &tampered);
}

#[test]
fn countersignatures_match_the_golden_vectors() {
    let one = countersign_as(
        &attached(),
        &[SignerPath::signer(0)],
        P256,
        &Options::default(),
    );
    assert_golden("bb-attached-rsa-countersign-ecdsa", &one);
    let nested = countersign(&one, &[SignerPath::signer(0).countersignature(0)]);
    assert_golden("bb-attached-rsa-countersign-nested", &nested);
    let several = countersign_all(&co_signed(), P384);
    assert_golden("bb-attached-rsa-cosign-ecdsa-countersign", &several);
}

#[test]
fn autofirma_signatures_are_countersigned() {
    for (file, by) in [
        ("attached-rsa", P256),
        ("attached-ecdsa", RSA),
        ("attached-rsa-age", P256),
        ("attached-ecdsa-age", RSA),
        ("detached-rsa", P256),
        ("detached-ecdsa", RSA),
        ("cosign-ecdsa-rsa", P384),
        ("countersign-ecdsa-by-rsa", P384),
    ] {
        let before = common::read(&format!("autofirma/{file}.p7s"));
        let after = countersign_all(&before, by);
        let earlier = every_path(&signers(&before), &SignerPath::signer).len();
        let now = every_path(&signers(&after), &SignerPath::signer).len();
        assert_eq!(now, 2 * earlier, "{file}");
        for info in signer_infos(&before) {
            assert!(contains(&after, &signed_part(&info).concat()), "{file}");
        }
        common::assert_golden(&format!("cades/autofirma-{file}-countersign.p7m"), &after);
    }
}

#[test]
fn a_signature_streamed_by_openssl_is_countersigned_in_der() {
    let before = common::read("pki/cades-bb-ber.p7m");
    let after = countersign_all(&before, P256);
    let [signer] = &signers(&after)[..] else {
        panic!("one signer expected")
    };
    assert_eq!(
        signer.signature_value(),
        signers(&before)[0].signature_value()
    );
    assert_covers(&signer.countersignatures()[0], signer);
    common::assert_golden("cades/openssl-ber-countersign.p7m", &after);
}

#[test]
fn a_countersigner_with_two_commitment_types_is_refused() {
    let approval = CommitmentTypeIndication::new(CommitmentType::ProofOfApproval);
    let options = Options::default()
        .commitment_type(approval.clone())
        .commitment_type(approval);
    let result = start(&attached(), &[SignerPath::signer(0)], P384, &options);
    assert_eq!(result.err(), Some(Error::SeveralCommitmentTypes));
}
