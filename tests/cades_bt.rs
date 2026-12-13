//! Augmentation to B-T: `signature-time-stamp` on finished signatures (EN 319 122-1, section 5.3).

mod common;

use common::FixedRng;
use common::cms::{
    assert_der, attribute, children, signed_data, signer_infos, tlv, with_signer_infos,
    with_unsigned,
};
use common::tsa::{position, stamp, stamp_at};
use rades::cades::{self, Content, Options, SignerPath};
use rades::time_stamp::{TimeStampError, TimeStampRequest, TimeStampToken};
use rades::{DigestAlgorithm, Error, ObjectIdentifier, SignatureAlgorithm, SigningTime};
use sha2::Digest;

const ID_DATA_TLV: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
const ID_TST_INFO_TLV: &[u8] = b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04";
const SHA256_WITH_NULL: &[u8] = b"\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00";
const MD5: &[u8] = b"\x30\x0a\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x05";
/// An hour after the signing time of `bb-detached-rsa-sha256.p7m`.
const SECOND_TIME: u64 = 1_792_587_600;
const ARCHIVE_TIME_STAMP_V3_TLV: &[u8] = b"\x06\x06\x04\x00\x8d\x45\x02\x04";
const SIGNATURE_TIME_STAMP_TLV: &[u8] = b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x0e";
const COUNTERSIGNATURE_TLV: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x06";
const POLICY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.4.2");

fn detached() -> Vec<u8> {
    common::read("cades/bb-detached-rsa-sha256.p7m")
}

fn co_signed() -> Vec<u8> {
    common::read("cades/bb-attached-rsa-cosign-ecdsa.p7m")
}

/// The contents of the `OCTET STRING` with the signature value, taken without rades.
fn signature_value(signature: &[u8], position: usize) -> Vec<u8> {
    let info = &signer_infos(signature)[position];
    common::split(&common::cms::children(info)[5]).1.to_vec()
}

#[test]
fn the_request_covers_the_signature_value_of_the_signer_chosen() {
    let signature = co_signed();
    for signer in ["signer-rsa", "signer-ecdsa"] {
        let position = position(&signature, signer);
        let digest = sha2::Sha512::digest(signature_value(&signature, position));
        for policy in [None, Some(POLICY)] {
            let algorithm = DigestAlgorithm::Sha512;
            let rng = &mut FixedRng(7);
            let request = cades::signature_time_stamp_request(
                &signature,
                &SignerPath::signer(position),
                algorithm,
                policy,
                rng,
            );
            let expected = TimeStampRequest::new(algorithm, &digest, policy, &mut FixedRng(7));
            assert_eq!(request, expected);
        }
    }
}

fn request(signature: &[u8], signer: usize) -> Result<TimeStampRequest, Error> {
    let algorithm = DigestAlgorithm::Sha256;
    let path = SignerPath::signer(signer);
    cades::signature_time_stamp_request(signature, &path, algorithm, None, &mut FixedRng(0x91))
}

#[test]
fn a_signer_that_is_not_there_is_an_error() {
    let missing = Error::SignerNotFound {
        signer: 1,
        signers: 1,
    };
    assert_eq!(request(&detached(), 1), Err(missing.clone()));
    let added = add(&detached(), 1, &token());
    assert_eq!(added, Err(missing));
}

/// The signature with an archive time stamp in its signer, and in a countersigner of it.
fn archived() -> Vec<Vec<u8>> {
    let info = &signer_infos(&detached())[0];
    let stamped = with_unsigned(info, &attribute(ARCHIVE_TIME_STAMP_V3_TLV, b"\x04\x01x"));
    let countersigned = with_unsigned(info, &attribute(COUNTERSIGNATURE_TLV, &stamped));
    [stamped, countersigned]
        .map(|info| with_signer_infos(&detached(), &[info]))
        .to_vec()
}

#[test]
fn a_signature_with_an_archive_time_stamp_is_refused_before_asking_the_tsa() {
    for signature in archived() {
        assert_eq!(request(&signature, 0), Err(Error::ArchiveTimeStamp));
    }
}

fn add(signature: &[u8], signer: usize, token: &TimeStampToken) -> Result<Vec<u8>, Error> {
    cades::add_signature_time_stamp(signature, &SignerPath::signer(signer), token)
}

/// The response of the test TSA to [`request`] over `bb-detached-rsa-sha256.p7m`.
fn response() -> Vec<u8> {
    common::read("tsa/bt-detached-rsa.tsr")
}

fn token() -> TimeStampToken {
    request(&detached(), 0).unwrap().check(&response()).unwrap()
}

#[test]
fn the_token_is_added_as_in_en_319_122_1() {
    let before = detached();
    let after = add(&before, 0, &token()).unwrap();
    let token = &children(&response())[1];
    let info = with_unsigned(
        &signer_infos(&before)[0],
        &attribute(SIGNATURE_TIME_STAMP_TLV, token),
    );
    assert_eq!(after, with_signer_infos(&before, &[info]));
}

#[test]
fn a_token_in_ber_is_added_in_der() {
    let before = detached();
    let ber = common::indefinite(&response(), &common::certificates());
    let ber = request(&before, 0).unwrap().check(&ber).unwrap();
    assert_ne!(ber.as_bytes(), token().as_bytes());
    assert_eq!(add(&before, 0, &ber), add(&before, 0, &token()));
}

#[test]
fn the_rest_of_the_signature_keeps_its_bytes() {
    let mut before = co_sign(&detached());
    let stamped = position(&before, "signer-rsa");
    let infos: Vec<_> = signer_infos(&before)
        .iter()
        .map(|info| {
            let ber = attribute(b"\x06\x02\x2a\x03", b"\x24\x80\x04\x01a\x00\x00");
            with_unsigned(info, &ber)
        })
        .collect();
    before = with_signer_infos(&before, &infos);
    let after = add(&before, stamped, &token()).unwrap();
    let (fields, earlier) = (signed_data(&after), signed_data(&before));
    assert_eq!(fields[..fields.len() - 1], earlier[..earlier.len() - 1]);
    let after = signer_infos(&after);
    assert!(after.contains(&infos[1 - stamped]));
    let other = &after[position(&with_signer_infos(&before, &after), "signer-rsa")];
    let (fields, earlier) = (children(other), children(&infos[stamped]));
    assert_eq!(fields[..6], earlier[..6]);
    let (unsigned, earlier) = (children(&fields[6]), children(&earlier[6]));
    assert_eq!(unsigned.len(), 2);
    assert!(unsigned.contains(&earlier[0]));
}

#[test]
fn a_token_for_another_signature_value_is_refused() {
    let signature = co_sign(&detached());
    let other = position(&signature, "signer-ecdsa");
    assert_eq!(
        add(&signature, other, &token()),
        Err(TimeStampError::ImprintMismatch.into())
    );
}

#[test]
fn a_signature_with_an_archive_time_stamp_takes_no_token() {
    for signature in archived() {
        assert_eq!(add(&signature, 0, &token()), Err(Error::ArchiveTimeStamp));
    }
}

fn co_sign(signature: &[u8]) -> Vec<u8> {
    let pending = cades::co_sign(
        signature,
        Some(Content::Detached(&common::read("cades/content.txt"))),
        &common::certificate("signer-ecdsa"),
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        SigningTime::from_unix_seconds(SECOND_TIME).unwrap(),
        &Options::default(),
    )
    .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

/// `CAdES/BT/1`.
fn time_stamped() -> Vec<u8> {
    stamp(
        &detached(),
        "signer-rsa",
        DigestAlgorithm::Sha256,
        "bt-detached-rsa",
    )
}

/// The co-signature is the same over any input, and so is its time stamp.
fn co_signed_at_bt(signature: &[u8]) -> Vec<u8> {
    stamp(
        &co_sign(signature),
        "signer-ecdsa",
        DigestAlgorithm::Sha256,
        "bt-cosign",
    )
}

/// Compares with the golden vector, which is in DER.
fn assert_golden(name: &str, signature: &[u8]) {
    assert_der(signature);
    common::assert_golden(&format!("cades/{name}.p7m"), signature);
}

#[test]
fn a_time_stamped_signature_matches_the_golden_vector() {
    let signature = time_stamped();
    assert_golden("bt-detached-rsa-sha256", &signature);
    let tampered = common::replace(&signature, b"261021120000Z", b"261021130000Z");
    assert_golden("bt-detached-rsa-sha256-tampered", &tampered);
}

#[test]
fn a_second_time_stamp_of_the_same_signer_matches_the_golden_vector() {
    let signature = stamp(
        &time_stamped(),
        "signer-rsa",
        DigestAlgorithm::Sha512,
        "bt-detached-rsa-second",
    );
    assert_golden("bt-detached-rsa-sha256-twice", &signature);
}

/// `CAdES/BT/2`.
#[test]
fn a_time_stamped_co_signature_of_a_b_t_matches_the_golden_vector() {
    assert_golden("bt-cosign-of-bt", &co_signed_at_bt(&time_stamped()));
}

/// `CAdES/BT/3`.
#[test]
fn a_time_stamped_co_signature_of_a_b_b_matches_the_golden_vector() {
    assert_golden("bt-cosign-of-bb", &co_signed_at_bt(&detached()));
}

#[test]
fn autofirma_signatures_are_time_stamped() {
    for (file, signer) in [
        ("attached-rsa", "signer-rsa"),
        ("attached-ecdsa", "signer-ecdsa"),
        ("attached-rsa-age", "signer-rsa"),
        ("attached-ecdsa-age", "signer-ecdsa"),
        ("detached-rsa", "signer-rsa"),
        ("detached-ecdsa", "signer-ecdsa"),
        ("cosign-ecdsa-rsa", "signer-rsa"),
        ("countersign-ecdsa-by-rsa", "signer-ecdsa"),
    ] {
        let before = common::read(&format!("autofirma/{file}.p7s"));
        let name = format!("bt-autofirma-{file}");
        let after = stamp(&before, signer, DigestAlgorithm::Sha256, &name);
        assert_golden(&name, &after);
    }
}

#[test]
fn a_signature_streamed_by_openssl_is_time_stamped_in_der() {
    let before = common::read("pki/cades-bb-ber.p7m");
    let name = "bt-openssl-ber";
    let after = stamp(&before, "signer-rsa", DigestAlgorithm::Sha256, name);
    assert_golden(name, &after);
}

fn time_stamps(signature: &[u8], signer: &str) -> Vec<TimeStampToken> {
    let decoded = cades::decode(signature).unwrap();
    decoded.signers()[position(signature, signer)]
        .signature_time_stamps()
        .to_vec()
}

#[test]
fn decoding_returns_the_time_stamps_of_each_signer() {
    assert_eq!(time_stamps(&detached(), "signer-rsa"), []);
    let both = common::read("cades/bt-cosign-of-bt.p7m");
    assert_eq!(time_stamps(&both, "signer-rsa"), [token()]);
    let second = time_stamps(&both, "signer-ecdsa");
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].certificate(), Some(&common::certificate("tsa")));
    let value = signature_value(&both, position(&both, "signer-ecdsa"));
    assert_eq!(
        second[0].imprint().digest(),
        sha2::Sha256::digest(value).as_slice()
    );
    let twice = common::read("cades/bt-detached-rsa-sha256-twice.p7m");
    let twice = time_stamps(&twice, "signer-rsa");
    assert_eq!(twice.len(), 2);
    assert!(twice.contains(&token()));
}

#[test]
fn a_time_stamp_in_ber_is_read_as_in_der() {
    let ber = common::indefinite(&time_stamped(), &common::certificates());
    let stamps = time_stamps(&ber, "signer-rsa");
    assert_eq!(stamps.len(), 1);
    assert_eq!(stamps[0].time(), token().time());
    assert_eq!(stamps[0].serial_number(), token().serial_number());
    assert_eq!(
        stamps[0].as_bytes(),
        common::indefinite(token().as_bytes(), &common::certificates())
    );
}

/// The time stamp of the co-signer, on the signer it does not cover.
#[test]
fn a_time_stamp_taken_from_another_signature_matches_the_golden_vector() {
    let other = children(&common::read("tsa/bt-cosign.tsr"))[1].clone();
    assert_golden("bt-detached-rsa-sha256-foreign", &with_stamp(&other));
}

/// The signature with a `signature-time-stamp` of these values.
fn with_stamp(values: &[u8]) -> Vec<u8> {
    let stamp = attribute(SIGNATURE_TIME_STAMP_TLV, values);
    let info = with_unsigned(&signer_infos(&detached())[0], &stamp);
    with_signer_infos(&detached(), &[info])
}

/// Decoding says nothing about validity, and validating may find the certificate elsewhere.
#[test]
fn a_time_stamp_the_client_would_reject_is_still_read() {
    let certificate = common::certificate_der("tsa");
    let without = common::substitute(token().as_bytes(), &certificate, b"");
    let stamps = time_stamps(&with_stamp(&without), "signer-rsa");
    assert_eq!(stamps[0].certificate(), None);
    assert_eq!(stamps[0].time(), token().time());

    let v1 = children(&common::read("tsa/content-v1.tsr"))[1].clone();
    let stamps = time_stamps(&with_stamp(&v1), "signer-rsa");
    assert_eq!(stamps[0].as_bytes(), v1);
}

/// Seen in signatures of German signature cards.
#[test]
fn a_time_stamp_wrapped_in_an_octet_string_is_read() {
    let wrapped = with_stamp(&tlv(0x04, token().as_bytes()));
    assert_eq!(time_stamps(&wrapped, "signer-rsa"), [token()]);
}

#[test]
fn a_value_that_is_not_one_time_stamp_token_is_malformed() {
    let token = token().as_bytes().to_vec();
    let other_content = common::substitute(&token, ID_TST_INFO_TLV, ID_DATA_TLV);
    for (values, reason) in [
        (
            other_content,
            "content type 1.2.840.113549.1.7.1 is not that of a time-stamp token",
        ),
        (b"\x02\x01x".to_vec(), "malformed time stamp"),
        (token.repeat(2), "SET"),
        (Vec::new(), "SET"),
    ] {
        match cades::decode(&with_stamp(&values)) {
            Err(Error::MalformedSignature(actual)) => assert!(actual.contains(reason), "{actual}"),
            result => panic!("{result:?}"),
        }
    }
}

#[test]
fn md5_is_rejected_anywhere_in_a_time_stamp() {
    let rejected = Err(Error::RejectedDigestAlgorithm("MD5".to_owned()));
    let token = token().as_bytes().to_vec();
    let by_the_tsa = common::substitute(&token, SHA256_WITH_NULL, MD5);
    assert_eq!(cades::decode(&with_stamp(&by_the_tsa)), rejected);

    let content = children(&signed_data(&token)[2])[1].clone();
    let info = common::split(&children(&content)[0]).1.to_vec();
    let sha256 = children(&children(&info)[2])[0].clone();
    let info = tlv(0x04, &common::substitute(&info, &sha256, MD5));
    let imprint = common::substitute(&token, &children(&content)[0], &info);
    assert_eq!(cades::decode(&with_stamp(&imprint)), rejected);
}

#[test]
fn time_stamps_within_time_stamps_are_bounded() {
    let token = token().as_bytes().to_vec();
    for wrapped in [false, true] {
        let wrap = |token: &[u8]| {
            if wrapped {
                tlv(0x04, token)
            } else {
                token.to_vec()
            }
        };
        let mut nested = wrap(&token);
        for _ in 0..15 {
            let stamp = attribute(SIGNATURE_TIME_STAMP_TLV, &nested);
            let info = with_unsigned(&signer_infos(&token)[0], &stamp);
            nested = wrap(&with_signer_infos(&token, &[info]));
        }
        match cades::decode(&with_stamp(&nested)) {
            Err(Error::MalformedSignature(reason)) => {
                assert!(
                    reason.ends_with("nested more than 64 levels deep"),
                    "{reason}"
                );
            }
            result => panic!("{result:?}"),
        }
    }
}

/// The countersigner of `bb-attached-rsa-countersign-ecdsa.p7m` reaches B-T, the signer does not.
#[test]
fn a_countersignature_is_time_stamped_on_its_own() {
    let before = common::read("cades/bb-attached-rsa-countersign-ecdsa.p7m");
    let path = SignerPath::signer(0).countersignature(0);
    let name = "bt-countersign";
    let after = stamp_at(&before, &path, DigestAlgorithm::Sha256, name);
    let (earlier, decoded) = (
        cades::decode(&before).unwrap(),
        cades::decode(&after).unwrap(),
    );
    let (earlier, signer) = (&earlier.signers()[0], &decoded.signers()[0]);
    assert_eq!(signer.signature_value(), earlier.signature_value());
    assert_eq!(signer.signature_time_stamps(), []);
    let (earlier, countersigner) = (
        &earlier.countersignatures()[0],
        &signer.countersignatures()[0],
    );
    assert_eq!(
        countersigner.signed_attributes(),
        earlier.signed_attributes()
    );
    let stamps = countersigner.signature_time_stamps();
    assert_eq!(stamps.len(), 1);
    assert_eq!(
        stamps[0].imprint().digest(),
        sha2::Sha256::digest(earlier.signature_value()).as_slice()
    );
    assert_golden(name, &after);
}

/// Each countersignature takes four levels of the 64 a signature may have.
#[test]
fn a_time_stamp_too_deep_to_decode_is_refused() {
    let signature = common::read("cades/bb-attached-rsa-countersign-ecdsa.p7m");
    let info = &signer_infos(&signature)[0];
    let countersignatures = children(&children(&children(info)[6])[0])[1].clone();
    // Without its signed attributes, which nest deeper than the rest.
    let mut fields = children(&children(&countersignatures)[0]);
    fields.remove(3);
    let countersigner = tlv(0x30, &fields.concat());
    let nested = |levels: usize| {
        let mut info = countersigner.clone();
        for _ in 0..levels {
            info = with_unsigned(&countersigner, &attribute(COUNTERSIGNATURE_TLV, &info));
        }
        with_signer_infos(&signature, &[info])
    };
    let token = common::read("tsa/bt-countersign.tsr");
    let stamp = |levels: usize| {
        let signature = nested(levels);
        let path = (0..levels).fold(SignerPath::signer(0), |path, _| path.countersignature(0));
        let (algorithm, rng) = (DigestAlgorithm::Sha256, &mut FixedRng(0x91));
        let request = cades::signature_time_stamp_request(&signature, &path, algorithm, None, rng)?;
        let token = request.check(&token)?;
        let stamped = cades::add_signature_time_stamp(&signature, &path, &token)?;
        cades::decode(&stamped)
    };
    let deepest = (0..16).take_while(|&levels| stamp(levels).is_ok()).count();
    assert!((5..16).contains(&deepest), "{deepest}");
    assert_eq!(stamp(deepest), Err(Error::TimeStampTooDeep));
}
