//! Co-signatures: a second signer added to a finished signature (EN 319 122-1, section 4.4).

use crate::common;

use common::cms::{
    assert_der, attribute, children, content_info, signed_data, signer_infos, tlv,
    with_signer_infos, with_unsigned,
};
use rades::cades::{self, Certificates, Content, Options, PendingSignature, Signer};
use rades::{
    Certificate, CommitmentType, CommitmentTypeIndication, DataToSign, DigestAlgorithm, Error,
    SignatureAlgorithm, SignatureValue, SigningTime,
};
use sha2::Digest;

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ECDSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
const ECDSA_SHA384: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384);
/// 2026-10-21T12:00:00Z, the signing time of every golden vector.
const FIRST_TIME: u64 = 1_792_584_000;
const SECOND_TIME: u64 = FIRST_TIME + 3600;
const ID_DATA_TLV: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
const ID_TST_INFO_TLV: &[u8] = b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04";
const COUNTERSIGNATURE_TLV: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x06";
const SHA256_TLV: &[u8] = b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01";
const SHA384_TLV: &[u8] = b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02";

fn content() -> Vec<u8> {
    common::read("cades/content.txt")
}

fn attached() -> Vec<u8> {
    common::read("cades/bb-attached-rsa-sha256.p7m")
}

fn detached() -> Vec<u8> {
    common::read("cades/bb-detached-rsa-sha256.p7m")
}

fn value(signer: &str, data: &DataToSign) -> SignatureValue {
    if signer == "signer-rsa" {
        common::sign_rsa_pkcs1(signer, data)
    } else {
        common::sign_ecdsa(signer, data)
    }
}

fn options() -> Options {
    Options::default()
        .mime_type("text/plain")
        .commitment_type(CommitmentTypeIndication::new(
            CommitmentType::ProofOfApproval,
        ))
}

fn start(
    signature: &[u8],
    content: Option<Content<'_>>,
    signer: &str,
    algorithm: SignatureAlgorithm,
    options: &Options,
) -> Result<PendingSignature, Error> {
    cades::co_sign(
        signature,
        content,
        &common::certificate(signer),
        algorithm,
        SigningTime::from_unix_seconds(SECOND_TIME).unwrap(),
        options,
    )
}

/// Co-signs with the P-256 signer and SHA-256.
fn try_co_sign(signature: &[u8], content: Option<Content<'_>>) -> Result<Vec<u8>, Error> {
    let pending = start(signature, content, "signer-ecdsa", ECDSA_SHA256, &options())?;
    let value = value("signer-ecdsa", &pending.data_to_sign()[0]);
    pending.complete(&[value])
}

fn co_sign(signature: &[u8], content: Option<Content<'_>>) -> Vec<u8> {
    try_co_sign(signature, content).unwrap()
}

/// Co-signs with the P-384 signer and SHA-384, a digest the first signer does not use.
fn co_sign_sha384(signature: &[u8], content: Option<Content<'_>>) -> Vec<u8> {
    let pending = start(
        signature,
        content,
        "signer-ecdsa-p384",
        ECDSA_SHA384,
        &Options::default(),
    )
    .unwrap();
    let value = value("signer-ecdsa-p384", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn signer_of(signature: &[u8], certificate: &Certificate) -> Signer {
    let decoded = cades::decode(signature).unwrap();
    let mut signers = decoded
        .signers()
        .iter()
        .filter(|s| s.certificate() == Some(certificate));
    let signer = signers.next().unwrap().clone();
    assert!(signers.next().is_none());
    signer
}

#[test]
fn the_second_signer_signs_the_embedded_content_with_its_own_choices() {
    let before = attached();
    let after = co_sign(&before, None);
    let decoded = cades::decode(&after).unwrap();
    assert_eq!(decoded.signers().len(), 2);
    assert_eq!(decoded.content(), Some(content().as_slice()));
    let first = signer_of(&after, &common::certificate("signer-rsa"));
    assert_eq!(first, cades::decode(&before).unwrap().signers()[0]);
    let second = signer_of(&after, &common::certificate("signer-ecdsa"));
    assert_eq!(
        second.message_digest(),
        Some(sha2::Sha256::digest(content()).as_slice())
    );
    assert_eq!(
        second.signing_time(),
        Some(SigningTime::from_unix_seconds(SECOND_TIME).unwrap())
    );
    assert_eq!(
        second.commitment_types(),
        [CommitmentTypeIndication::new(
            CommitmentType::ProofOfApproval
        )]
    );
    assert_eq!(
        second.signature_algorithm().oid().to_string(),
        "1.2.840.10045.4.3.2"
    );
    assert_der(&after);
}

#[test]
fn detached_content_is_given_as_bytes_or_as_a_digest() {
    let before = detached();
    let content = content();
    let digest = sha2::Sha256::digest(&content);
    let after = co_sign(&before, Some(Content::Detached(&content)));
    let decoded = cades::decode(&after).unwrap();
    assert_eq!(decoded.content(), None);
    assert_eq!(decoded.signers().len(), 2);
    let second = signer_of(&after, &common::certificate("signer-ecdsa"));
    assert_eq!(second.message_digest(), Some(digest.as_slice()));
    let by_digest = Content::Digest {
        algorithm: DigestAlgorithm::Sha256,
        digest: &digest,
    };
    assert_eq!(co_sign(&before, Some(by_digest)), after);
    assert_eq!(co_sign(&before, Some(Content::Attached(&content))), after);
}

#[test]
fn a_detached_signature_needs_its_content() {
    assert_eq!(try_co_sign(&detached(), None), Err(Error::MissingContent));
}

#[test]
fn a_digest_of_another_algorithm_or_length_is_refused() {
    let digest = |algorithm, digest| Some(Content::Digest { algorithm, digest });
    assert_eq!(
        try_co_sign(&detached(), digest(DigestAlgorithm::Sha384, &[0; 48])),
        Err(Error::DigestAlgorithmMismatch {
            given: DigestAlgorithm::Sha384,
            expected: DigestAlgorithm::Sha256,
        })
    );
    assert_eq!(
        try_co_sign(&detached(), digest(DigestAlgorithm::Sha256, &[0; 31])),
        Err(Error::DigestLength {
            algorithm: DigestAlgorithm::Sha256,
            expected: 32,
            actual: 31,
        })
    );
}

#[test]
fn content_the_first_signer_did_not_sign_is_refused() {
    let mismatch = |signature: &[u8], content| {
        for (signer, algorithm) in [
            ("signer-ecdsa", ECDSA_SHA256),
            ("signer-ecdsa-p384", ECDSA_SHA384),
        ] {
            let result = start(
                signature,
                Some(content),
                signer,
                algorithm,
                &Options::default(),
            );
            assert_eq!(result.unwrap_err(), Error::ContentMismatch);
        }
    };
    mismatch(&detached(), Content::Detached(b"other"));
    mismatch(&attached(), Content::Detached(b"other"));
    let other = sha2::Sha256::digest(b"other");
    let digest = Content::Digest {
        algorithm: DigestAlgorithm::Sha256,
        digest: &other,
    };
    assert_eq!(
        try_co_sign(&detached(), Some(digest)),
        Err(Error::ContentMismatch)
    );
    mismatch(&attached(), digest);
}

#[test]
fn every_earlier_signer_is_compared() {
    let other = sign_first(
        Content::Detached(b"other"),
        "signer-ecdsa-p384",
        ECDSA_SHA384,
    );
    let infos = [signer_infos(&detached()), signer_infos(&other)].concat();
    let both = with_signer_infos(&detached(), &infos);
    for content in [&content()[..], b"other"] {
        assert_eq!(
            try_co_sign(&both, Some(Content::Detached(content))),
            Err(Error::ContentMismatch)
        );
    }
}

#[test]
fn embedded_content_the_first_signer_did_not_sign_is_refused() {
    let altered = common::replace(&attached(), &content(), &vec![b'x'; content().len()]);
    assert_eq!(try_co_sign(&altered, None), Err(Error::ContentMismatch));
}

#[test]
fn the_embedded_content_may_also_be_given() {
    let content = content();
    let digest = sha2::Sha512::digest(&content);
    let expected = co_sign(&attached(), None);
    for given in [
        Content::Detached(&content),
        Content::Attached(&content),
        Content::Digest {
            algorithm: DigestAlgorithm::Sha512,
            digest: &digest,
        },
    ] {
        assert_eq!(co_sign(&attached(), Some(given)), expected);
    }
}

/// Signs with `SignerInfo` attributes of the mandatory kind only.
fn sign_first(content: Content<'_>, signer: &str, algorithm: SignatureAlgorithm) -> Vec<u8> {
    let pending = cades::sign(
        content,
        &common::certificate(signer),
        algorithm,
        SigningTime::from_unix_seconds(FIRST_TIME).unwrap(),
        &Options::default(),
    )
    .unwrap();
    let value = value(signer, &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

/// The documented limit: only a digest, and no signer digested with its algorithm.
#[test]
fn a_digest_no_signer_shares_is_taken_as_given() {
    let other = sha2::Sha384::digest(b"other");
    let digest = Content::Digest {
        algorithm: DigestAlgorithm::Sha384,
        digest: &other,
    };
    let after = co_sign_sha384(&detached(), Some(digest));
    let second = signer_of(&after, &common::certificate("signer-ecdsa-p384"));
    assert_eq!(second.message_digest(), Some(other.as_slice()));
}

/// The digest algorithm identifiers of the `SignedData`.
fn digest_algorithms(signature: &[u8]) -> Vec<Vec<u8>> {
    children(&signed_data(signature)[1])
}

#[test]
fn the_digest_algorithms_are_those_of_the_signers_once_each() {
    let sha256 = tlv(0x30, SHA256_TLV);
    let sha384 = tlv(0x30, SHA384_TLV);
    assert_eq!(
        digest_algorithms(&co_sign(&attached(), None)),
        [&sha256[..]]
    );
    let both = co_sign_sha384(&attached(), None);
    assert_eq!(digest_algorithms(&both), [&sha256[..], &sha384]);

    // the same algorithm with NULL parameters, as other programs write it
    let mut fields = signed_data(&attached());
    let with_null = tlv(0x30, &[SHA256_TLV, b"\x05\x00"].concat());
    fields[1] = tlv(0x31, &with_null);
    let after = co_sign(&content_info(&fields), None);
    assert_eq!(digest_algorithms(&after), [with_null]);
}

#[test]
fn certificates_are_added_without_duplicates() {
    let chain = |signer: &str| {
        let mut chain = vec![
            common::certificate_der(signer),
            common::certificate_der("intermediate"),
            common::certificate_der("signer-rsa"),
        ];
        chain.sort();
        chain
    };
    let with_chain = options().certificates(Certificates::Chain(vec![
        common::certificate("intermediate"),
        common::certificate("signer-rsa"),
    ]));
    let pending = start(&attached(), None, "signer-ecdsa", ECDSA_SHA256, &with_chain).unwrap();
    let value = value("signer-ecdsa", &pending.data_to_sign()[0]);
    let after = pending.complete(&[value]).unwrap();
    assert_eq!(children(&signed_data(&after)[3]), chain("signer-ecdsa"));

    let without = options().certificates(Certificates::None);
    let pending = start(&attached(), None, "signer-ecdsa", ECDSA_SHA256, &without).unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    let after = pending.complete(&[value]).unwrap();
    assert_eq!(signed_data(&after)[3], signed_data(&attached())[3]);
}

#[test]
fn earlier_signers_keep_their_bytes() {
    let unsigned = attribute(b"\x06\x02\x2a\x03", b"\x24\x80\x04\x01a\x00\x00");
    let mut fields = children(&signer_infos(&attached())[0]);
    let mut signed = children(&fields[3]);
    signed.reverse();
    fields[3] = tlv(0xa0, &signed.concat());
    let first = with_unsigned(&tlv(0x30, &fields.concat()), &unsigned);
    let before = with_signer_infos(&attached(), std::slice::from_ref(&first));
    let after = co_sign(&before, None);
    assert!(signer_infos(&after).contains(&first));
    let third = co_sign_sha384(&after, None);
    assert_eq!(signer_infos(&third).len(), 3);
    for info in signer_infos(&after) {
        assert!(signer_infos(&third).contains(&info));
    }
}

#[test]
fn the_versions_are_those_of_rfc_5652() {
    let after = co_sign(&attached(), None);
    assert_eq!(signed_data(&after)[0], [2, 1, 1]);
    for info in signer_infos(&after) {
        assert_eq!(children(&info)[0], [2, 1, 1]);
    }

    let mut info = children(&signer_infos(&attached())[0]);
    info[0] = vec![2, 1, 3];
    info[1] = tlv(0x80, b"key");
    let by_key = with_signer_infos(&attached(), &[tlv(0x30, &info.concat())]);
    assert_eq!(signed_data(&co_sign(&by_key, None))[0], [2, 1, 3]);
}

/// RFC 5652, section 5.3: `content-type` is the type in the `encapContentInfo`.
#[test]
fn the_signed_content_type_is_that_of_the_file() {
    let mut fields = signed_data(&attached());
    fields[2] = common::replace(
        &fields[2],
        &[ID_DATA_TLV, b"\xa0"].concat(),
        &[ID_TST_INFO_TLV, b"\xa0"].concat(),
    );
    let length = u8::try_from(fields[2].len() - 2).unwrap();
    fields[2][1] = length;
    let after = co_sign(&content_info(&fields), None);
    assert_eq!(signed_data(&after)[0], [2, 1, 3]);
    let second = signer_of(&after, &common::certificate("signer-ecdsa"));
    let content_type = second
        .signed_attribute("1.2.840.113549.1.9.3".parse().unwrap())
        .unwrap();
    assert_eq!(content_type.values(), [ID_TST_INFO_TLV]);
}

#[test]
fn a_signature_with_an_archive_time_stamp_is_refused() {
    let info = &signer_infos(&attached())[0];
    for archive in [
        &b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x1b"[..],
        b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x30",
        b"\x06\x06\x04\x00\x8d\x45\x02\x04",
    ] {
        let stamped = with_unsigned(info, &attribute(archive, b"\x04\x01x"));
        let countersigned = with_unsigned(info, &attribute(COUNTERSIGNATURE_TLV, &stamped));
        for info in [stamped, countersigned] {
            assert_eq!(
                try_co_sign(&with_signer_infos(&attached(), &[info]), None),
                Err(Error::ArchiveTimeStamp)
            );
        }
    }
}

#[test]
fn a_signature_that_does_not_decode_is_an_error() {
    assert!(matches!(
        try_co_sign(&attached()[1..], None),
        Err(Error::MalformedSignature(_))
    ));
}

#[test]
fn the_signature_value_is_checked_as_in_a_first_signature() {
    let pending = || start(&attached(), None, "signer-ecdsa", ECDSA_SHA256, &options()).unwrap();
    assert_eq!(
        pending().complete(&[]),
        Err(Error::SignatureValueCount {
            expected: 1,
            actual: 0
        })
    );
    assert!(matches!(
        pending().complete(&[SignatureValue::new(vec![0; 64])]),
        Err(Error::InvalidEcdsaSignature(_))
    ));
    let result = start(&attached(), None, "signer-ecdsa", RSA_SHA256, &options());
    assert!(matches!(result, Err(Error::AlgorithmMismatch { .. })));
}

/// `file` and a copy with the signing time of one signer changed.
fn assert_golden(file: &str, signature: &[u8], tampered_time: &[u8]) {
    common::assert_golden(&format!("cades/{file}.p7m"), signature);
    let at = signature
        .windows(tampered_time.len())
        .position(|w| w == tampered_time)
        .unwrap();
    let mut tampered = signature.to_vec();
    tampered[at + 3] = b'1';
    common::assert_golden(&format!("cades/{file}-tampered.p7m"), &tampered);
}

#[test]
fn co_signatures_match_the_golden_vectors() {
    let signature = co_sign(&attached(), None);
    assert_golden("bb-attached-rsa-cosign-ecdsa", &signature, b"2610211300");
    let content = content();
    let signature = co_sign_sha384(&detached(), Some(Content::Detached(&content)));
    assert_golden(
        "bb-detached-rsa-cosign-ecdsa-p384",
        &signature,
        b"2610211200",
    );
}

#[test]
fn autofirma_signatures_are_co_signed() {
    let content = common::read("pki/content.txt");
    for (file, signer, algorithm) in [
        ("attached-rsa", "signer-ecdsa", ECDSA_SHA256),
        ("attached-ecdsa", "signer-rsa", RSA_SHA256),
        ("attached-rsa-age", "signer-ecdsa", ECDSA_SHA256),
        ("attached-ecdsa-age", "signer-rsa", RSA_SHA256),
        ("detached-rsa", "signer-ecdsa", ECDSA_SHA256),
        ("detached-ecdsa", "signer-rsa", RSA_SHA256),
        ("cosign-ecdsa-rsa", "signer-ecdsa-p384", ECDSA_SHA384),
        ("countersign-ecdsa-by-rsa", "signer-rsa", RSA_SHA256),
    ] {
        let before = common::read(&format!("autofirma/{file}.p7s"));
        let earlier = cades::decode(&before).unwrap();
        let detached = earlier.content().is_none();
        let given = detached.then_some(Content::Detached(&content));
        let sign = |signature: &[u8]| {
            let pending = start(signature, given, signer, algorithm, &Options::default()).unwrap();
            let value = value(signer, &pending.data_to_sign()[0]);
            pending.complete(&[value]).unwrap()
        };
        let after = sign(&before);
        let infos = signer_infos(&after);
        assert_eq!(infos.len(), earlier.signers().len() + 1, "{file}");
        for info in signer_infos(&before) {
            assert!(infos.contains(&info), "{file}");
        }
        if earlier
            .signers()
            .iter()
            .all(|s| s.unsigned_attributes().is_empty())
        {
            let ber = common::indefinite(&before, &common::certificates());
            assert_eq!(sign(&ber), after, "{file}");
        }
        common::assert_golden(&format!("cades/autofirma-{file}-cosign.p7m"), &after);
        if detached {
            assert_eq!(
                start(
                    &before,
                    Some(Content::Detached(b"other")),
                    signer,
                    algorithm,
                    &Options::default()
                )
                .unwrap_err(),
                Error::ContentMismatch
            );
        }
    }
}

#[test]
fn a_signature_streamed_by_openssl_is_co_signed_in_der() {
    let before = common::read("pki/cades-bb-ber.p7m");
    let after = co_sign(&before, None);
    let earlier = cades::decode(&before).unwrap();
    let decoded = cades::decode(&after).unwrap();
    assert_eq!(decoded.content(), earlier.content());
    assert_eq!(
        signer_of(&after, &common::certificate("signer-rsa")),
        earlier.signers()[0]
    );
    common::assert_golden("cades/openssl-ber-cosign.p7m", &after);
}

#[test]
fn a_co_signer_with_two_commitment_types_is_refused() {
    let options = options().commitment_type(CommitmentTypeIndication::new(
        CommitmentType::ProofOfOrigin,
    ));
    let result = start(&attached(), None, "signer-ecdsa", ECDSA_SHA256, &options);
    assert_eq!(result.err(), Some(Error::SeveralCommitmentTypes));
}
