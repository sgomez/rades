use super::{Content, Options, PendingSignature, Profile, sign_with_profile};
use crate::{Certificate, DigestAlgorithm, SignatureAlgorithm, SignatureValue, SigningTime};

const SIGNING_TIME: u64 = 1_792_584_000;
const SIGNING_TIME_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05];
const ALGORITHM_PROTECTION_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x34];

fn certificate(pem: &str) -> Certificate {
    Certificate::from_pem(pem).unwrap()
}

fn rsa() -> Certificate {
    certificate(include_str!("../../tests/pki/signer-rsa.crt"))
}

fn pending(
    profile: Profile,
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
) -> PendingSignature {
    sign_with_profile(
        profile,
        Content::Detached(b"content"),
        certificate,
        algorithm,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &Options::default(),
    )
    .unwrap()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn rsa_value() -> SignatureValue {
    SignatureValue::new(vec![0x55; 384])
}

#[test]
fn a_pdf_signature_has_neither_signing_time_nor_algorithm_protection() {
    let pending = pending(
        Profile::Pdf,
        &rsa(),
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
    );
    let cms = pending.complete(&[rsa_value()]).unwrap();
    assert!(!contains(&cms, SIGNING_TIME_OID));
    assert!(!contains(&cms, ALGORITHM_PROTECTION_OID));
}

#[test]
fn a_cades_signature_has_both() {
    let pending = pending(
        Profile::Cades,
        &rsa(),
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
    );
    let cms = pending.complete(&[rsa_value()]).unwrap();
    assert!(contains(&cms, SIGNING_TIME_OID));
    assert!(contains(&cms, ALGORITHM_PROTECTION_OID));
}

/// `r` and `s` of `order_len` bytes with the top bit set: the longest DER value.
fn longest_ecdsa(order_len: usize) -> Vec<u8> {
    let integer = [
        &[0x02, u8::try_from(order_len + 1).unwrap(), 0x00][..],
        &vec![0xff; order_len],
    ]
    .concat();
    let body = [integer.clone(), integer].concat();
    let header = if body.len() < 128 {
        vec![0x30, u8::try_from(body.len()).unwrap()]
    } else {
        vec![0x30, 0x81, u8::try_from(body.len()).unwrap()]
    };
    [header, body].concat()
}

/// The shortest valid one: `r = s = 1`.
const SHORTEST_ECDSA: &[u8] = &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];

fn assert_max_len(certificate: &Certificate, algorithm: SignatureAlgorithm, longest: &[u8]) {
    for profile in [Profile::Cades, Profile::Pdf] {
        let max = pending(profile, certificate, algorithm).max_len().unwrap();
        let cms = pending(profile, certificate, algorithm)
            .complete(&[SignatureValue::new(longest.to_vec())])
            .unwrap();
        assert_eq!(cms.len(), max);
    }
}

#[test]
fn the_maximum_holds_for_rsa() {
    assert_max_len(
        &rsa(),
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        &[0x55; 384],
    );
}

#[test]
fn the_maximum_holds_for_rsa_pss() {
    assert_max_len(
        &rsa(),
        SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha256),
        &[0x55; 384],
    );
}

#[test]
fn the_maximum_holds_for_ecdsa_on_every_curve() {
    let curves = [
        (include_str!("../../tests/pki/signer-ecdsa.crt"), 32),
        (include_str!("../../tests/pki/signer-ecdsa-p384.crt"), 48),
        (include_str!("../../tests/pki/signer-ecdsa-p521.crt"), 66),
    ];
    for (pem, order_len) in curves {
        let certificate = certificate(pem);
        let algorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
        assert_max_len(&certificate, algorithm, &longest_ecdsa(order_len));
        let shortest = pending(Profile::Pdf, &certificate, algorithm)
            .complete(&[SignatureValue::new(SHORTEST_ECDSA.to_vec())])
            .unwrap();
        let max = pending(Profile::Pdf, &certificate, algorithm)
            .max_len()
            .unwrap();
        assert!(shortest.len() < max);
    }
}
