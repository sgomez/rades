//! Round trip: whatever goes into a CAdES B-B through the two phases comes back out of `decode`.

use crate::common;
#[path = "cades_roundtrip/countersign.rs"]
mod countersign;
#[path = "cades_roundtrip/strategies.rs"]
mod strategies;

use der::asn1::{Any, ObjectIdentifier, OctetString, Utf8StringRef};
use der::{Decode, Encode, Reader, SliceReader};
use ecdsa::signature::hazmat::PrehashVerifier;
use proptest::prelude::*;
use proptest::sample::Index;
use rades::cades::{
    self, Certificates, Content, ContentHints, ContentReference, DecodedSignature, Options,
    PendingSignature, SigningCertificate,
};
use rades::{
    DataToSign, DigestAlgorithm, SignatureAlgorithm, SignaturePolicy, SignatureValue,
    SignerAttributesV2, SigningTime,
};
use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Sign, Pss, PublicKey};
use sha2::Digest as _;
use strategies::{Case, case, countersigner};

pub(crate) const SIGNERS: [&str; 4] = [
    "signer-rsa",
    "signer-ecdsa",
    "signer-ecdsa-p384",
    "signer-ecdsa-p521",
];
pub(crate) const DIGESTS: [DigestAlgorithm; 6] = [
    DigestAlgorithm::Sha256,
    DigestAlgorithm::Sha384,
    DigestAlgorithm::Sha512,
    DigestAlgorithm::Sha3_256,
    DigestAlgorithm::Sha3_384,
    DigestAlgorithm::Sha3_512,
];
/// Per digest: its OID, then the OIDs of RSA PKCS#1 v1.5 and ECDSA with it.
pub(crate) const OIDS: [(&str, &str, &str); 6] = [
    (
        "2.16.840.1.101.3.4.2.1",
        "1.2.840.113549.1.1.11",
        "1.2.840.10045.4.3.2",
    ),
    (
        "2.16.840.1.101.3.4.2.2",
        "1.2.840.113549.1.1.12",
        "1.2.840.10045.4.3.3",
    ),
    (
        "2.16.840.1.101.3.4.2.3",
        "1.2.840.113549.1.1.13",
        "1.2.840.10045.4.3.4",
    ),
    (
        "2.16.840.1.101.3.4.2.8",
        "2.16.840.1.101.3.4.3.14",
        "2.16.840.1.101.3.4.3.10",
    ),
    (
        "2.16.840.1.101.3.4.2.9",
        "2.16.840.1.101.3.4.3.15",
        "2.16.840.1.101.3.4.3.11",
    ),
    (
        "2.16.840.1.101.3.4.2.10",
        "2.16.840.1.101.3.4.3.16",
        "2.16.840.1.101.3.4.3.12",
    ),
];
/// The P-521 prehash signer of the test helpers rejects digests under 33 bytes.
pub(crate) const P521: usize = 3;
pub(crate) const SHORT_DIGESTS: [usize; 2] = [0, 3];
const ID_RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
const MIME_TYPE: &str = "0.4.0.1733.2.1";
const CONTENT_HINTS: &str = "1.2.840.113549.1.9.16.2.4";
const CONTENT_IDENTIFIER: &str = "1.2.840.113549.1.9.16.2.7";
const CONTENT_REFERENCE: &str = "1.2.840.113549.1.9.16.2.10";

fn oid(text: &str) -> ObjectIdentifier {
    ObjectIdentifier::new_unwrap(text)
}

fn hash(digest: DigestAlgorithm, data: &[u8]) -> Vec<u8> {
    match digest {
        DigestAlgorithm::Sha256 => sha2::Sha256::digest(data).to_vec(),
        DigestAlgorithm::Sha384 => sha2::Sha384::digest(data).to_vec(),
        DigestAlgorithm::Sha512 => sha2::Sha512::digest(data).to_vec(),
        DigestAlgorithm::Sha3_256 => sha3::Sha3_256::digest(data).to_vec(),
        DigestAlgorithm::Sha3_384 => sha3::Sha3_384::digest(data).to_vec(),
        DigestAlgorithm::Sha3_512 => sha3::Sha3_512::digest(data).to_vec(),
        _ => unreachable!(),
    }
}

/// The children of a DER `SEQUENCE`, each as its full encoding.
fn children(sequence: &[u8]) -> Vec<Vec<u8>> {
    let any = Any::from_der(sequence).unwrap();
    let mut reader = SliceReader::new(any.value()).unwrap();
    let mut out = Vec::new();
    while !reader.is_finished() {
        out.push(Any::decode(&mut reader).unwrap().to_der().unwrap());
    }
    out
}

fn octets(der: &[u8]) -> Vec<u8> {
    OctetString::from_der(der).unwrap().into_bytes().into_vec()
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = vec![tag];
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap());
    } else {
        out.extend([0x81, u8::try_from(len).unwrap()]);
    }
    out.extend_from_slice(content);
    out
}

/// RFC 4055 `RSASSA-PSS-params`: hash and MGF1 with NULL parameters, salt as long as the digest.
fn pss_params(digest_oid: &str, salt_len: usize) -> Vec<u8> {
    let mut hash = oid(digest_oid).to_der().unwrap();
    hash.extend([5, 0]);
    let hash = der_wrap(0x30, &hash);
    let mut mgf1 = oid("1.2.840.113549.1.1.8").to_der().unwrap();
    mgf1.extend(&hash);
    let mut body = der_wrap(0xa0, &hash);
    body.extend(der_wrap(0xa1, &der_wrap(0x30, &mgf1)));
    body.extend(der_wrap(
        0xa2,
        &der_wrap(0x02, &[u8::try_from(salt_len).unwrap()]),
    ));
    der_wrap(0x30, &body)
}

/// PKCS#1 v1.5 `DigestInfo`, built here from the digest's OID.
fn digest_info(digest_oid: &str, hash: &[u8]) -> Vec<u8> {
    let mut algorithm = oid(digest_oid).to_der().unwrap();
    algorithm.extend([5, 0]);
    let mut body = der_wrap(0x30, &algorithm);
    body.extend(der_wrap(0x04, hash));
    der_wrap(0x30, &body)
}

fn verify(
    signer: &str,
    algorithm: SignatureAlgorithm,
    digest_oid: &str,
    hash: &[u8],
    value: &[u8],
) {
    let spki = common::certificate_spki(signer);
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15(_) => {
            PublicKey::from_public_key_der(&spki)
                .unwrap()
                .verify(
                    Pkcs1v15Sign::new_unprefixed(),
                    &digest_info(digest_oid, hash),
                    value,
                )
                .unwrap();
        }
        SignatureAlgorithm::RsaPss(digest) => {
            let key = PublicKey::from_public_key_der(&spki).unwrap();
            macro_rules! pss {
                ($hash:ty) => {
                    key.verify(Pss::<$hash>::new(), hash, value)
                };
            }
            match digest {
                DigestAlgorithm::Sha256 => pss!(sha2::Sha256),
                DigestAlgorithm::Sha384 => pss!(sha2::Sha384),
                DigestAlgorithm::Sha512 => pss!(sha2::Sha512),
                DigestAlgorithm::Sha3_256 => pss!(sha3::Sha3_256),
                DigestAlgorithm::Sha3_384 => pss!(sha3::Sha3_384),
                DigestAlgorithm::Sha3_512 => pss!(sha3::Sha3_512),
                _ => unreachable!(),
            }
            .unwrap();
        }
        SignatureAlgorithm::Ecdsa(_) => {
            let point = common::certificate_point(signer);
            macro_rules! check {
                ($curve:ident) => {{
                    let key = $curve::ecdsa::VerifyingKey::from_sec1_bytes(&point).unwrap();
                    let signature = $curve::ecdsa::Signature::from_der(value).unwrap();
                    key.verify_prehash(hash, &signature).unwrap();
                }};
            }
            match signer {
                "signer-ecdsa" => check!(p256),
                "signer-ecdsa-p384" => check!(p384),
                _ => check!(p521),
            }
        }
        _ => unreachable!(),
    }
}

fn options(case: &Case) -> Options {
    let mut options = Options::default();
    if let Some(mime_type) = &case.mime_type {
        options = options.mime_type(mime_type.clone());
    }
    if let Some((description, content_type)) = &case.hints {
        options = options.content_hints(ContentHints::new(description.clone(), *content_type));
    }
    if let Some(identifier) = &case.identifier {
        options = options.content_identifier(identifier.clone());
    }
    if let Some((content_type, identifier, originator)) = &case.reference {
        options = options.content_reference(ContentReference {
            content_type: *content_type,
            signed_content_identifier: identifier.clone(),
            originator_signature_value: originator.clone(),
        });
    }
    if let Some(policy) = &case.policy {
        options = options.signature_policy(policy.clone());
    }
    if let Some(commitment) = &case.commitment {
        options = options.commitment_type(commitment.clone());
    }
    if let Some(location) = &case.location {
        options = options.signer_location(location.clone());
    }
    if let Some(roles) = &case.roles {
        options = options.signer_attributes(SignerAttributesV2::claimed_roles(roles.clone()));
    }
    options.certificates(match case.certificates {
        0 => Certificates::Signer,
        1 => Certificates::Chain(vec![
            common::certificate("intermediate"),
            common::certificate("root"),
        ]),
        _ => Certificates::None,
    })
}

fn check_hints(expected: Option<&(Option<String>, ObjectIdentifier)>, found: Option<Vec<u8>>) {
    match (expected, found) {
        (None, None) => {}
        (Some((description, content_type)), Some(der)) => {
            let parts = children(&der);
            let kind = if let Some(text) = description {
                assert_eq!(parts.len(), 2);
                let decoded = Utf8StringRef::from_der(&parts[0]).unwrap();
                assert_eq!(decoded.as_str(), text);
                &parts[1]
            } else {
                assert_eq!(parts.len(), 1);
                &parts[0]
            };
            assert_eq!(ObjectIdentifier::from_der(kind).unwrap(), *content_type);
        }
        (expected, found) => panic!("content-hints: expected {expected:?}, found {found:?}"),
    }
}

fn check_reference(
    expected: Option<&(ObjectIdentifier, Vec<u8>, Vec<u8>)>,
    found: Option<Vec<u8>>,
) {
    match (expected, found) {
        (None, None) => {}
        (Some((content_type, identifier, originator)), Some(der)) => {
            let parts = children(&der);
            assert_eq!(parts.len(), 3);
            assert_eq!(
                ObjectIdentifier::from_der(&parts[0]).unwrap(),
                *content_type
            );
            assert_eq!(&octets(&parts[1]), identifier);
            assert_eq!(&octets(&parts[2]), originator);
        }
        (expected, found) => panic!("content-reference: expected {expected:?}, found {found:?}"),
    }
}

fn check_claims(case: &Case, info: &cades::Signer) {
    assert_eq!(
        info.signature_policy(),
        case.policy.clone().map(SignaturePolicy::from).as_ref()
    );
    assert_eq!(info.signature_policy_store(), case.store.as_ref());
    assert_eq!(info.commitment_types(), case.commitment.as_slice());
    assert_eq!(info.signer_location(), case.location.as_ref());
    assert_eq!(
        info.signer_attributes().map(SignerAttributesV2::roles),
        case.roles.as_deref()
    );
}

/// The algorithm of a case, with the identifier and parameters that encode it.
fn algorithm(case: &Case) -> (SignatureAlgorithm, &'static str, Option<Vec<u8>>) {
    let digest = DIGESTS[case.digest];
    let (digest_oid, rsa_oid, ecdsa_oid) = OIDS[case.digest];
    match (case.signer, case.pss) {
        (0, false) => (
            SignatureAlgorithm::RsaPkcs1v15(digest),
            rsa_oid,
            Some(vec![5, 0]),
        ),
        (0, true) => (
            SignatureAlgorithm::RsaPss(digest),
            ID_RSASSA_PSS,
            Some(pss_params(digest_oid, hash(digest, &[]).len())),
        ),
        _ => (SignatureAlgorithm::Ecdsa(digest), ecdsa_oid, None),
    }
}

/// A signer of a signature: what it claimed, and what its key signed and returned.
struct Signed<'a> {
    case: &'a Case,
    data: DataToSign,
    value: SignatureValue,
}

impl<'a> Signed<'a> {
    fn value(case: &'a Case, data: &DataToSign) -> Self {
        let signer = SIGNERS[case.signer];
        let value = match data.algorithm() {
            SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1(signer, data),
            SignatureAlgorithm::RsaPss(_) => common::sign_rsa_pss(signer, data),
            _ => common::sign_ecdsa(signer, data),
        };
        Self {
            case,
            data: data.clone(),
            value,
        }
    }

    /// The signature of `pending`, with the policy store of the case.
    fn complete(case: &'a Case, pending: PendingSignature) -> (Vec<u8>, Self) {
        let entry = Self::value(case, &pending.data_to_sign()[0]);
        let mut signature = pending
            .complete(std::slice::from_ref(&entry.value))
            .unwrap();
        if let Some(store) = &case.store {
            let position = entry.position(&cades::decode(&signature).unwrap());
            let signer = cades::SignerPath::signer(position);
            signature = cades::add_signature_policy_store(&signature, &signer, store).unwrap();
        }
        (signature, entry)
    }

    fn position(&self, decoded: &DecodedSignature) -> usize {
        let is_mine =
            |s: &cades::Signer| SignatureValue::new(s.signature_value().to_vec()) == self.value;
        decoded.signers().iter().position(is_mine).unwrap()
    }
}

fn time(case: &Case) -> SigningTime {
    SigningTime::from_unix_seconds(case.signing_time).unwrap()
}

fn sign(first: &Case) -> (Vec<u8>, Signed<'_>) {
    let content = first.content.as_slice();
    let pending = cades::sign(
        if first.attached {
            Content::Attached(content)
        } else {
            Content::Detached(content)
        },
        &common::certificate(SIGNERS[first.signer]),
        algorithm(first).0,
        time(first),
        &options(first),
    )
    .unwrap();
    Signed::complete(first, pending)
}

/// `first` signs its content and each of `others` co-signs it.
fn round_trip(first: &Case, others: &[Case]) {
    let content = first.content.as_slice();
    let (mut signature, entry) = sign(first);
    let mut signers = vec![entry];
    for case in others {
        let digest = hash(DIGESTS[case.digest], content);
        let given = match (first.attached, case.attached) {
            (true, _) => None,
            (false, true) => Some(Content::Detached(content)),
            (false, false) => Some(Content::Digest {
                algorithm: DIGESTS[case.digest],
                digest: &digest,
            }),
        };
        let pending = cades::co_sign(
            &signature,
            given,
            &common::certificate(SIGNERS[case.signer]),
            algorithm(case).0,
            time(case),
            &options(case),
        )
        .unwrap();
        let entry;
        (signature, entry) = Signed::complete(case, pending);
        signers.push(entry);
    }
    let decoded = cades::decode(&signature).unwrap();

    assert_eq!(decoded.content(), first.attached.then_some(content));
    assert_eq!(decoded.signers().len(), signers.len());
    for entry in &signers {
        let info = &decoded.signers()[entry.position(&decoded)];
        check_signer(entry, info, content, is_embedded(entry.case, &signers));
    }
}

fn is_embedded(case: &Case, signers: &[Signed<'_>]) -> bool {
    signers
        .iter()
        .any(|s| s.case.signer == case.signer && s.case.certificates != 2)
}

fn check_signer(entry: &Signed<'_>, info: &cades::Signer, content: &[u8], embedded: bool) {
    let case = entry.case;
    let signer = SIGNERS[case.signer];
    let digest = DIGESTS[case.digest];
    let digest_oid = OIDS[case.digest].0;
    let (algorithm, signature_oid, signature_parameters) = algorithm(case);
    assert_eq!(info.digest_algorithm().oid(), oid(digest_oid));
    assert_eq!(info.signature_algorithm().oid(), oid(signature_oid));
    assert_eq!(
        info.signature_algorithm().parameters(),
        signature_parameters.as_deref()
    );
    assert_eq!(
        info.message_digest(),
        Some(hash(digest, content).as_slice())
    );
    assert_eq!(
        info.signing_time(),
        Some(SigningTime::from_unix_seconds(case.signing_time).unwrap())
    );

    let Some(SigningCertificate::V2(ids)) = info.signing_certificate() else {
        panic!("signing-certificate-v2 expected")
    };
    let [id] = ids.as_slice() else {
        panic!("one certificate expected")
    };
    assert_eq!(id.hash(), hash(digest, &common::certificate_der(signer)));

    assert_eq!(
        info.certificate(),
        embedded.then(|| common::certificate(signer)).as_ref()
    );

    let single = |text: &str| {
        info.signed_attribute(oid(text)).map(|a| {
            assert_eq!(a.values().len(), 1);
            a.values()[0].clone()
        })
    };
    assert_eq!(
        single(MIME_TYPE),
        case.mime_type
            .as_ref()
            .map(|m| Utf8StringRef::new(m).unwrap().to_der().unwrap())
    );
    check_hints(case.hints.as_ref(), single(CONTENT_HINTS));
    assert_eq!(
        single(CONTENT_IDENTIFIER).map(|der| octets(&der)),
        case.identifier
    );
    check_reference(case.reference.as_ref(), single(CONTENT_REFERENCE));

    check_claims(case, info);

    verify(
        signer,
        algorithm,
        digest_oid,
        &hash(digest, entry.data.bytes()),
        info.signature_value(),
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn what_goes_into_a_signature_comes_back_out(case in case()) {
        round_trip(&case, &[]);
    }

    #[test]
    fn what_goes_into_co_signatures_comes_back_out(
        first in case(),
        others in prop::collection::vec(case(), 1..4),
    ) {
        round_trip(&first, &others);
    }

    #[test]
    fn what_goes_into_countersignatures_comes_back_out(
        first in case(),
        others in prop::collection::vec(
            (countersigner(), prop::collection::vec(any::<Index>(), 1..4)),
            1..4,
        ),
    ) {
        countersign::round_trip(&first, &others);
    }
}
