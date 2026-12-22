//! CAdES signatures with the hash functions rades reads and does not sign with.

use der::Encode;
use rades::cades::{self, Content, Options};
use rades::{DigestAlgorithm, ObjectIdentifier, SignatureAlgorithm, SigningTime};
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Pkcs1v15Sign, PrivateKey, Pss};
use sha2::Digest;

use super::cms::{
    attribute, children, content_info, signed_data, signer_infos, tlv, with_signer_infos,
};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const CMS_ALGORITHM_PROTECTION: &str = "1.2.840.113549.1.9.52";
const RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
const MGF1: &str = "1.2.840.113549.1.1.8";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_384,
    Sha3_512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Pkcs1,
    Pss,
    Ecdsa,
}

impl Hash {
    pub fn oid(self) -> &'static str {
        match self {
            Self::Md5 => "1.2.840.113549.2.5",
            Self::Sha1 => "1.3.14.3.2.26",
            Self::Sha224 => "2.16.840.1.101.3.4.2.4",
            Self::Sha256 => "2.16.840.1.101.3.4.2.1",
            Self::Sha384 => "2.16.840.1.101.3.4.2.2",
            Self::Sha512 => "2.16.840.1.101.3.4.2.3",
            Self::Sha3_256 => "2.16.840.1.101.3.4.2.8",
            Self::Sha3_384 => "2.16.840.1.101.3.4.2.9",
            Self::Sha3_512 => "2.16.840.1.101.3.4.2.10",
        }
    }

    pub fn digest(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Md5 => md5::Md5::digest(bytes).to_vec(),
            Self::Sha1 => sha1::Sha1::digest(bytes).to_vec(),
            Self::Sha224 => sha2::Sha224::digest(bytes).to_vec(),
            Self::Sha256 => sha2::Sha256::digest(bytes).to_vec(),
            Self::Sha384 => sha2::Sha384::digest(bytes).to_vec(),
            Self::Sha512 => sha2::Sha512::digest(bytes).to_vec(),
            Self::Sha3_256 => sha3::Sha3_256::digest(bytes).to_vec(),
            Self::Sha3_384 => sha3::Sha3_384::digest(bytes).to_vec(),
            Self::Sha3_512 => sha3::Sha3_512::digest(bytes).to_vec(),
        }
    }

    fn with_rsa(self) -> &'static str {
        match self {
            Self::Md5 => "1.2.840.113549.1.1.4",
            Self::Sha1 => "1.2.840.113549.1.1.5",
            Self::Sha224 => "1.2.840.113549.1.1.14",
            Self::Sha256 => "1.2.840.113549.1.1.11",
            _ => panic!("no RSA with {self:?} here"),
        }
    }

    fn with_ecdsa(self) -> &'static str {
        match self {
            Self::Md5 => panic!("no ECDSA with MD5"),
            Self::Sha1 => "1.2.840.10045.4.1",
            Self::Sha224 => "1.2.840.10045.4.3.1",
            Self::Sha256 => "1.2.840.10045.4.3.2",
            Self::Sha384 => "1.2.840.10045.4.3.3",
            Self::Sha512 => "1.2.840.10045.4.3.4",
            Self::Sha3_256 => "2.16.840.1.101.3.4.3.10",
            Self::Sha3_384 => "2.16.840.1.101.3.4.3.11",
            Self::Sha3_512 => "2.16.840.1.101.3.4.3.12",
        }
    }
}

pub fn oid(text: &str) -> Vec<u8> {
    ObjectIdentifier::new_unwrap(text).to_der().unwrap()
}

/// An `AlgorithmIdentifier` with NULL parameters.
pub fn identifier(text: &str) -> Vec<u8> {
    tlv(0x30, &[oid(text), tlv(0x05, b"")].concat())
}

fn signature_identifier(scheme: Scheme, hash: Hash) -> Vec<u8> {
    match scheme {
        Scheme::Pkcs1 => identifier(hash.with_rsa()),
        Scheme::Ecdsa => tlv(0x30, &oid(hash.with_ecdsa())),
        // Every parameter has its default, SHA-1 and a salt of 20 bytes.
        Scheme::Pss if hash == Hash::Sha1 => tlv(0x30, &[oid(RSASSA_PSS), tlv(0x30, b"")].concat()),
        Scheme::Pss => {
            let mask = [oid(MGF1), identifier(hash.oid())].concat();
            let salt_len = u8::try_from(hash.digest(b"").len()).unwrap();
            let parameters = [
                tlv(0xa0, &identifier(hash.oid())),
                tlv(0xa1, &tlv(0x30, &mask)),
                tlv(0xa2, &tlv(0x02, &[salt_len])),
            ];
            tlv(
                0x30,
                &[oid(RSASSA_PSS), tlv(0x30, &parameters.concat())].concat(),
            )
        }
    }
}

pub fn signature_value(signer: &str, scheme: Scheme, hash: Hash, bytes: &[u8]) -> Vec<u8> {
    use rand_chacha::rand_core::SeedableRng;
    let digest = hash.digest(bytes);
    if scheme == Scheme::Ecdsa {
        return super::sign_ecdsa_prehash(signer, &digest);
    }
    let pem = std::fs::read_to_string(super::path(&format!("pki/{signer}.key"))).unwrap();
    let key = PrivateKey::from_pkcs8_pem(&pem).unwrap();
    let digest_info = tlv(0x30, &[identifier(hash.oid()), tlv(0x04, &digest)].concat());
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0);
    match (scheme, hash) {
        (Scheme::Pkcs1, _) => key.sign(Pkcs1v15Sign::new_unprefixed(), &digest_info),
        (_, Hash::Sha1) => key.sign_with_rng(&mut rng, Pss::<sha1::Sha1>::new(), &digest),
        (_, Hash::Sha224) => key.sign_with_rng(&mut rng, Pss::<sha2::Sha224>::new(), &digest),
        (_, Hash::Sha256) => key.sign_with_rng(&mut rng, Pss::<sha2::Sha256>::new(), &digest),
        (_, Hash::Sha384) => key.sign_with_rng(&mut rng, Pss::<sha2::Sha384>::new(), &digest),
        (_, Hash::Sha512) => key.sign_with_rng(&mut rng, Pss::<sha2::Sha512>::new(), &digest),
        (_, Hash::Sha3_256) => key.sign_with_rng(&mut rng, Pss::<sha3::Sha3_256>::new(), &digest),
        (_, Hash::Sha3_384) => key.sign_with_rng(&mut rng, Pss::<sha3::Sha3_384>::new(), &digest),
        (_, Hash::Sha3_512) => key.sign_with_rng(&mut rng, Pss::<sha3::Sha3_512>::new(), &digest),
        (_, Hash::Md5) => panic!("no RSA-PSS with MD5"),
    }
    .unwrap()
}

/// An attached CAdES signature of `content` by `signer`, whatever its hash.
pub fn sign(signer: &str, scheme: Scheme, hash: Hash, content: &[u8]) -> Vec<u8> {
    let algorithm = match scheme {
        Scheme::Pkcs1 | Scheme::Pss => SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        Scheme::Ecdsa => SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
    };
    let pending = cades::sign(
        Content::Attached(content),
        &super::certificate(signer),
        algorithm,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &Options::default(),
    )
    .unwrap();
    let value = match scheme {
        Scheme::Ecdsa => super::sign_ecdsa(signer, &pending.data_to_sign()[0]),
        _ => super::sign_rsa_pkcs1(signer, &pending.data_to_sign()[0]),
    };
    let signature = pending.complete(&[value]).unwrap();
    let digest = attribute(&oid(MESSAGE_DIGEST), &tlv(0x04, &hash.digest(content)));
    resign(&signature, signer, scheme, hash, |attributes| {
        attributes.retain(|a| {
            ![oid(MESSAGE_DIGEST), oid(CMS_ALGORITHM_PROTECTION)].contains(&children(a)[0])
        });
        attributes.push(digest);
    })
}

/// The signature of one signer with its signed attributes edited, signed again with `hash`.
pub fn resign(
    signature: &[u8],
    signer: &str,
    scheme: Scheme,
    hash: Hash,
    edit: impl FnOnce(&mut Vec<Vec<u8>>),
) -> Vec<u8> {
    let mut info = children(&signer_infos(signature)[0]);
    let mut attributes = children(&info[3]);
    edit(&mut attributes);
    attributes.sort();
    let covered = attributes.concat();
    info[2] = identifier(hash.oid());
    info[3] = tlv(0xa0, &covered);
    info[4] = signature_identifier(scheme, hash);
    let value = signature_value(signer, scheme, hash, &tlv(0x31, &covered));
    info[5] = tlv(0x04, &value);
    let mut fields = signed_data(signature);
    fields[1] = tlv(0x31, &identifier(hash.oid()));
    *fields.last_mut().unwrap() = tlv(0x31, &tlv(0x30, &info.concat()));
    content_info(&fields)
}

/// An attached signature of `content` without signed attributes, so its value covers the content.
pub fn sign_without_attributes(
    signer: &str,
    scheme: Scheme,
    hash: Hash,
    content: &[u8],
) -> Vec<u8> {
    let signature = sign(signer, scheme, hash, content);
    let mut info = children(&signer_infos(&signature)[0]);
    info[5] = tlv(0x04, &signature_value(signer, scheme, hash, content));
    info.remove(3);
    with_signer_infos(&signature, &[tlv(0x30, &info.concat())])
}
