//! Test PKI, test keys and golden vectors shared by the integration tests.

pub mod cms;
pub mod countersign;
pub mod crl;
pub mod deflate;
pub mod encrypted;
pub mod foreign;
pub mod issue;
pub mod legacy;
pub mod mutation;
pub mod ocsp;
pub mod pades;
pub mod pdf;
pub mod plain_xmldsig;
pub mod revocation;
pub mod token;
pub mod tsa;
pub mod xades;
pub mod xmldsig;
pub mod zip;

use std::path::PathBuf;

use rades::{Certificate, Crl, DataToSign, DigestAlgorithm, SignatureValue};
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Pkcs1v15Sign, PrivateKey, Pss};

const SHA256_DIGEST_INFO: &[u8] =
    b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20";

pub fn path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(relative)
}

pub fn read(relative: &str) -> Vec<u8> {
    std::fs::read(path(relative)).unwrap()
}

pub fn certificate(signer: &str) -> Certificate {
    let pem = std::fs::read_to_string(path(&format!("pki/{signer}.crt"))).unwrap();
    Certificate::from_pem(&pem).unwrap()
}

pub fn certificate_der(signer: &str) -> Vec<u8> {
    let pem = std::fs::read_to_string(path(&format!("pki/{signer}.crt"))).unwrap();
    der::pem::decode_vec(pem.as_bytes()).unwrap().1
}

pub fn crl(relative: &str) -> Crl {
    Crl::from_der(&read(relative)).unwrap()
}

/// The CRLs of the CAs of the test PKI, which revoke nothing, for every signature under them.
pub fn standing_crls() -> [Crl; 3] {
    ["root", "intermediate", "intermediate-ed25519"].map(|ca| crl(&format!("pki/{ca}.crl")))
}

/// The DER `SubjectPublicKeyInfo` of the signer's certificate.
pub fn certificate_spki(signer: &str) -> Vec<u8> {
    use der::{Decode, Encode};
    x509_cert::Certificate::from_der(&certificate_der(signer))
        .unwrap()
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .unwrap()
}

/// The SEC1 point of the signer's EC public key.
pub fn certificate_point(signer: &str) -> Vec<u8> {
    use der::Decode;
    x509_cert::Certificate::from_der(&certificate_der(signer))
        .unwrap()
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes()
        .to_vec()
}

pub fn sign_rsa_pkcs1(signer: &str, data: &DataToSign) -> SignatureValue {
    SignatureValue::new(sign_rsa_pkcs1_bytes(signer, data))
}

/// The bytes of [`sign_rsa_pkcs1`].
pub fn sign_rsa_pkcs1_bytes(signer: &str, data: &DataToSign) -> Vec<u8> {
    let pem = std::fs::read_to_string(path(&format!("pki/{signer}.key"))).unwrap();
    let key = PrivateKey::from_pkcs8_pem(&pem).unwrap();
    key.sign(Pkcs1v15Sign::new_unprefixed(), &data.digest_info().unwrap())
        .unwrap()
}

/// The RSA PKCS#1 v1.5 signature value of `signer-rsa` over the SHA-256 of any bytes.
pub fn sign_rsa_sha256(bytes: &[u8]) -> Vec<u8> {
    sign_rsa_sha256_with("signer-rsa", bytes)
}

/// The same with the key `pki/<key>.key`.
pub fn sign_rsa_sha256_with(key: &str, bytes: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    let pem = std::fs::read_to_string(path(&format!("pki/{key}.key"))).unwrap();
    let key = PrivateKey::from_pkcs8_pem(&pem).unwrap();
    let digest_info = [SHA256_DIGEST_INFO, &sha2::Sha256::digest(bytes)].concat();
    key.sign(Pkcs1v15Sign::new_unprefixed(), &digest_info)
        .unwrap()
}

/// A DER `ECDSA-Sig-Value` on the curve of the signer's key, with an RFC 6979 nonce.
pub fn sign_ecdsa(signer: &str, data: &DataToSign) -> SignatureValue {
    SignatureValue::new(sign_ecdsa_der(signer, data))
}

/// The bytes of [`sign_ecdsa`].
pub fn sign_ecdsa_der(signer: &str, data: &DataToSign) -> Vec<u8> {
    sign_ecdsa_prehash(signer, &data.digest().unwrap())
}

/// A DER `ECDSA-Sig-Value` over a digest of any length.
pub fn sign_ecdsa_prehash(signer: &str, digest: &[u8]) -> Vec<u8> {
    macro_rules! rfc6979 {
        ($curve:path, $curve_type:ty, $hash:ty, $pem:expr) => {{
            use p256::pkcs8::DecodePrivateKey;
            use $curve as curve;
            let secret = curve::SecretKey::from_pkcs8_pem($pem).unwrap();
            let (signature, _) = ecdsa::hazmat::sign_prehashed_rfc6979::<$curve_type, $hash>(
                &secret.to_nonzero_scalar(),
                digest,
                &[],
            );
            signature.to_der().as_bytes().to_vec()
        }};
    }
    let pem = std::fs::read_to_string(path(&format!("pki/{signer}.key"))).unwrap();
    if signer.ends_with("brainpool") {
        rfc6979!(bp256::r1, bp256::BrainpoolP256r1, sha2::Sha256, &pem)
    } else if signer.ends_with("brainpool384") {
        rfc6979!(bp384::r1, bp384::BrainpoolP384r1, sha2::Sha384, &pem)
    } else if signer.ends_with("p384") || ["root", "intermediate"].contains(&signer) {
        rfc6979!(p384, p384::NistP384, sha2::Sha384, &pem)
    } else if signer.ends_with("p521") {
        rfc6979!(p521, p521::NistP521, sha2::Sha512, &pem)
    } else {
        rfc6979!(p256, p256::NistP256, sha2::Sha256, &pem)
    }
}

/// An Ed25519 signature value of the signer's key over the bytes themselves.
pub fn sign_ed25519(signer: &str, data: &DataToSign) -> SignatureValue {
    SignatureValue::new(sign_ed25519_bytes(signer, data))
}

/// The bytes of [`sign_ed25519`].
pub fn sign_ed25519_bytes(signer: &str, data: &DataToSign) -> Vec<u8> {
    use ed25519_dalek::Signer as _;
    use ed25519_dalek::pkcs8::DecodePrivateKey as _;
    let pem = std::fs::read_to_string(path(&format!("pki/{signer}.key"))).unwrap();
    let key = ed25519_dalek::SigningKey::from_pkcs8_pem(&pem).unwrap();
    key.sign(data.bytes()).to_bytes().to_vec()
}

/// RSA-PSS with a seeded RNG, so the salt and the signature are the same on every run.
pub fn sign_rsa_pss(signer: &str, data: &DataToSign) -> SignatureValue {
    SignatureValue::new(sign_rsa_pss_bytes(signer, data))
}

/// The bytes of [`sign_rsa_pss`].
pub fn sign_rsa_pss_bytes(signer: &str, data: &DataToSign) -> Vec<u8> {
    use rand_chacha::rand_core::SeedableRng;
    let pem = std::fs::read_to_string(path(&format!("pki/{signer}.key"))).unwrap();
    let key = PrivateKey::from_pkcs8_pem(&pem).unwrap();
    let digest = data.digest().unwrap();
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0);
    macro_rules! pss {
        ($hash:ty) => {
            key.sign_with_rng(&mut rng, Pss::<$hash>::new(), &digest)
        };
    }
    match data.algorithm().digest_algorithm().unwrap() {
        DigestAlgorithm::Sha1 => pss!(sha1::Sha1),
        DigestAlgorithm::Sha256 => pss!(sha2::Sha256),
        DigestAlgorithm::Sha384 => pss!(sha2::Sha384),
        DigestAlgorithm::Sha512 => pss!(sha2::Sha512),
        DigestAlgorithm::Sha3_256 => pss!(sha3::Sha3_256),
        DigestAlgorithm::Sha3_384 => pss!(sha3::Sha3_384),
        DigestAlgorithm::Sha3_512 => pss!(sha3::Sha3_512),
        _ => unreachable!(),
    }
    .unwrap()
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").unwrap();
        hex
    })
}

/// Compares with the committed file; `just bless` rewrites it instead.
pub fn assert_golden(relative: &str, bytes: &[u8]) {
    if std::env::var_os("RADES_BLESS").is_some() {
        let golden = path(relative);
        let mut partial = golden.clone().into_os_string();
        partial.push(format!(".{:?}.tmp", std::thread::current().id()));
        // Parallel readers never see the golden half written, nor writers each other's partial.
        std::fs::write(&partial, bytes).unwrap();
        std::fs::rename(&partial, golden).unwrap();
        return;
    }
    assert!(
        read(relative) == bytes,
        "{relative} differs from the golden vector; `just bless` rewrites it"
    );
}

/// Splits the first DER TLV into its header, its value and what follows.
const END: [u8; 2] = [0, 0];

pub fn split(der: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let (header, len) = match der[1] {
        short if short < 0x80 => (2, usize::from(short)),
        long => {
            let end = 2 + usize::from(long & 0x7f);
            let len = der[2..end]
                .iter()
                .fold(0, |len, b| len << 8 | usize::from(*b));
            (end, len)
        }
    };
    (
        &der[..header],
        &der[header..header + len],
        &der[header + len..],
    )
}

/// Re-encodes `der` with indefinite lengths at every level, except within a TLV in `kept`.
pub fn indefinite(der: &[u8], kept: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = der;
    while !rest.is_empty() {
        let (header, value, tail) = split(rest);
        let whole = &rest[..rest.len() - tail.len()];
        if header[0] & 0x20 == 0 || kept.iter().any(|k| k == whole) {
            out.extend(whole);
        } else {
            out.extend([header[0], 0x80]);
            out.extend(indefinite(value, kept));
            out.extend(END);
        }
        rest = tail;
    }
    out
}

pub fn replace(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = bytes;
    while let Some(at) = rest.windows(from.len()).position(|w| w == from) {
        out.extend(&rest[..at]);
        out.extend(to);
        rest = &rest[at + from.len()..];
    }
    assert!(!out.is_empty(), "nothing to replace");
    out.extend(rest);
    out
}

/// The certificates of the test PKI, in DER.
pub fn certificates() -> Vec<Vec<u8>> {
    std::fs::read_dir(path("pki"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter_map(|file| Some(certificate_der(file.strip_suffix(".crt")?)))
        .collect()
}

/// A DER element.
pub fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    use der::Encode;
    let mut out = vec![tag];
    out.extend(
        der::Length::try_from(value.len())
            .unwrap()
            .to_der()
            .unwrap(),
    );
    out.extend(value);
    out
}

/// `der` with each element equal to `from`, of which there is at least one, changed to `to`.
pub fn substitute(der: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    fn walk(der: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut rest = der;
        while !rest.is_empty() {
            let (header, value, tail) = split(rest);
            let whole = &rest[..rest.len() - tail.len()];
            if whole == from {
                out.extend(to);
            } else if header[0] & 0x20 == 0 {
                out.extend(whole);
            } else {
                out.extend(der_tlv(header[0], &walk(value, from, to)));
            }
            rest = tail;
        }
        out
    }
    let out = walk(der, from, to);
    assert!(out != der, "nothing to substitute");
    out
}

/// A generator that always gives the same byte.
pub struct FixedRng(pub u8);

impl rades::rand_core::TryRng for FixedRng {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(u32::from_ne_bytes([self.0; 4]))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(u64::from_ne_bytes([self.0; 8]))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        dst.fill(self.0);
        Ok(())
    }
}

impl rades::rand_core::TryCryptoRng for FixedRng {}

/// A generator whose bytes change, and are the same for the same seed.
pub struct SeededRng {
    seed: u8,
    used: u64,
}

impl SeededRng {
    pub fn new(seed: u8) -> Self {
        Self { seed, used: 0 }
    }

    /// Whether nothing was drawn from it.
    pub fn is_untouched(&self) -> bool {
        self.used == 0
    }
}

impl rades::rand_core::TryRng for SeededRng {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        use sha2::Digest as _;
        for part in dst.chunks_mut(32) {
            let block = [&[self.seed][..], &self.used.to_le_bytes()].concat();
            self.used += 1;
            part.copy_from_slice(&sha2::Sha256::digest(block)[..part.len()]);
        }
        Ok(())
    }
}

impl rades::rand_core::TryCryptoRng for SeededRng {}

/// The policy `policy.tsq` asks for; the test TSA's default is `1.2.3.4.1`.
pub const TSA_POLICY: rades::ObjectIdentifier = rades::ObjectIdentifier::new_unwrap("1.2.3.4.2");

/// The request of `tests/tsa/<name>.tsq`, over `tests/cades/content.txt`, or `tests/dss/hello.txt` for `other`.
pub fn time_stamp_request(name: &str) -> rades::time_stamp::TimeStampRequest {
    use sha2::Digest as _;
    let content = read("cades/content.txt");
    let (algorithm, digest, policy) = match name {
        "content" => (
            DigestAlgorithm::Sha256,
            sha2::Sha256::digest(&content).to_vec(),
            None,
        ),
        "policy" => (
            DigestAlgorithm::Sha512,
            sha2::Sha512::digest(&content).to_vec(),
            Some(TSA_POLICY),
        ),
        "other" => (
            DigestAlgorithm::Sha256,
            sha2::Sha256::digest(read("dss/hello.txt")).to_vec(),
            None,
        ),
        "refused" => (
            DigestAlgorithm::Sha256,
            sha2::Sha256::digest(&content).to_vec(),
            Some(rades::ObjectIdentifier::new_unwrap("1.2.3.4.9")),
        ),
        _ => panic!("no request {name}"),
    };
    rades::time_stamp::TimeStampRequest::new(algorithm, &digest, policy, &mut FixedRng(0x91))
        .unwrap()
}
