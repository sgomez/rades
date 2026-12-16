//! Digests, base64 and signature values, for the corpus reader only.

use der::Decode;
use ecdsa::signature::hazmat::PrehashVerifier;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::{BigUint, Pkcs1v15Sign, Pss, RsaPublicKey};
use sha2::Digest as _;

#[derive(Debug, Clone, Copy)]
pub enum Hash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Debug, Clone, Copy)]
pub enum Scheme {
    Pkcs1,
    Pss,
    Ecdsa,
}

pub enum Key {
    Rsa(RsaPublicKey),
    Ec(Vec<u8>),
    /// A key this reader cannot use, by its algorithm or curve.
    Unsupported(String),
}

impl Hash {
    pub fn from_uri(uri: &str) -> Option<Self> {
        Some(match uri {
            "http://www.w3.org/2000/09/xmldsig#sha1" => Self::Sha1,
            "http://www.w3.org/2001/04/xmldsig-more#sha224" => Self::Sha224,
            "http://www.w3.org/2001/04/xmlenc#sha256" => Self::Sha256,
            "http://www.w3.org/2001/04/xmldsig-more#sha384" => Self::Sha384,
            "http://www.w3.org/2001/04/xmlenc#sha512" => Self::Sha512,
            _ => return None,
        })
    }

    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => sha1(data).to_vec(),
            Self::Sha224 => sha2::Sha224::digest(data).to_vec(),
            Self::Sha256 => sha2::Sha256::digest(data).to_vec(),
            Self::Sha384 => sha2::Sha384::digest(data).to_vec(),
            Self::Sha512 => sha2::Sha512::digest(data).to_vec(),
        }
    }

    fn digest_info(self, hash: &[u8]) -> Vec<u8> {
        let (oid_last, len) = match self {
            Self::Sha1 => {
                let mut info = vec![0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02];
                info.extend([0x1a, 0x05, 0x00, 0x04, 0x14]);
                info.extend(hash);
                return info;
            }
            Self::Sha224 => (4, 28),
            Self::Sha256 => (1, 32),
            Self::Sha384 => (2, 48),
            Self::Sha512 => (3, 64),
        };
        let mut info = vec![
            0x30,
            0x11 + len,
            0x30,
            0x0d,
            0x06,
            0x09,
            0x60,
            0x86,
            0x48,
            0x01,
        ];
        info.extend([0x65, 0x03, 0x04, 0x02, oid_last, 0x05, 0x00, 0x04, len]);
        info.extend(hash);
        info
    }
}

/// The scheme and hash of a `ds:SignatureMethod`.
pub fn signature_method(uri: &str) -> Option<(Scheme, Hash)> {
    let hash = |name: &str| match name {
        "sha1" => Some(Hash::Sha1),
        "sha224" => Some(Hash::Sha224),
        "sha256" => Some(Hash::Sha256),
        "sha384" => Some(Hash::Sha384),
        "sha512" => Some(Hash::Sha512),
        _ => None,
    };
    if uri == "http://www.w3.org/2000/09/xmldsig#rsa-sha1" {
        return Some((Scheme::Pkcs1, Hash::Sha1));
    }
    if let Some(rest) = uri.strip_prefix("http://www.w3.org/2001/04/xmldsig-more#") {
        if let Some(h) = rest.strip_prefix("rsa-") {
            return Some((Scheme::Pkcs1, hash(h)?));
        }
        if let Some(h) = rest.strip_prefix("ecdsa-") {
            return Some((Scheme::Ecdsa, hash(h)?));
        }
    }
    let h = uri
        .strip_prefix("http://www.w3.org/2007/05/xmldsig-more#")?
        .strip_suffix("-rsa-MGF1")?;
    Some((Scheme::Pss, hash(h)?))
}

/// The public key of an X.509 certificate.
pub fn certificate_key(der: &[u8]) -> Option<Key> {
    let certificate = x509_cert::Certificate::from_der(der).ok()?;
    let spki = certificate.tbs_certificate().subject_public_key_info();
    let bits = spki.subject_public_key.raw_bytes();
    match spki.algorithm.oid.to_string().as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            RsaPublicKey::from_pkcs1_der(bits).ok().map(Key::Rsa)
        }
        "1.2.840.10045.2.1" => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.decode_as::<der::asn1::ObjectIdentifier>().ok())
                .map(|o| o.to_string())
                .unwrap_or_default();
            Some(match curve.as_str() {
                "1.2.840.10045.3.1.7" | "1.3.132.0.34" | "1.3.132.0.35" => Key::Ec(bits.to_vec()),
                _ => Key::Unsupported(format!("ec curve {curve}")),
            })
        }
        other => Some(Key::Unsupported(format!("key {other}"))),
    }
}

pub fn rsa_key(modulus: &[u8], exponent: &[u8]) -> Option<Key> {
    RsaPublicKey::new(
        BigUint::from_bytes_be(modulus),
        BigUint::from_bytes_be(exponent),
    )
    .ok()
    .map(Key::Rsa)
}

/// Whether `value` signs `data` with `key`.
pub fn verify(key: &Key, scheme: Scheme, hash: Hash, data: &[u8], value: &[u8]) -> bool {
    let digest = hash.digest(data);
    match (key, scheme) {
        (Key::Rsa(key), Scheme::Pkcs1) => key
            .verify(
                Pkcs1v15Sign::new_unprefixed(),
                &hash.digest_info(&digest),
                value,
            )
            .is_ok(),
        (Key::Rsa(key), Scheme::Pss) => {
            let pss = match hash {
                Hash::Sha224 => Pss::new::<sha2_10::Sha224>(),
                Hash::Sha256 => Pss::new::<sha2_10::Sha256>(),
                Hash::Sha384 => Pss::new::<sha2_10::Sha384>(),
                Hash::Sha512 => Pss::new::<sha2_10::Sha512>(),
                Hash::Sha1 => return false,
            };
            key.verify(pss, &digest, value).is_ok()
        }
        (Key::Ec(point), Scheme::Ecdsa) => {
            macro_rules! check {
                ($curve:ident) => {
                    $curve::ecdsa::VerifyingKey::from_sec1_bytes(point).is_ok_and(|k| {
                        $curve::ecdsa::Signature::from_slice(value)
                            .is_ok_and(|s| k.verify_prehash(&digest, &s).is_ok())
                    })
                };
            }
            match point.len() {
                65 => check!(p256),
                97 => check!(p384),
                133 => check!(p521),
                _ => false,
            }
        }
        _ => false,
    }
}

pub fn base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for c in text
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
    {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xFF).ok()?);
        }
    }
    Some(out)
}

#[allow(clippy::many_single_char_names)]
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend((data.len() as u64 * 8).to_be_bytes());
    for block in message.chunks(64) {
        let mut w = [0u32; 80];
        for (i, word) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes(word.try_into().expect("four bytes"));
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..20 => ((b & c) | (!b & d), 0x5A82_7999),
                20..40 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..60 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0; 20];
    for (chunk, word) in out.chunks_mut(4).zip(h) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}
