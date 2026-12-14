//! The key of a file of revision 6 (ISO 32000-2, algorithms 2.A, 2.B and 13).

use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};

use super::IV_LEN;
use super::key::FileKey;
use crate::DigestAlgorithm;
use crate::pdf::PdfError;

pub(super) const HASH_LEN: usize = 48;
pub(super) const WRAPPED_LEN: usize = 32;
pub(super) const PERMS_LEN: usize = 16;

/// The bytes of a password that count.
const MAX_PASSWORD_LEN: usize = 127;

/// The entries that only revision 6 has.
pub(super) struct Wrapped {
    /// `/OE`: the key of the file under the owner's password.
    pub(super) by_owner: Vec<u8>,
    /// `/UE`: the key of the file under the user's password.
    pub(super) by_user: Vec<u8>,
    /// `/Perms`: the permissions under the key of the file.
    pub(super) permissions: Vec<u8>,
}

impl Wrapped {
    /// The key of the file, if `password` is the one of `/O` or of `/U`. It does not go through
    /// `SASLprep`, which ISO 32000-2 asks for.
    pub(super) fn key(
        &self,
        password: &str,
        [owner, user]: [&[u8]; 2],
        permissions: [u8; 4],
    ) -> Result<Option<FileKey>, PdfError> {
        let password = password.as_bytes();
        let password = &password[..password.len().min(MAX_PASSWORD_LEN)];
        let of_owner = unwrap(password, owner, user, &self.by_owner);
        let by_owner = of_owner.is_some();
        let key = of_owner.or_else(|| unwrap(password, user, b"", &self.by_user));
        let Some(key) = key else {
            return Ok(None);
        };
        let clear = decrypt(&key, &self.permissions);
        if clear[..4] != permissions || clear[9..12] != *b"adb" {
            return Err(PdfError::InvalidEntry("/Perms"));
        }
        Ok(Some(FileKey { key, by_owner }))
    }
}

/// `wrapped` in clear, if `password` is the one of `entry`: a hash and the salts of two.
fn unwrap(password: &[u8], entry: &[u8], user: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    let (expected, salts) = entry.split_at(32);
    let (validation, key) = salts.split_at(8);
    (hash(password, validation, user) == expected)
        .then(|| decrypt(&hash(password, key, user), wrapped))
}

/// Algorithm 2.B.
fn hash(password: &[u8], salt: &[u8], user: &[u8]) -> Vec<u8> {
    let mut key = DigestAlgorithm::Sha256.digest_parts(&[password, salt, user]);
    for round in 1u16.. {
        let input = [password, &key, user].concat().repeat(64);
        let cipher = cbc::Encryptor::<aes::Aes128>::new_from_slices(&key[..16], &key[16..32]);
        let cipher = cipher.expect("a key and an iv of 16 bytes");
        let output = cipher.encrypt_padded_vec::<NoPadding>(&input);
        // 256 is 1 modulo 3, so the bytes add up to the same as the number they write.
        let algorithm = match output[..16].iter().map(|b| u16::from(*b)).sum::<u16>() % 3 {
            0 => DigestAlgorithm::Sha256,
            1 => DigestAlgorithm::Sha384,
            _ => DigestAlgorithm::Sha512,
        };
        key = algorithm.digest(&output);
        let last = output.last().copied().unwrap_or_default();
        if round >= 64 && u16::from(last) <= round - 32 {
            break;
        }
    }
    key.truncate(32);
    key
}

/// `data`, whole blocks, under AES-256 without padding and with an IV of zeros.
fn decrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let cipher = cbc::Decryptor::<aes::Aes256>::new_from_slices(key, &[0; IV_LEN]);
    let cipher = cipher.expect("a key of 32 bytes");
    let plain = cipher.decrypt_padded_vec::<NoPadding>(data);
    plain.expect("whole blocks")
}
