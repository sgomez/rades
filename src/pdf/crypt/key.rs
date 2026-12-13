//! From the password to the key of the file.

use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockCipherDecrypt as _, BlockModeEncrypt as _, KeyInit as _, KeyIvInit as _};

use super::legacy::{md5, padded, rc4, rc4_rounds};
use super::{Handler, aes256_unwrap};
use crate::DigestAlgorithm;
use crate::pdf::PdfError;
use crate::pdf::text::encode_pdf_doc;

/// The bytes of a password of revision 6 that count.
const MAX_PASSWORD: usize = 127;

impl Handler {
    /// The key of the file and whether `password` is the owner's; none if it opens nothing.
    pub(super) fn authenticate(&self, password: &str) -> Result<Option<(Vec<u8>, bool)>, PdfError> {
        if self.revision == 6 {
            return self.authenticate_aes256(password);
        }
        if self.owner.len() < 32 || self.user.len() < 32 {
            return Err(PdfError::InvalidEntry("/O"));
        }
        let Some(password) = encode_pdf_doc(password) else {
            return Ok(None);
        };
        let owned = self.user_password(&password);
        if let Some(key) = self.user_key(&owned) {
            return Ok(Some((key, true)));
        }
        Ok(self.user_key(&password).map(|key| (key, false)))
    }

    /// The user password that the owner's gives (ISO 32000-1, algorithm 7).
    fn user_password(&self, owner: &[u8]) -> Vec<u8> {
        let mut key = md5(&[&padded(owner)]);
        if self.revision > 2 {
            for _ in 0..50 {
                // ISO 32000-1 hashes all 16 bytes; Adobe's reader, and so every writer, only these.
                key.truncate(self.key_length);
                key = md5(&[&key]);
            }
        }
        key.truncate(self.key_length);
        if self.revision == 2 {
            rc4(&key, &self.owner[..32])
        } else {
            rc4_rounds(&key, &self.owner[..32], true)
        }
    }

    /// The key of the file, if `password` is the user's (algorithms 2, 4, 5 and 6).
    fn user_key(&self, password: &[u8]) -> Option<Vec<u8>> {
        let padding = padded(b"");
        let metadata: &[u8] = if self.revision > 3 && !self.encrypt_metadata {
            &[0xff; 4]
        } else {
            &[]
        };
        let mut key = md5(&[
            &padded(password),
            &self.owner[..32],
            &self.permissions.to_le_bytes(),
            &self.file_id,
            metadata,
        ]);
        key.truncate(self.key_length);
        if self.revision == 2 {
            return (rc4(&key, &padding) == self.user[..32]).then_some(key);
        }
        for _ in 0..50 {
            key = md5(&[&key]);
            key.truncate(self.key_length);
        }
        let expected = rc4_rounds(&key, &md5(&[&padding, &self.file_id]), false);
        (expected == self.user[..16]).then_some(key)
    }

    /// Algorithm 2.A of ISO 32000-2, without the `SASLprep` that it asks for.
    fn authenticate_aes256(&self, password: &str) -> Result<Option<(Vec<u8>, bool)>, PdfError> {
        let (Some(owner), Some(user)) = (self.owner.get(..48), self.user.get(..48)) else {
            return Err(PdfError::InvalidEntry("/O"));
        };
        let password = password.as_bytes();
        let password = &password[..password.len().min(MAX_PASSWORD)];
        let (wrapped, salt, extra, is_owner) =
            if hash(password, &owner[32..40], user) == owner[..32] {
                (&self.owner_key, &owner[40..], user, true)
            } else if hash(password, &user[32..40], &[]) == user[..32] {
                (&self.user_key, &user[40..], &[][..], false)
            } else {
                return Ok(None);
            };
        let wrapped = wrapped.get(..32).ok_or(PdfError::InvalidEntry("/UE"))?;
        let key = aes256_unwrap(&hash(password, salt, extra), wrapped);
        let key = key.ok_or(PdfError::InvalidEntry("/UE"))?;
        if !self.permissions_match(&key) {
            return Err(PdfError::InvalidEntry("/Perms"));
        }
        Ok(Some((key, is_owner)))
    }

    /// Whether `/Perms` says the same as `/P` (algorithm 13).
    fn permissions_match(&self, key: &[u8]) -> bool {
        let (Ok(cipher), Some(block)) = (aes::Aes256::new_from_slice(key), self.perms.get(..16))
        else {
            return false;
        };
        let mut block: aes::Block = block.try_into().expect("16 bytes");
        cipher.decrypt_block(&mut block);
        block[9..12] == *b"adb" && block[..4] == self.permissions.to_le_bytes()
    }
}

/// Algorithm 2.B of ISO 32000-2.
fn hash(password: &[u8], salt: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut key = DigestAlgorithm::Sha256.digest_parts(&[password, salt, extra]);
    let mut round = 0;
    loop {
        let input = [password, &key, extra].concat().repeat(64);
        let cipher = cbc::Encryptor::<aes::Aes128>::new_from_slices(&key[..16], &key[16..32]);
        let cipher = cipher.expect("a key and an iv of 16 bytes");
        let output = cipher.encrypt_padded_vec::<NoPadding>(&input);
        let remainder = output[..16].iter().map(|b| u32::from(*b)).sum::<u32>() % 3;
        let algorithm = match remainder {
            0 => DigestAlgorithm::Sha256,
            1 => DigestAlgorithm::Sha384,
            _ => DigestAlgorithm::Sha512,
        };
        key = algorithm.digest(&output);
        round += 1;
        let last = output.last().copied().unwrap_or_default();
        if round >= 64 && u32::from(last) <= round - 32 {
            key.truncate(32);
            return key;
        }
    }
}
