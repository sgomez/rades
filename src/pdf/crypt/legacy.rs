//! MD5 and RC4, broken but the only way into a file of revisions 2 to 4: never for a signature.

use md5::{Digest as _, Md5};
use rc4::{KeyInit as _, Rc4, StreamCipher as _};

use crate::pdf::Id;

const PADDING: [u8; 32] = [
    0x28, 0xbf, 0x4e, 0x5e, 0x4e, 0x75, 0x8a, 0x41, 0x64, 0x00, 0x4e, 0x56, 0xff, 0xfa, 0x01, 0x08,
    0x2e, 0x2e, 0x00, 0xb6, 0xd0, 0x68, 0x3e, 0x80, 0x2f, 0x0c, 0xa9, 0xfe, 0x64, 0x53, 0x69, 0x7a,
];

pub(super) fn md5(parts: &[&[u8]]) -> Vec<u8> {
    let hasher = parts.iter().fold(Md5::new(), Md5::chain_update);
    hasher.finalize().to_vec()
}

pub(super) fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut data = data.to_vec();
    let mut cipher = Rc4::new_from_slice(key).expect("a key of 5 to 16 bytes");
    cipher.apply_keystream(&mut data);
    data
}

/// `password` cut or padded to 32 bytes.
pub(super) fn padded(password: &[u8]) -> Vec<u8> {
    password.iter().chain(&PADDING).take(32).copied().collect()
}

/// The key of one object (ISO 32000-1, algorithm 1).
pub(super) fn object_key(key: &[u8], id: Id, aes: bool) -> Vec<u8> {
    let salt: &[u8] = if aes { b"sAlT" } else { b"" };
    let number = &id.0.to_le_bytes()[..3];
    let mut digest = md5(&[key, number, &id.1.to_le_bytes(), salt]);
    digest.truncate((key.len() + 5).min(16));
    digest
}

/// RC4 with `key` and then with its 19 variants, or the other way round to undo it.
pub(super) fn rc4_rounds(key: &[u8], data: &[u8], undo: bool) -> Vec<u8> {
    let round = |data: Vec<u8>, i: u8| {
        let key: Vec<u8> = key.iter().map(|byte| byte ^ i).collect();
        rc4(&key, &data)
    };
    if undo {
        (0..20).rev().fold(data.to_vec(), round)
    } else {
        (0..20).fold(data.to_vec(), round)
    }
}
