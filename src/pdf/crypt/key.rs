//! From the encryption dictionary and a password to the key of the file.

use super::Method;
use super::legacy::{md5, padded, rc4, rc4_rounds};
use super::revision6::{self, Wrapped};
use crate::pdf::PdfError;
use crate::pdf::object::{Dict, Object};
use crate::pdf::reader::Reader;
use crate::pdf::text::encode_pdf_doc;

const AES_128_KEY_LEN: usize = 16;
const AES_256_KEY_LEN: usize = 32;
const PASSWORD_LEN: usize = 32;
const HASH_LEN: usize = 16;

/// The key of a file and whose password gave it.
pub(super) struct FileKey {
    pub(super) key: Vec<u8>,
    pub(super) by_owner: bool,
}

/// What the encryption dictionary says, whatever the password.
pub(super) struct Handler {
    revision: i64,
    key_len: usize,
    owner: Vec<u8>,
    user: Vec<u8>,
    permissions: [u8; 4],
    encrypt_metadata: bool,
    file_id: Vec<u8>,
    /// Only at revision 6.
    wrapped: Option<Wrapped>,
}

impl Handler {
    /// The handler of `dict`, and the methods of strings and of streams.
    pub(super) fn read(
        reader: &Reader<'_>,
        dict: &Dict,
        trailer: &Dict,
    ) -> Result<(Self, [Method; 2]), PdfError> {
        let entries = Entries { reader, dict };
        match entries.get("/Filter")? {
            Some(Object::Name(name)) if name == b"Standard" => {}
            Some(Object::Name(name)) => {
                return Err(unsupported(&format!("security handler {}", text(&name))));
            }
            None => return Err(PdfError::MissingEntry("/Filter")),
            Some(_) => return Err(PdfError::InvalidEntry("/Filter")),
        }
        let version = entries.int("/V")?.unwrap_or(0);
        if !matches!(version, 1 | 2 | 4 | 5) {
            return Err(unsupported(&format!("/V {version}")));
        }
        let revision = entries.int("/R")?.ok_or(PdfError::MissingEntry("/R"))?;
        let (key_len, methods) = match (version, revision) {
            (1, 2 | 3) => (5, [Method::Rc4; 2]),
            (2, 3) => match entries.int("/Length")?.unwrap_or(40) {
                bits @ 40..=128 if bits % 8 == 0 => (bytes(bits), [Method::Rc4; 2]),
                _ => return Err(PdfError::InvalidEntry("/Length")),
            },
            (4, 4) | (5, 6) => entries.filters(version)?,
            _ => return Err(unsupported(&format!("/V {version} with /R {revision}"))),
        };
        let permissions = entries.int("/P")?.ok_or(PdfError::MissingEntry("/P"))?;
        // Some programs write the 32 bits without a sign.
        let permissions = i32::try_from(permissions)
            .map(i32::to_le_bytes)
            .or_else(|_| u32::try_from(permissions).map(u32::to_le_bytes))
            .map_err(|_| PdfError::InvalidEntry("/P"))?;
        let encrypt_metadata = match entries.get("/EncryptMetadata")? {
            None => true,
            Some(Object::Bool(encrypted)) => encrypted,
            Some(_) => return Err(PdfError::InvalidEntry("/EncryptMetadata")),
        };
        let (hash_len, wrapped) = if revision == 6 {
            (revision6::HASH_LEN, Some(entries.wrapped()?))
        } else {
            (PASSWORD_LEN, None)
        };
        let handler = Self {
            revision,
            key_len,
            owner: entries.bytes("/O", hash_len)?,
            user: entries.bytes("/U", hash_len)?,
            permissions,
            encrypt_metadata,
            file_id: file_id(trailer)?,
            wrapped,
        };
        Ok((handler, methods))
    }

    pub(super) fn revision(&self) -> i64 {
        self.revision
    }

    pub(super) fn encrypts_metadata(&self) -> bool {
        self.encrypt_metadata
    }

    pub(super) fn permissions(&self) -> u32 {
        u32::from_le_bytes(self.permissions)
    }

    /// The key of the file, if `password` is the owner's or the user's.
    pub(super) fn key(&self, password: &str) -> Result<Option<FileKey>, PdfError> {
        if let Some(wrapped) = &self.wrapped {
            return wrapped.key(password, [&self.owner, &self.user], self.permissions);
        }
        let Some(password) = encode_pdf_doc(password) else {
            return Ok(None);
        };
        let owned = self.user_password(&password);
        let of_owner = self.user_key(&owned);
        let by_owner = of_owner.is_some();
        let key = of_owner.or_else(|| self.user_key(&password));
        Ok(key.map(|key| FileKey { key, by_owner }))
    }

    /// The user password that the owner's gives (algorithm 7).
    fn user_password(&self, owner: &[u8]) -> Vec<u8> {
        let mut key = md5(&[&padded(owner)]);
        key.truncate(self.key_len);
        if self.revision == 2 {
            return rc4(&key, &self.owner);
        }
        for _ in 0..50 {
            // ISO 32000-1 hashes all 16 bytes, which does not open the files of 40 bits.
            key = md5(&[&key]);
            key.truncate(self.key_len);
        }
        rc4_rounds(&key, &self.owner, (0..20).rev())
    }

    /// The key of the file, if `password` is the user's (algorithms 2 and 4 to 6).
    fn user_key(&self, password: &[u8]) -> Option<Vec<u8>> {
        let metadata: &[u8] = if self.revision == 4 && !self.encrypt_metadata {
            &[0xff; 4]
        } else {
            &[]
        };
        let mut key = md5(&[
            &padded(password),
            &self.owner,
            &self.permissions,
            &self.file_id,
            metadata,
        ]);
        key.truncate(self.key_len);
        if self.revision == 2 {
            return (rc4(&key, &padded(b"")) == self.user).then_some(key);
        }
        for _ in 0..50 {
            key = md5(&[&key]);
            key.truncate(self.key_len);
        }
        let hash = rc4_rounds(&key, &md5(&[&padded(b""), &self.file_id]), 0..20);
        // The rest of `/U` is arbitrary.
        (hash == self.user[..HASH_LEN]).then_some(key)
    }
}

/// The encryption dictionary. What it refers to is never in an object stream, which may be
/// encrypted itself.
struct Entries<'r> {
    reader: &'r Reader<'r>,
    dict: &'r Dict,
}

impl Entries<'_> {
    fn get(&self, entry: &'static str) -> Result<Option<Object>, PdfError> {
        self.reader.outside(self.dict, entry)
    }

    fn int(&self, entry: &'static str) -> Result<Option<i64>, PdfError> {
        match self.get(entry)? {
            None => Ok(None),
            Some(Object::Int(value)) => Ok(Some(value)),
            Some(_) => Err(PdfError::InvalidEntry(entry)),
        }
    }

    fn wrapped(&self) -> Result<Wrapped, PdfError> {
        Ok(Wrapped {
            by_owner: self.bytes("/OE", revision6::WRAPPED_LEN)?,
            by_user: self.bytes("/UE", revision6::WRAPPED_LEN)?,
            permissions: self.bytes("/Perms", revision6::PERMS_LEN)?,
        })
    }

    /// The first `len` bytes of a string, which some programs pad beyond them.
    fn bytes(&self, entry: &'static str, len: usize) -> Result<Vec<u8>, PdfError> {
        match self.get(entry)? {
            None => Err(PdfError::MissingEntry(entry)),
            Some(Object::Str(mut bytes)) if bytes.len() >= len => {
                bytes.truncate(len);
                Ok(bytes)
            }
            Some(_) => Err(PdfError::InvalidEntry(entry)),
        }
    }

    /// The length of the key and the methods of strings and of streams, from the crypt filters.
    fn filters(&self, version: i64) -> Result<(usize, [Method; 2]), PdfError> {
        let (strings, strings_len) = self.filter("/StrF", version)?;
        let (streams, streams_len) = self.filter("/StmF", version)?;
        if strings_len.is_some() && streams_len.is_some() && strings_len != streams_len {
            return Err(unsupported("crypt filters with keys of different lengths"));
        }
        let key_len = strings_len.or(streams_len).unwrap_or(AES_128_KEY_LEN);
        Ok((key_len, [strings, streams]))
    }

    /// The method of the crypt filter that `entry` names, and the length of its key.
    fn filter(
        &self,
        entry: &'static str,
        version: i64,
    ) -> Result<(Method, Option<usize>), PdfError> {
        let name = match self.get(entry)? {
            None => return Ok((Method::Identity, None)),
            Some(Object::Name(name)) if name == b"Identity" => {
                return Ok((Method::Identity, None));
            }
            Some(Object::Name(name)) => name,
            Some(_) => return Err(PdfError::InvalidEntry(entry)),
        };
        let invalid = PdfError::InvalidEntry("/CF");
        let Some(Object::Dict(filters)) = self.get("/CF")? else {
            return Err(invalid);
        };
        let name = std::str::from_utf8(&name).map_err(|_| invalid.clone())?;
        let Some(Object::Dict(filter)) = filters.get(name)? else {
            return Err(invalid);
        };
        match filter.get("CFM")? {
            Some(Object::Name(method)) => match (version, method.as_slice()) {
                (4, b"V2") => Ok((Method::Rc4, Some(rc4_key_len(filter)?))),
                (4, b"AESV2") => Ok((Method::Aes128, Some(AES_128_KEY_LEN))),
                (5, b"AESV3") => Ok((Method::Aes256, Some(AES_256_KEY_LEN))),
                (_, other) => Err(unsupported(&format!("crypt filter method {}", text(other)))),
            },
            None => Err(unsupported("crypt filter method None")),
            Some(_) => Err(PdfError::InvalidEntry("/CFM")),
        }
    }
}

/// The `/Length` of a crypt filter, which programs write in bytes or in bits.
fn rc4_key_len(filter: &Dict) -> Result<usize, PdfError> {
    match filter.get("Length")? {
        None => Ok(16),
        Some(&Object::Int(len @ 5..=16)) => Ok(usize::try_from(len).unwrap_or_default()),
        Some(&Object::Int(bits @ 40..=128)) if bits % 8 == 0 => Ok(bytes(bits)),
        Some(_) => Err(PdfError::InvalidEntry("/Length")),
    }
}

fn bytes(bits: i64) -> usize {
    usize::try_from(bits / 8).unwrap_or_default()
}

/// The first half of the `/ID`, which cannot be a reference: the strings of other objects are
/// encrypted. Files without one hash nothing.
fn file_id(trailer: &Dict) -> Result<Vec<u8>, PdfError> {
    match trailer.get("ID")? {
        None => Ok(Vec::new()),
        Some(Object::Array(halves)) => match halves.first() {
            Some(Object::Str(first)) => Ok(first.clone()),
            _ => Err(PdfError::InvalidEntry("/ID")),
        },
        Some(_) => Err(PdfError::InvalidEntry("/ID")),
    }
}

fn unsupported(what: &str) -> PdfError {
    PdfError::UnsupportedEncryption(what.to_owned())
}

fn text(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}
