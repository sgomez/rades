//! The standard security handler (ISO 32000-1, section 7.6; ISO 32000-2, section 7.6.4).

mod key;
mod legacy;

use aes::cipher::block_padding::{NoPadding, Pkcs7};
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};

use super::object::{Dict, Id, Object};
use super::{Pdf, PdfError};
use crate::DigestAlgorithm;

const IV_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Identity,
    Rc4,
    Aes128,
    Aes256,
}

/// How an encrypted PDF is read and written, and what its password allows.
#[derive(Debug, Clone)]
pub(crate) struct Crypt {
    key: Vec<u8>,
    strings: Method,
    streams: Method,
    /// The number of the `/Encrypt` dictionary, whose strings are in clear.
    own: Option<u32>,
    pub(crate) owner: bool,
    pub(crate) permissions: i32,
    pub(crate) revision: i64,
    pub(crate) password: String,
}

/// What the `/Encrypt` dictionary says, whatever the password.
struct Handler {
    revision: i64,
    key_length: usize,
    owner: Vec<u8>,
    user: Vec<u8>,
    owner_key: Vec<u8>,
    user_key: Vec<u8>,
    perms: Vec<u8>,
    permissions: i32,
    encrypt_metadata: bool,
    file_id: Vec<u8>,
}

impl Crypt {
    /// The encryption of `pdf`, opened with `password`; none if it is not encrypted.
    pub(super) fn open(pdf: &Pdf<'_>, password: Option<&str>) -> Result<Option<Self>, PdfError> {
        let Some(entry) = pdf.trailer.get("Encrypt")? else {
            return Ok(None);
        };
        let reader = pdf.reader();
        let (id, dict) = reader.locate(entry)?;
        let Object::Dict(dict) = &*dict else {
            return Err(PdfError::InvalidEntry("/Encrypt"));
        };
        if dict.get("Filter")? != Some(&Object::name("Standard")) {
            return Err(unsupported("its security handler"));
        }
        let version = int(dict, "/V")?.unwrap_or(0);
        let revision = int(dict, "/R")?.ok_or(PdfError::MissingEntry("/R"))?;
        let (strings, streams) = match (version, revision) {
            (1 | 2, 2 | 3) => (Method::Rc4, Method::Rc4),
            (4, 4) | (5, 6) => (method(dict, "StrF")?, method(dict, "StmF")?),
            _ => return Err(unsupported(&format!("/V {version} with /R {revision}"))),
        };
        let key_length = match version {
            1 => 5,
            2 => match int(dict, "/Length")?.unwrap_or(40) {
                bits @ 40..=128 if bits % 8 == 0 => usize::try_from(bits / 8).unwrap_or(5),
                _ => return Err(PdfError::InvalidEntry("/Length")),
            },
            4 => 16,
            _ => 32,
        };
        let file_id = match reader.lookup(&pdf.trailer, "ID")?.as_deref() {
            Some(Object::Array(halves)) => match halves.first() {
                Some(Object::Str(first)) => first.clone(),
                _ => return Err(PdfError::InvalidEntry("/ID")),
            },
            _ => Vec::new(),
        };
        let permissions = int(dict, "/P")?.ok_or(PdfError::MissingEntry("/P"))?;
        let handler = Handler {
            revision,
            key_length,
            owner: string(dict, "/O")?,
            user: string(dict, "/U")?,
            owner_key: string(dict, "/OE").unwrap_or_default(),
            user_key: string(dict, "/UE").unwrap_or_default(),
            perms: string(dict, "/Perms").unwrap_or_default(),
            // Some programs write the 32 bits without a sign.
            permissions: i32::try_from(permissions)
                .or_else(|_| {
                    u32::try_from(permissions).map(|bits| i32::from_le_bytes(bits.to_le_bytes()))
                })
                .map_err(|_| PdfError::InvalidEntry("/P"))?,
            encrypt_metadata: dict.get("EncryptMetadata")? != Some(&Object::Bool(false)),
            file_id,
        };
        let text = password.unwrap_or_default();
        let found = handler.authenticate(text)?;
        let (key, owner) = found.ok_or(match password {
            None => PdfError::PasswordNeeded,
            Some(_) => PdfError::WrongPassword,
        })?;
        Ok(Some(Self {
            key,
            strings,
            streams,
            own: id.map(|id| id.0),
            owner,
            permissions: handler.permissions,
            revision,
            password: text.to_owned(),
        }))
    }

    /// `object`, which is the object `id`, with its strings in clear.
    pub(super) fn decrypt(&self, object: Object, id: Id) -> Result<Object, PdfError> {
        if self.own == Some(id.0) || self.strings == Method::Identity {
            return Ok(object);
        }
        strings(object, &mut |text| self.decipher(self.strings, &text, id))
    }

    pub(super) fn decrypt_stream(&self, data: &[u8], id: Id) -> Result<Vec<u8>, PdfError> {
        self.decipher(self.streams, data, id)
    }

    /// `object` as it is written: each string and the data of a stream with an IV of its own.
    pub(super) fn encrypt(
        &self,
        object: Object,
        id: Id,
        ivs: &mut Ivs,
    ) -> Result<Object, PdfError> {
        if let Object::Stream(dict, data) = object {
            let Object::Dict(dict) = self.encrypt(Object::Dict(dict), id, ivs)? else {
                unreachable!("a dictionary stays one");
            };
            return Ok(Object::Stream(
                dict,
                self.encipher(self.streams, &data, id, ivs),
            ));
        }
        strings(object, &mut |text| {
            Ok(self.encipher(self.strings, &text, id, ivs))
        })
    }

    fn encipher(&self, method: Method, data: &[u8], id: Id, ivs: &mut Ivs) -> Vec<u8> {
        let key = match method {
            Method::Identity => return data.to_vec(),
            Method::Rc4 => return legacy::rc4(&legacy::object_key(&self.key, id, false), data),
            Method::Aes128 => legacy::object_key(&self.key, id, true),
            Method::Aes256 => self.key.clone(),
        };
        let iv = ivs.next();
        let body = if method == Method::Aes128 {
            cbc::Encryptor::<aes::Aes128>::new_from_slices(&key, &iv)
                .map(|cipher| cipher.encrypt_padded_vec::<Pkcs7>(data))
        } else {
            cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv)
                .map(|cipher| cipher.encrypt_padded_vec::<Pkcs7>(data))
        };
        [
            iv.to_vec(),
            body.expect("the key has the length of the method"),
        ]
        .concat()
    }

    fn decipher(&self, method: Method, data: &[u8], id: Id) -> Result<Vec<u8>, PdfError> {
        let key = match method {
            Method::Identity => return Ok(data.to_vec()),
            Method::Rc4 => return Ok(legacy::rc4(&legacy::object_key(&self.key, id, false), data)),
            Method::Aes128 => legacy::object_key(&self.key, id, true),
            Method::Aes256 => self.key.clone(),
        };
        // Programs leave empty strings as they are.
        if data.is_empty() {
            return Ok(Vec::new());
        }
        let damaged = || PdfError::DamagedStream("its encrypted data");
        let (iv, body) = data.split_at_checked(IV_LEN).ok_or_else(damaged)?;
        let plain = if method == Method::Aes128 {
            let cipher = cbc::Decryptor::<aes::Aes128>::new_from_slices(&key, iv);
            cipher.map(|cipher| cipher.decrypt_padded_vec::<Pkcs7>(body))
        } else {
            let cipher = cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, iv);
            cipher.map(|cipher| cipher.decrypt_padded_vec::<Pkcs7>(body))
        };
        plain.map_err(|_| damaged())?.map_err(|_| damaged())
    }
}

/// The initialization vectors of one revision, from a seed that the caller draws at random.
pub(crate) struct Ivs {
    seed: [u8; 32],
    used: u64,
}

impl Ivs {
    pub(crate) fn new(seed: [u8; 32]) -> Self {
        Self { seed, used: 0 }
    }

    fn next(&mut self) -> [u8; IV_LEN] {
        self.used += 1;
        let digest = DigestAlgorithm::Sha256.digest_parts(&[&self.seed, &self.used.to_be_bytes()]);
        let mut iv = [0; IV_LEN];
        iv.copy_from_slice(&digest[..IV_LEN]);
        iv
    }
}

/// AES-CBC without padding, which only the keys of revision 6 use.
fn aes256_unwrap(key: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    let cipher = cbc::Decryptor::<aes::Aes256>::new_from_slices(key, &[0; IV_LEN]).ok()?;
    cipher.decrypt_padded_vec::<NoPadding>(wrapped).ok()
}

/// `object` with `change` applied to its strings, but the `/Contents` of a signature.
fn strings(
    object: Object,
    change: &mut impl FnMut(Vec<u8>) -> Result<Vec<u8>, PdfError>,
) -> Result<Object, PdfError> {
    Ok(match object {
        Object::Str(text) => Object::Str(change(text)?),
        Object::Array(items) => {
            let items = items.into_iter().map(|item| strings(item, change));
            Object::Array(items.collect::<Result<_, _>>()?)
        }
        Object::Dict(dict) => {
            let signature = dict.entries().any(|(key, _)| key == b"ByteRange");
            let mut entries = Vec::with_capacity(dict.len());
            for (key, value) in dict.into_entries() {
                let kept = signature && key == b"Contents";
                let value = if kept { value } else { strings(value, change)? };
                entries.push((key, value));
            }
            Object::Dict(Dict::new(entries))
        }
        object => object,
    })
}

/// The method of the crypt filter that `/StrF` or `/StmF` names.
fn method(dict: &Dict, entry: &str) -> Result<Method, PdfError> {
    let name = match dict.get(entry)? {
        None => return Ok(Method::Identity),
        Some(Object::Name(name)) if name == b"Identity" => return Ok(Method::Identity),
        Some(Object::Name(name)) => String::from_utf8_lossy(name).into_owned(),
        Some(_) => return Err(PdfError::InvalidEntry("/StmF")),
    };
    let filter = match dict.get("CF")? {
        Some(Object::Dict(filters)) => filters.get(&name)?,
        _ => None,
    };
    let Some(Object::Dict(filter)) = filter else {
        return Err(PdfError::InvalidEntry("/CF"));
    };
    match filter.get("CFM")? {
        None => Ok(Method::Identity),
        Some(Object::Name(method)) => match method.as_slice() {
            b"None" => Ok(Method::Identity),
            b"V2" => Ok(Method::Rc4),
            b"AESV2" => Ok(Method::Aes128),
            b"AESV3" => Ok(Method::Aes256),
            other => Err(unsupported(&String::from_utf8_lossy(other))),
        },
        Some(_) => Err(PdfError::InvalidEntry("/CFM")),
    }
}

fn unsupported(what: &str) -> PdfError {
    PdfError::UnsupportedEncryption(what.to_owned())
}

fn int(dict: &Dict, entry: &'static str) -> Result<Option<i64>, PdfError> {
    match dict.get(&entry[1..])? {
        None => Ok(None),
        Some(Object::Int(value)) => Ok(Some(*value)),
        Some(_) => Err(PdfError::InvalidEntry(entry)),
    }
}

fn string(dict: &Dict, entry: &'static str) -> Result<Vec<u8>, PdfError> {
    match dict.get(&entry[1..])? {
        None => Err(PdfError::MissingEntry(entry)),
        Some(Object::Str(value)) => Ok(value.clone()),
        Some(_) => Err(PdfError::InvalidEntry(entry)),
    }
}
