//! Reading what the standard security handler encrypts (ISO 32000-1 and 32000-2, section 7.6).

mod key;
mod legacy;
mod revision6;
#[cfg(test)]
mod tests;

use std::borrow::Cow;

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt, KeyIvInit};

use super::PdfError;
use super::budget::Budget;
use super::object::{Dict, Id, Object};
use super::reader::Reader;
use key::Handler;

const IV_LEN: usize = 16;

/// What starting a cipher for a string costs, as bytes read: many short strings are slow.
const STRING_COST: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Identity,
    Rc4,
    Aes128,
    Aes256,
}

/// How an encrypted PDF is read. It holds the key, so it has no `Debug`.
pub(super) struct Crypt {
    key: Vec<u8>,
    strings: Method,
    streams: Method,
    /// The number of the `/Encrypt` dictionary, whose strings are in clear.
    dictionary: Option<u32>,
}

/// The method of one object with its key.
struct Cipher {
    method: Method,
    key: Vec<u8>,
}

impl Crypt {
    /// The encryption that `trailer` names, opened with `password` or with the empty one; none if
    /// there is none. `reader` must not decrypt yet.
    pub(super) fn open(
        reader: &Reader<'_>,
        trailer: &Dict,
        password: Option<&str>,
    ) -> Result<Option<Self>, PdfError> {
        let dict = match reader.outside(trailer, "/Encrypt")? {
            None | Some(Object::Null) => return Ok(None),
            Some(Object::Dict(dict)) => dict,
            Some(_) => return Err(PdfError::InvalidEntry("/Encrypt")),
        };
        let (handler, [strings, streams]) = Handler::read(reader, &dict, trailer)?;
        let key = handler.key(password.unwrap_or_default())?;
        let key = key.ok_or(match password {
            None => PdfError::PasswordNeeded,
            Some(_) => PdfError::WrongPassword,
        })?;
        Ok(Some(Self {
            key,
            strings,
            streams,
            dictionary: match trailer.get("Encrypt")? {
                Some(Object::Ref(id)) => Some(id.0),
                _ => None,
            },
        }))
    }

    /// `object`, which is the whole object `id` of the file, with its strings in clear.
    pub(super) fn decrypt(
        &self,
        object: Object,
        id: Id,
        budget: &Budget,
    ) -> Result<Object, PdfError> {
        if self.dictionary == Some(id.0) || self.strings == Method::Identity {
            return Ok(object);
        }
        let cipher = Cipher::new(self.strings, &self.key, id);
        map_strings(object, &mut |text| {
            budget.spend(STRING_COST)?;
            cipher.decrypt(&text).ok_or(damaged(id))
        })
    }

    /// The data of the stream `id`.
    pub(super) fn decrypt_stream<'b>(
        &self,
        data: &'b [u8],
        id: Id,
    ) -> Result<Cow<'b, [u8]>, PdfError> {
        if self.streams == Method::Identity {
            return Ok(Cow::Borrowed(data));
        }
        let plain = Cipher::new(self.streams, &self.key, id).decrypt(data);
        plain.map(Cow::Owned).ok_or(damaged(id))
    }
}

fn damaged(id: Id) -> PdfError {
    PdfError::DamagedEncryption { object: id.0 }
}

impl Cipher {
    fn new(method: Method, key: &[u8], id: Id) -> Self {
        let key = match method {
            Method::Aes256 => key.to_vec(),
            _ => legacy::object_key(key, id, method == Method::Aes128),
        };
        Self { method, key }
    }

    fn decrypt(&self, data: &[u8]) -> Option<Vec<u8>> {
        // Some programs leave empty strings as they are, also with AES.
        if data.is_empty() {
            return Some(Vec::new());
        }
        match self.method {
            Method::Identity => Some(data.to_vec()),
            Method::Rc4 => Some(legacy::rc4(&self.key, data)),
            Method::Aes128 => self.decrypt_cbc::<cbc::Decryptor<aes::Aes128>>(data),
            Method::Aes256 => self.decrypt_cbc::<cbc::Decryptor<aes::Aes256>>(data),
        }
    }

    fn decrypt_cbc<C: KeyIvInit + BlockModeDecrypt>(&self, data: &[u8]) -> Option<Vec<u8>> {
        let (iv, data) = data.split_at_checked(IV_LEN)?;
        let cipher = C::new_from_slices(&self.key, iv).ok()?;
        cipher.decrypt_padded_vec::<Pkcs7>(data).ok()
    }
}

/// `object` with `change` applied to its strings, but the `/Contents` of a signature: the
/// `/ByteRange` beside it tells it from that of an annotation.
fn map_strings(
    object: Object,
    change: &mut impl FnMut(Vec<u8>) -> Result<Vec<u8>, PdfError>,
) -> Result<Object, PdfError> {
    Ok(match object {
        Object::Str(text) => Object::Str(change(text)?),
        Object::Array(items) => {
            let items = items.into_iter().map(|item| map_strings(item, change));
            Object::Array(items.collect::<Result<_, _>>()?)
        }
        Object::Dict(dict) => {
            let signature = dict.entries().any(|(key, _)| key == b"ByteRange");
            let entries = dict.into_entries().map(|(key, value)| {
                let clear = signature && key == b"Contents";
                let value = if clear {
                    value
                } else {
                    map_strings(value, change)?
                };
                Ok((key, value))
            });
            Object::Dict(Dict::new(entries.collect::<Result<_, PdfError>>()?))
        }
        object => object,
    })
}
