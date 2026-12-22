//! Shape check of an `ECDSA-Sig-Value` (RFC 3279 section 2.2.3).

use der::Sequence;
use der::asn1::UintRef;
use der::{Decode, Encode};

use crate::Error;

#[derive(Sequence)]
struct EcdsaSigValue<'a> {
    r: UintRef<'a>,
    s: UintRef<'a>,
}

/// Rejects a value that is not a DER `ECDSA-Sig-Value` with `r` and `s` in `1..2^(8 * order_len)`.
pub(crate) fn check(value: &[u8], order_len: usize) -> Result<(), Error> {
    let malformed = |reason: String| Error::InvalidEcdsaSignature(reason);
    let signature = EcdsaSigValue::from_der(value)
        .map_err(|e| malformed(format!("not a der sequence of two integers: {e}")))?;
    for integer in [signature.r, signature.s] {
        let bytes = integer.as_bytes();
        if bytes.iter().all(|b| *b == 0) {
            return Err(malformed("integer is zero".to_owned()));
        }
        if bytes.len() > order_len {
            return Err(malformed(format!(
                "integer longer than the {order_len} byte curve order"
            )));
        }
    }
    Ok(())
}

/// The longest `ECDSA-Sig-Value` on a curve: `r` and `s` of `order_len` bytes, top bit set.
pub(crate) fn longest(order_len: usize) -> Result<Vec<u8>, Error> {
    let integer = vec![0xff; order_len];
    let integer = UintRef::new(&integer)?;
    Ok(EcdsaSigValue {
        r: integer,
        s: integer,
    }
    .to_der()?)
}

/// The DER `ECDSA-Sig-Value` of `r ‖ s`, `None` unless each has `order_len` bytes.
pub(crate) fn from_raw(raw: &[u8], order_len: usize) -> Option<Vec<u8>> {
    if raw.len() != 2 * order_len {
        return None;
    }
    let (r, s) = raw.split_at(order_len);
    EcdsaSigValue {
        r: UintRef::new(r).ok()?,
        s: UintRef::new(s).ok()?,
    }
    .to_der()
    .ok()
}

/// `r ‖ s`, each left-padded to `order_len` bytes, as XML Signature writes an ECDSA value.
pub(crate) fn to_raw(value: &[u8], order_len: usize) -> Result<Vec<u8>, Error> {
    check(value, order_len)?;
    let signature = EcdsaSigValue::from_der(value)?;
    let mut raw = vec![0; 2 * order_len];
    for (integer, half) in [signature.r, signature.s]
        .iter()
        .zip(raw.chunks_mut(order_len))
    {
        let bytes = integer.as_bytes();
        half[order_len - bytes.len()..].copy_from_slice(bytes);
    }
    Ok(raw)
}
