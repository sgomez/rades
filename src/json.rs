//! Private JSON (RFC 8259) for JAdES: rades reads strictly and only inserts its own text
//! (ADR-0007).

mod read;
mod write;

pub(crate) use read::{Kind, Value, parse};
pub(crate) use write::{array, base64url, object, string};
