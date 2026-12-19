//! Private JSON (RFC 8259) for JAdES: rades only inserts its own text (ADR-0007).

mod write;

pub(crate) use write::{array, base64url, object, string};
