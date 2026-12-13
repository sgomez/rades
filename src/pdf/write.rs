//! Writing PDF syntax (ISO 32000-1, sections 7.2 and 7.3).

use super::object::{Dict, Object};
use super::parser::is_regular;

const HEX: &[u8; 16] = b"0123456789abcdef";

pub(super) fn hex(bytes: &[u8]) -> impl Iterator<Item = u8> + '_ {
    let digits = bytes.iter().flat_map(|b| [b >> 4, b & 15]);
    digits.map(|digit| HEX[usize::from(digit)])
}

impl Object {
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Null => out.extend(b"null"),
            Self::Bool(value) => out.extend(value.to_string().bytes()),
            Self::Int(value) => out.extend(value.to_string().bytes()),
            Self::Real(written) => out.extend(written),
            Self::Str(bytes) => write_string(bytes, out),
            Self::Name(name) => write_name(name, out),
            Self::Array(items) => {
                out.push(b'[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    item.write(out);
                }
                out.push(b']');
            }
            Self::Dict(dict) => {
                out.extend(b"<<");
                dict.write_entries(out);
                out.extend(b" >>");
            }
            Self::Stream(dict, data) => {
                let length = i64::try_from(data.len()).unwrap_or(i64::MAX);
                let dict = dict.clone().with("Length", Self::Int(length));
                Self::Dict(dict).write(out);
                out.extend(b"\nstream\n");
                out.extend(data);
                out.extend(b"\nendstream");
            }
            Self::Ref((number, generation)) => {
                out.extend(format!("{number} {generation} R").bytes());
            }
        }
    }
}

impl Dict {
    pub(super) fn write_entries(&self, out: &mut Vec<u8>) {
        for (key, value) in self.entries() {
            out.push(b' ');
            write_name(key, out);
            out.push(b' ');
            value.write(out);
        }
    }
}

fn write_name(name: &[u8], out: &mut Vec<u8>) {
    out.push(b'/');
    for &byte in name {
        if byte.is_ascii_graphic() && is_regular(byte) && byte != b'#' {
            out.push(byte);
        } else {
            out.push(b'#');
            out.extend(hex(&[byte]));
        }
    }
}

fn write_string(bytes: &[u8], out: &mut Vec<u8>) {
    if bytes.iter().all(|b| matches!(b, b' '..=b'~')) {
        out.push(b'(');
        for &byte in bytes {
            if matches!(byte, b'(' | b')' | b'\\') {
                out.push(b'\\');
            }
            out.push(byte);
        }
        out.push(b')');
    } else {
        out.push(b'<');
        out.extend(hex(bytes));
        out.push(b'>');
    }
}
