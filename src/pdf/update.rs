//! Appending a revision to a PDF (ISO 32000-1, section 7.5.6).

use std::collections::BTreeMap;
use std::ops::Range;

use super::object::hex;
use super::{Dict, Id, Object, Pdf, PdfError, Section};
use crate::DigestAlgorithm;

const BYTE_RANGE: &[u8] = b"/ByteRange [0 0000000000 0000000000 0000000000]";

/// The objects a new revision adds or replaces.
pub(crate) struct Update<'p, 'a> {
    pdf: &'p Pdf<'a>,
    objects: BTreeMap<u32, (u16, Body)>,
    next: u32,
}

enum Body {
    Object(Object),
    /// A dictionary that also gets `/ByteRange` and a `/Contents` of this many bytes.
    Signature(Dict, usize),
}

/// A revision with the reserved space still empty.
#[derive(Debug)]
pub(crate) struct Gap {
    pub(crate) bytes: Vec<u8>,
    /// The `/Contents` string, its delimiters included.
    pub(crate) hole: Range<usize>,
}

impl Gap {
    pub(crate) fn digest(&self, algorithm: DigestAlgorithm) -> Vec<u8> {
        algorithm.digest_parts(&[&self.bytes[..self.hole.start], &self.bytes[self.hole.end..]])
    }

    pub(crate) fn fill(mut self, content: &[u8]) -> Result<Vec<u8>, PdfError> {
        fill(&mut self.bytes, &self.hole, content)?;
        Ok(self.bytes)
    }
}

/// Writes `content` in hexadecimal into a `/Contents` string, zeros after it.
pub(crate) fn fill(bytes: &mut [u8], hole: &Range<usize>, content: &[u8]) -> Result<(), PdfError> {
    let reserved = (hole.len() - 2) / 2;
    if content.len() > reserved {
        return Err(PdfError::NoRoom {
            needed: content.len(),
            reserved,
        });
    }
    let room = &mut bytes[hole.start + 1..hole.end - 1];
    room.fill(b'0');
    for (slot, digit) in room.iter_mut().zip(hex(content)) {
        *slot = digit;
    }
    Ok(())
}

impl<'p, 'a> Update<'p, 'a> {
    pub(crate) fn new(pdf: &'p Pdf<'a>) -> Self {
        Self {
            pdf,
            objects: BTreeMap::new(),
            next: pdf.next_number(),
        }
    }

    pub(crate) fn reserve(&mut self) -> Id {
        self.next += 1;
        (self.next - 1, 0)
    }

    pub(crate) fn put(&mut self, id: Id, object: Object) {
        self.objects.insert(id.0, (id.1, Body::Object(object)));
    }

    pub(crate) fn put_signature(&mut self, id: Id, dict: Dict, reserved: usize) {
        let body = Body::Signature(dict, reserved);
        self.objects.insert(id.0, (id.1, body));
    }

    /// The object as this revision leaves it.
    pub(crate) fn get(&self, id: Id) -> Result<Object, PdfError> {
        match self.objects.get(&id.0) {
            Some((_, Body::Object(object))) => Ok(object.clone()),
            _ => self.pdf.resolve(id),
        }
    }

    /// Edits the dictionary `id`.
    pub(crate) fn edit(&mut self, id: Id, edit: impl FnOnce(&mut Dict)) -> Result<(), PdfError> {
        let Object::Dict(mut dict) = self.get(id)? else {
            return Err(PdfError::Missing("dictionary"));
        };
        edit(&mut dict);
        self.put(id, Object::Dict(dict));
        Ok(())
    }

    /// Adds `item` to the array `key` of the dictionary `id`, wherever the array is.
    pub(crate) fn push(&mut self, id: Id, key: &str, item: Object) -> Result<(), PdfError> {
        let Object::Dict(mut dict) = self.get(id)? else {
            return Err(PdfError::Missing("dictionary"));
        };
        let array = dict.get(key).cloned();
        let (target, array) = match array {
            Some(Object::Ref(array)) => (Some(array), self.get(array)?),
            other => (None, other.unwrap_or(Object::Null)),
        };
        let mut items = match array {
            Object::Array(items) => items,
            Object::Null => Vec::new(),
            _ => return Err(PdfError::Missing("array")),
        };
        items.push(item);
        if let Some(target) = target {
            self.put(target, Object::Array(items));
        } else {
            dict.set(key, Object::Array(items));
            self.put(id, Object::Dict(dict));
        }
        Ok(())
    }

    /// Lays the revision out; it must have one signature.
    pub(crate) fn finish(mut self) -> Result<Gap, PdfError> {
        let mut out = Vec::with_capacity(self.pdf.bytes.len() + (64 << 10));
        out.extend(self.pdf.bytes);
        if !matches!(out.last(), Some(b'\n' | b'\r')) {
            out.push(b'\n');
        }
        let mut offsets = BTreeMap::new();
        let mut hole = None;
        for (number, (generation, body)) in &self.objects {
            offsets.insert(*number, (out.len(), *generation));
            out.extend(format!("{number} {generation} obj\n").bytes());
            match body {
                Body::Object(object) => object.write(&mut out),
                Body::Signature(dict, reserved) => {
                    Object::Dict(dict.clone()).write(&mut out);
                    out.truncate(out.len() - 2);
                    out.extend(BYTE_RANGE);
                    let range = out.len() - BYTE_RANGE.len();
                    out.extend(b"/Contents ");
                    let start = out.len();
                    out.push(b'<');
                    out.resize(out.len() + reserved * 2, b'0');
                    out.push(b'>');
                    hole = Some((range, start..out.len()));
                    out.extend(b">>");
                }
            }
            out.extend(b"\nendobj\n");
        }
        let startxref = out.len();
        let mut trailer = self.trailer(&out);
        match self.pdf.section {
            Section::Table => {
                trailer.set("Size", Object::Int(i64::from(self.next)));
                write_table(&mut out, &offsets, trailer);
            }
            Section::Stream => {
                let id = self.reserve();
                offsets.insert(id.0, (startxref, 0));
                trailer.set("Size", Object::Int(i64::from(self.next)));
                write_stream(&mut out, id, &offsets, trailer);
            }
        }
        out.extend(format!("startxref\n{startxref}\n%%EOF\n").bytes());
        let (range, hole) = hole.ok_or(PdfError::Missing("signature dictionary"))?;
        let values = format!(
            "/ByteRange [0 {:010} {:010} {:010}]",
            hole.start,
            hole.end,
            out.len() - hole.end
        );
        // Leading zeros are valid in a PDF integer but some readers dislike them.
        let values = unpad(&values);
        out[range..range + BYTE_RANGE.len()].copy_from_slice(&values);
        Ok(Gap { bytes: out, hole })
    }

    /// The previous trailer without what belongs to its own section.
    fn trailer(&self, content: &[u8]) -> Dict {
        let mut trailer = self.pdf.trailer.clone();
        for key in [
            "Type",
            "W",
            "Index",
            "Filter",
            "DecodeParms",
            "Length",
            "XRefStm",
            "Prev",
        ] {
            trailer.remove(key);
        }
        let prev = i64::try_from(self.pdf.startxref).unwrap_or(i64::MAX);
        trailer.set("Prev", Object::Int(prev));
        let id = self.pdf.lookup(&trailer, "ID").ok().flatten();
        if let Some([first, _]) = id.as_ref().and_then(Object::as_array) {
            let digest = DigestAlgorithm::Sha256.digest(content);
            let mut raw = vec![b'<'];
            raw.extend(hex(&digest[..16]));
            raw.push(b'>');
            let second = Object::Str {
                raw,
                bytes: digest[..16].to_vec(),
            };
            trailer.set("ID", Object::Array(vec![first.clone(), second]));
        }
        trailer
    }
}

/// The text with leading zeros moved after the closing bracket as spaces.
fn unpad(text: &str) -> Vec<u8> {
    let (head, tail) = text.split_at("/ByteRange [0 ".len());
    let numbers: Vec<&str> = tail
        .trim_end_matches(']')
        .split(' ')
        .map(|n| n.trim_start_matches('0'))
        .collect();
    let mut out = format!("{head}{}]", numbers.join(" ")).into_bytes();
    out.resize(text.len(), b' ');
    out
}

/// Consecutive object numbers, as the sections group them.
fn runs(offsets: &BTreeMap<u32, (usize, u16)>) -> Vec<(u32, u32)> {
    let mut runs: Vec<(u32, u32)> = Vec::new();
    for number in offsets.keys() {
        match runs.last_mut() {
            Some((first, count)) if *first + *count == *number => *count += 1,
            _ => runs.push((*number, 1)),
        }
    }
    runs
}

fn write_table(out: &mut Vec<u8>, offsets: &BTreeMap<u32, (usize, u16)>, trailer: Dict) {
    out.extend(b"xref\n");
    for (first, count) in runs(offsets) {
        out.extend(format!("{first} {count}\n").bytes());
        for (offset, generation) in offsets.range(first..first + count).map(|(_, v)| v) {
            out.extend(format!("{offset:010} {generation:05} n \n").bytes());
        }
    }
    out.extend(b"trailer\n");
    Object::Dict(trailer).write(out);
    out.push(b'\n');
}

fn write_stream(out: &mut Vec<u8>, id: Id, offsets: &BTreeMap<u32, (usize, u16)>, trailer: Dict) {
    let ints =
        |items: &[u32]| Object::Array(items.iter().map(|n| Object::Int(i64::from(*n))).collect());
    let index: Vec<u32> = runs(offsets)
        .into_iter()
        .flat_map(|(a, b)| [a, b])
        .collect();
    let mut rows = Vec::new();
    for (offset, generation) in offsets.values() {
        rows.push(1);
        rows.extend((*offset as u64).to_be_bytes());
        rows.extend(generation.to_be_bytes());
    }
    let dict = trailer
        .with("Type", Object::name("XRef"))
        .with("W", ints(&[1, 8, 2]))
        .with("Index", ints(&index))
        .with(
            "Length",
            Object::Int(i64::try_from(rows.len()).unwrap_or(0)),
        );
    out.extend(format!("{} {} obj\n", id.0, id.1).bytes());
    Object::Dict(dict).write(out);
    out.extend(b"\nstream\n");
    out.extend(rows);
    out.extend(b"\nendstream\nendobj\n");
}
