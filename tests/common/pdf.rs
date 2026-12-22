//! PDFs built byte by byte, one revision after another.

pub mod streams;

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// A PDF under construction. Objects go into the revision that the next `table` ends.
#[derive(Clone)]
pub struct PdfBuilder {
    bytes: Vec<u8>,
    written: BTreeMap<u32, usize>,
    /// The object stream and the index of each object that goes in one.
    packed: BTreeMap<u32, (u32, usize)>,
    size: u32,
    section: Option<usize>,
}

impl PdfBuilder {
    pub fn new(version: &str) -> Self {
        let mut bytes = format!("%PDF-{version}\n%").into_bytes();
        bytes.extend([0xe2, 0xe3, 0xcf, 0xd3, b'\n']);
        Self {
            bytes,
            written: BTreeMap::new(),
            packed: BTreeMap::new(),
            size: 1,
            section: None,
        }
    }

    /// `bytes`, whose last section is a table, ready for another revision.
    pub fn after(bytes: Vec<u8>) -> Self {
        let text: String = bytes.iter().map(|b| char::from(*b)).collect();
        let last = |key: &str| {
            let after = text.rsplit_once(key).unwrap().1.trim_start();
            let end = after.find(|c: char| !c.is_ascii_digit()).unwrap();
            after[..end].to_owned()
        };
        Self {
            size: last("/Size ").parse().unwrap(),
            section: last("startxref").parse().ok(),
            written: BTreeMap::new(),
            packed: BTreeMap::new(),
            bytes,
        }
    }

    pub fn object(mut self, number: u32, body: &str) -> Self {
        self.written.insert(number, self.bytes.len());
        self.size = self.size.max(number + 1);
        self.raw(&format!("{number} 0 obj\n{body}\nendobj\n"))
    }

    pub fn raw(mut self, text: &str) -> Self {
        self.bytes.extend(text.bytes());
        self
    }

    /// Ends the revision with a cross-reference table and a trailer that also has `extra`.
    pub fn table(mut self, extra: &str) -> Self {
        let mut entries: BTreeMap<u32, String> = std::mem::take(&mut self.written)
            .into_iter()
            .map(|(number, offset)| (number, format!("{offset:010} 00000 n \n")))
            .collect();
        for free in std::mem::take(&mut self.packed).into_keys().chain([0]) {
            let entry = entries.entry(free);
            entry.or_insert_with(|| "0000000000 65535 f \n".to_owned());
        }
        let at = self.bytes.len();
        let mut text = "xref\n".to_owned();
        for (number, entry) in &entries {
            if *number == 0 || !entries.contains_key(&(number - 1)) {
                let count = (*number..=self.size)
                    .take_while(|n| entries.contains_key(n))
                    .count();
                writeln!(text, "{number} {count}").unwrap();
            }
            text += entry;
        }
        let previous = self
            .section
            .map_or_else(String::new, |offset| format!(" /Prev {offset}"));
        writeln!(
            text,
            "trailer\n<< /Size {}{previous} {extra} >>\nstartxref\n{at}\n%%EOF",
            self.size
        )
        .unwrap();
        self.section = Some(at);
        self.raw(&text)
    }

    /// The offset of the newest cross-reference table.
    pub fn section(&self) -> usize {
        self.section.unwrap()
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn build(self) -> Vec<u8> {
        self.bytes
    }
}

/// A one-page PDF 1.7 with `extra` in its catalog and these objects, which start at number 4.
pub fn one_page(extra: &str, objects: &[(u32, &str)]) -> PdfBuilder {
    let mut pdf = PdfBuilder::new("1.7")
        .object(1, &format!("<< /Type /Catalog /Pages 2 0 R {extra} >>"))
        .object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
        .object(
            3,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>",
        );
    for (number, body) in objects {
        pdf = pdf.object(*number, body);
    }
    pdf.table("/Root 1 0 R")
}

/// A linearized PDF: the first section, at the front, has the objects from number 2 on, and its
/// `/Prev` is the table at the end, which has the catalog.
pub fn linearized(objects: &[(u32, &str)]) -> PdfBuilder {
    let size = objects.len() + 1;
    let (catalog, rest) = objects.split_first().unwrap();
    let front = |offsets: &[usize], main: usize| {
        let mut text = format!("xref\n2 {}\n", rest.len());
        for offset in offsets {
            writeln!(text, "{offset:010} 00000 n ").unwrap();
        }
        let trailer = format!("<< /Size {size} /Root 1 0 R /Prev {main:010} >>");
        text + &format!("trailer\n{trailer}\nstartxref\n0\n%%EOF\n")
    };
    let mut pdf = PdfBuilder::new("1.7");
    let first = pdf.len();
    let patched = first..first + front(&vec![0; rest.len()], 0).len();
    pdf = pdf.raw(&" ".repeat(patched.len()));
    for (number, body) in rest.iter().chain([catalog]) {
        pdf = pdf.object(*number, body);
    }
    let main = pdf.len();
    let offsets: Vec<usize> = rest.iter().map(|(number, _)| pdf.written[number]).collect();
    pdf.bytes[patched].copy_from_slice(front(&offsets, main).as_bytes());
    let at = pdf.written[&catalog.0];
    pdf.written.clear();
    pdf.section = Some(first);
    pdf.raw(&format!(
        "xref\n0 2\n0000000000 65535 f \n{at:010} 00000 n \n\
         trailer\n<< /Size 2 >>\nstartxref\n{first}\n%%EOF\n"
    ))
}

/// `bytes` with its only `from` changed to `to`.
pub fn replace(bytes: &[u8], from: &str, to: &str) -> Vec<u8> {
    let found: Vec<usize> = bytes
        .windows(from.len())
        .enumerate()
        .filter(|(_, window)| *window == from.as_bytes())
        .map(|(at, _)| at)
        .collect();
    let &[at] = found.as_slice() else {
        panic!("{from:?} is in the pdf {} times", found.len());
    };
    [&bytes[..at], to.as_bytes(), &bytes[at + from.len()..]].concat()
}
