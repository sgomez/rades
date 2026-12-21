//! Object streams, cross-reference streams and hybrid sections.

use std::fmt::Write as _;

use super::PdfBuilder;
use crate::common::deflate::zlib;

/// How the data of a stream is written.
#[derive(Debug, Clone, Copy)]
pub enum Coding {
    Plain,
    Flate,
    /// Deflated after the PNG predictors, with a row of each type in turn.
    Png,
}

const COLUMNS: usize = 7;

impl Coding {
    pub const ALL: [Self; 3] = [Self::Plain, Self::Flate, Self::Png];

    /// The entries of the dictionary and the data.
    fn encode(self, data: &[u8]) -> (String, Vec<u8>) {
        match self {
            Self::Plain => (String::new(), data.to_vec()),
            Self::Flate => ("/Filter /FlateDecode".to_owned(), zlib(data)),
            Self::Png => {
                let parms = format!("<< /Predictor 15 /Columns {COLUMNS} >>");
                let entries = format!("/Filter [/FlateDecode] /DecodeParms [{parms}]");
                (entries, zlib(&png_rows(data)))
            }
        }
    }
}

/// The rows of `data`, padded with blanks, with one byte per pixel.
fn png_rows(data: &[u8]) -> Vec<u8> {
    let mut data = data.to_vec();
    data.resize(data.len().next_multiple_of(COLUMNS), b' ');
    let mut above = [0; COLUMNS];
    let mut rows = Vec::new();
    for (row, kind) in data.chunks(COLUMNS).zip((0..5u8).cycle()) {
        rows.push(kind);
        for i in 0..COLUMNS {
            let (left, corner) = if i == 0 {
                (0, 0)
            } else {
                (i32::from(row[i - 1]), i32::from(above[i - 1]))
            };
            let up = i32::from(above[i]);
            let estimate = left + up - corner;
            let predicted = match kind {
                0 => 0,
                1 => left,
                2 => up,
                3 => i32::midpoint(left, up),
                _ => [left, up, corner]
                    .into_iter()
                    .min_by_key(|value| (estimate - value).abs())
                    .unwrap(),
            };
            rows.push(row[i].wrapping_sub(u8::try_from(predicted).unwrap()));
        }
        above.copy_from_slice(row);
    }
    rows
}

impl PdfBuilder {
    pub fn stream(mut self, number: u32, dict: &str, data: &[u8]) -> Self {
        let length = data.len();
        self = self.open_stream(number, &format!("{dict} /Length {length}"), data);
        self.raw("\nendstream\nendobj\n")
    }

    /// A stream up to the end of its data, with a `/Length` of the caller's in `dict`.
    pub fn open_stream(mut self, number: u32, dict: &str, data: &[u8]) -> Self {
        self.written.insert(number, self.bytes.len());
        self.size = self.size.max(number + 1);
        self = self.raw(&format!("{number} 0 obj\n<< {dict} >>\nstream\n"));
        self.bytes.extend(data);
        self
    }

    /// Puts `objects` in the object stream `number`.
    pub fn pack(self, number: u32, coding: Coding, objects: &[(u32, &str)]) -> Self {
        let mut header = String::new();
        let mut bodies = String::new();
        for (object, body) in objects {
            write!(header, "{object} {} ", bodies.len()).unwrap();
            write!(bodies, "{body} ").unwrap();
        }
        let (entries, data) = coding.encode((header.clone() + &bodies).as_bytes());
        let (count, first) = (objects.len(), header.len());
        let dict = format!("/Type /ObjStm /N {count} /First {first} {entries}");
        let objects: Vec<u32> = objects.iter().map(|(object, _)| *object).collect();
        self.stream(number, &dict, &data).packed(number, &objects)
    }

    /// Says that `objects` are in the object stream `number`, in that order.
    pub fn packed(mut self, number: u32, objects: &[u32]) -> Self {
        for (index, object) in objects.iter().enumerate() {
            self.packed.insert(*object, (number, index));
            self.size = self.size.max(object + 1);
        }
        self
    }

    /// Ends the revision with a cross-reference stream that also has `extra`.
    pub fn xref_stream(mut self, coding: Coding, extra: &str) -> Self {
        let at = self.bytes.len();
        let previous = self
            .section
            .map_or_else(String::new, |offset| format!("/Prev {offset}"));
        let written = std::mem::take(&mut self.written);
        let mut rows = vec![(0, row(0, 0, 65535)), (self.size, row(1, at, 0))];
        rows.extend(written.iter().map(|(n, at)| (*n, row(1, *at, 0))));
        self = self.section_stream(coding, rows, &format!("{previous} {extra}"));
        self.section = Some(at);
        self.written.clear();
        self.raw(&format!("startxref\n{at}\n%%EOF\n"))
    }

    /// Ends the revision with a cross-reference table, where the packed objects are free, and a
    /// stream for them.
    pub fn hybrid(mut self, coding: Coding, extra: &str) -> Self {
        let at = self.bytes.len();
        let hidden: Vec<u32> = self.packed.keys().copied().collect();
        self = self.section_stream(coding, Vec::new(), "");
        for number in hidden {
            self.packed.insert(number, (0, 0));
        }
        self.table(&format!("{extra} /XRefStm {at}"))
    }

    /// A cross-reference stream with `rows` and those of the packed objects.
    fn section_stream(
        mut self,
        coding: Coding,
        mut rows: Vec<(u32, Vec<u8>)>,
        extra: &str,
    ) -> Self {
        let packed = std::mem::take(&mut self.packed);
        let packed = packed.into_iter();
        rows.extend(packed.map(|(n, (stream, index))| (n, row(2, stream as usize, index))));
        rows.sort();
        let index: Vec<_> = rows.iter().map(|(n, _)| format!("{n} 1")).collect();
        let index = index.join(" ");
        let rows: Vec<u8> = rows.into_iter().flat_map(|(_, row)| row).collect();
        let (entries, data) = coding.encode(&rows);
        let number = self.size;
        let size = number + 1;
        let dict =
            format!("/Type /XRef /Size {size} /W [1 4 2] /Index [{index}] {entries} {extra}");
        self.stream(number, &dict, &data)
    }
}

/// A linearized PDF: the first section, at the front, has the catalog, which is the first of
/// `objects`, and the object stream with the others, which the section at the end lists.
pub fn linearized_streams(coding: Coding, objects: &[(u32, &str)]) -> Vec<u8> {
    let (catalog, rest) = objects.split_first().unwrap();
    let container = objects.last().unwrap().0 + 1;
    let (front, main) = (container + 1, container + 2);
    let start = PdfBuilder::new("1.7");
    let first = start.len();
    let build = |[at, packed, end]: [usize; 3]| {
        let index = format!("{} 1 {container} 1", catalog.0);
        let size = main + 1;
        let dict = format!(
            "/Type /XRef /Size {size} /W [1 4 2] /Index [{index}] /Root {} 0 R /Prev {end:06}",
            catalog.0
        );
        let rows = [row(1, at, 0), row(1, packed, 0)].concat();
        let pdf = start.clone().stream(front, &dict, &rows);
        let pdf = pdf.raw("startxref\n0\n%%EOF\n");
        let at = pdf.len();
        let pdf = pdf.object(catalog.0, catalog.1);
        let packed = pdf.len();
        let pdf = pdf.pack(container, coding, rest);
        let offsets = [at, packed, pdf.len()];
        (offsets, pdf)
    };
    let (offsets, _) = build([0; 3]);
    let (_, pdf) = build(offsets);
    let rows = (0..rest.len()).flat_map(|index| row(2, container as usize, index));
    let rows: Vec<u8> = rows.collect();
    let dict = format!(
        "/Type /XRef /Size {container} /W [1 4 2] /Index [{} {}]",
        rest[0].0,
        rest.len()
    );
    let pdf = pdf.stream(main, &dict, &rows);
    pdf.raw(&format!("startxref\n{first}\n%%EOF\n")).build()
}

fn row(kind: u8, second: usize, third: usize) -> Vec<u8> {
    let second = u32::try_from(second).unwrap().to_be_bytes();
    let third = u16::try_from(third).unwrap().to_be_bytes();
    [&[kind][..], &second, &third].concat()
}
