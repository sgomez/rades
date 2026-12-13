//! Our own PDFs to sign, one per kind of cross-reference section and form.

use std::fmt::Write as _;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Table,
    Stream,
    Hybrid,
}

const FIELDS: &str = "6 0 R 7 0 R";

/// A page with two empty fields if `form`, the first with `/Lock` if given.
pub fn pdf(version: &str, kind: Kind, form: bool, lock: Option<&str>) -> Vec<u8> {
    let form_entry = if form { "/AcroForm 5 0 R" } else { "" };
    let annots = if form {
        format!("/Annots [{FIELDS}]")
    } else {
        String::new()
    };
    let lock = lock.map(|l| format!("/Lock << /Type /SigFieldLock {l} >>"));
    let widget = |name: &str, lock: &str| {
        format!(
            "<< /Type /Annot /Subtype /Widget /FT /Sig /T ({name}) /F 132 /Rect [0 0 0 0] /P 3 0 R {lock} >>"
        )
    };
    let mut objects = vec![
        (1, format!("<< /Type /Catalog /Pages 2 0 R {form_entry} >>")),
        (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_owned()),
        (
            3,
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> /Contents 4 0 R {annots} >>"
            ),
        ),
        (
            4,
            "<< /Length 18 >>\nstream\n10 10 50 50 re f \n\nendstream".to_owned(),
        ),
    ];
    if form {
        objects.push((5, format!("<< /Fields [{FIELDS}] >>")));
        objects.push((6, widget("first", lock.as_deref().unwrap_or(""))));
        objects.push((7, widget("second", "")));
    }
    let mut out = format!("%PDF-{version}\n%\u{e2}\u{e3}\n").into_bytes();
    let size = u32::try_from(objects.len()).unwrap() + 1;
    if kind == Kind::Table {
        let offsets: Vec<_> = objects
            .iter()
            .map(|(n, o)| (*n, add(&mut out, *n, o.as_bytes())))
            .collect();
        let at = table(&mut out, &offsets, size, "");
        return end(out, at);
    }
    let (loose, packed): (Vec<_>, Vec<_>) = objects.into_iter().partition(|(n, _)| *n == 4);
    let offsets: Vec<_> = loose
        .iter()
        .map(|(n, o)| (*n, add(&mut out, *n, o.as_bytes())))
        .collect();
    let mut index = String::new();
    let mut body = String::new();
    for (number, object) in &packed {
        write!(index, "{number} {} ", body.len()).unwrap();
        write!(body, "{object} ").unwrap();
    }
    let container = size;
    let first = index.len();
    let entries = format!("/Type /ObjStm /N {} /First {first}", packed.len());
    let at = add(
        &mut out,
        container,
        &flate(&entries, (index + &body).as_bytes()),
    );
    let mut rows = vec![[0, 0, 0, 0]; size as usize + 2];
    for (number, offset) in offsets.iter().copied().chain([(container, at)]) {
        rows[number as usize] = row(1, offset, 0);
    }
    for (i, (number, _)) in packed.iter().enumerate() {
        rows[*number as usize] = row(2, container as usize, u8::try_from(i).unwrap());
    }
    let own = size + 1;
    let stream = out.len();
    rows[own as usize] = row(1, stream, 0);
    let mut predicted = Vec::new();
    let mut above = [0u8; 4];
    for current in &rows {
        predicted.push(2);
        predicted.extend(current.iter().zip(above).map(|(c, a)| c.wrapping_sub(a)));
        above = *current;
    }
    let entries = format!(
        "/Type /XRef /Size {} /W [1 2 1] /Root 1 0 R /DecodeParms << /Predictor 12 /Columns 4 >>",
        own + 1
    );
    add(&mut out, own, &flate(&entries, &predicted));
    if kind == Kind::Stream {
        return end(out, stream);
    }
    let mut visible = offsets;
    visible.push((container, at));
    let at = table(&mut out, &visible, own + 1, &format!("/XRefStm {stream}"));
    end(out, at)
}

fn row(kind: u8, offset: usize, index: u8) -> [u8; 4] {
    let offset = u16::try_from(offset).unwrap().to_be_bytes();
    [kind, offset[0], offset[1], index]
}

fn flate(entries: &str, data: &[u8]) -> Vec<u8> {
    let data = miniz_oxide::deflate::compress_to_vec_zlib(data, 6);
    let head = format!(
        "<< {entries} /Filter /FlateDecode /Length {} >>\nstream\n",
        data.len()
    );
    [head.as_bytes(), &data, b"\nendstream"].concat()
}

fn add(out: &mut Vec<u8>, number: u32, body: &[u8]) -> usize {
    let at = out.len();
    out.extend(format!("{number} 0 obj\n").bytes());
    out.extend(body);
    out.extend(b"\nendobj\n");
    at
}

/// A whole table: the numbers not in `offsets` are free.
fn table(out: &mut Vec<u8>, offsets: &[(u32, usize)], size: u32, extra: &str) -> usize {
    let at = out.len();
    out.extend(format!("xref\n0 {size}\n").bytes());
    for number in 0..size {
        let line = match offsets.iter().find(|(n, _)| *n == number) {
            Some((_, offset)) => format!("{offset:010} 00000 n \n"),
            None if number == 0 => "0000000000 65535 f \n".to_owned(),
            None => "0000000000 00000 f \n".to_owned(),
        };
        out.extend(line.bytes());
    }
    out.extend(format!("trailer\n<< /Size {size} /Root 1 0 R {extra} >>\n").bytes());
    at
}

fn end(mut out: Vec<u8>, at: usize) -> Vec<u8> {
    out.extend(format!("startxref\n{at}\n%%EOF\n").bytes());
    out
}
