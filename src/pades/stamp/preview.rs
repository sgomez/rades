//! The stamp alone as a PDF of one page.

use super::draw::Drawing;
use super::{Stamp, measure};
use crate::pades::Rect;
use crate::pdf::{Dict, Object, Pdf, PdfError, Update};

/// A file with the three objects that every page needs, and nothing else.
fn blank() -> Vec<u8> {
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R >>",
    ];
    let mut bytes = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(bytes.len());
        bytes.extend(format!("{} 0 obj\n{body}\nendobj\n", index + 1).bytes());
    }
    let table = bytes.len();
    bytes.extend(b"xref\n0 4\n0000000000 65535 f \n");
    for offset in offsets {
        bytes.extend(format!("{offset:010} 00000 n \n").bytes());
    }
    bytes
        .extend(format!("trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{table}\n%%EOF\n").bytes());
    bytes
}

pub(super) fn page(
    stamp: &Stamp,
    width: f64,
    height: f64,
    rotate: u16,
) -> Result<Vec<u8>, PdfError> {
    if !rotate.is_multiple_of(90) {
        return Err(PdfError::InvalidRotation(rotate));
    }
    let rotate = rotate % 360;
    if !(width > 0.0 && height > 0.0) {
        return Err(PdfError::EmptyStampBox(0));
    }
    let rect = Rect::new(0.0, 0.0, width, height);
    let (corners, width, height) = measure(0, rect)?;
    let seed = blank();
    let pdf = Pdf::open(&seed, None)?;
    let mut update = Update::new(&pdf)?;
    let drawing = Drawing::new(&mut update, stamp)?;
    let form = drawing.appearance(&mut update, width, height, rotate)?;
    let contents = update.new_id()?;
    update.put(
        contents,
        Object::Stream(Dict::default(), b"/Fm Do".to_vec()),
    );
    let forms = Dict::default().with("Fm", Object::Ref(form));
    let resources = Dict::default().with("XObject", Object::Dict(forms));
    let mut page = Dict::default()
        .with("Type", Object::name("Page"))
        .with("Parent", Object::Ref((2, 0)))
        .with("MediaBox", Object::numbers(corners))
        .with("Resources", Object::Dict(resources))
        .with("Contents", Object::Ref(contents));
    if rotate != 0 {
        page.set("Rotate", Object::Int(rotate.into()));
    }
    update.put((3, 0), Object::Dict(page));
    Ok(assemble(update))
}

/// Every object, in a file of its own.
fn assemble(update: Update<'_>) -> Vec<u8> {
    let catalog = Object::Dict(
        Dict::default()
            .with("Type", Object::name("Catalog"))
            .with("Pages", Object::Ref((2, 0))),
    );
    let tree = Dict::default()
        .with("Type", Object::name("Pages"))
        .with("Kids", Object::Array(vec![Object::Ref((3, 0))]))
        .with("Count", Object::Int(1));
    let mut objects = vec![((1, 0), catalog), ((2, 0), Object::Dict(tree))];
    objects.extend(update.into_objects());
    let mut bytes = b"%PDF-1.7\n".to_vec();
    let mut entries = Vec::new();
    for ((number, generation), object) in &objects {
        entries.push((*number, bytes.len(), *generation));
        bytes.extend(format!("{number} {generation} obj\n").bytes());
        object.write(&mut bytes);
        bytes.extend(b"\nendobj\n");
    }
    let table = bytes.len();
    let size = entries.iter().map(|entry| entry.0).max().unwrap_or(0) + 1;
    bytes.extend(format!("xref\n0 {size}\n0000000000 65535 f \n").bytes());
    for number in 1..size {
        let (_, offset, generation) = entries.iter().find(|entry| entry.0 == number).unwrap();
        bytes.extend(format!("{offset:010} {generation:05} n \n").bytes());
    }
    let trailer = format!("trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{table}\n%%EOF\n");
    bytes.extend(trailer.bytes());
    bytes
}
