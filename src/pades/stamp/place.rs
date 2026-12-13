//! Putting a stamp on the pages: the widget of the field and the copies.

use std::collections::HashSet;

use super::draw::Drawing;
use super::{Place, Stamp};
use crate::pades::new_field;
use crate::pdf::{Dict, Id, Object, Page, PdfError, Reader, Update, encode_text, rectangle};

/// The Print and Locked flags of an annotation.
const PRINT_AND_LOCKED: i64 = 4 | 128;

/// Adds to the form a field that holds `signature` in the first place, and the copies.
pub(in crate::pades) fn add_field(
    update: &mut Update<'_>,
    name: &str,
    signature: Id,
    stamp: &Stamp,
) -> Result<(), PdfError> {
    let (first, copies) = stamp
        .places
        .split_first()
        .ok_or(PdfError::InvalidPlace(0))?;
    let pages = update.pages()?;
    let drawing = Drawing::new(update, stamp)?;
    let field_id = update.new_id()?;
    let field = annotation(update, &drawing, &pages, *first)?
        .with("Subtype", Object::name("Widget"))
        .with("FT", Object::name("Sig"))
        .with("T", Object::Str(encode_text(name)))
        .with("V", Object::Ref(signature));
    update.put(field_id, Object::Dict(field));
    annotate(update, &pages[first.page], field_id)?;
    add_copies(
        update,
        &drawing,
        &pages,
        copies,
        HashSet::from([first.page]),
    )?;
    new_field::mark_signed(update, Some(field_id))
}

/// Draws the stamp in the box that the field `id` already has, and the copies in the places.
pub(in crate::pades) fn stamp_existing(
    update: &mut Update<'_>,
    reader: &Reader<'_>,
    id: Id,
    stamp: &Stamp,
) -> Result<(), PdfError> {
    let pages = update.pages()?;
    let mut widget = Object::Ref(id);
    let (_, field) = update.locate(&widget)?;
    if let Object::Dict(field) = &field {
        if let Some(Object::Array(kids)) = reader.lookup(field, "Kids")?.as_deref() {
            widget = kids.first().cloned().unwrap_or(widget);
        }
    }
    let (Some(widget_id), Object::Dict(dict)) = update.locate(&widget)? else {
        return Err(PdfError::InvalidEntry("a widget"));
    };
    let area = rectangle(reader, &dict, "/Rect")?;
    let area = area.ok_or(PdfError::MissingEntry("/Rect"))?;
    let page = page_of(reader, &pages, widget_id)?;
    let drawing = Drawing::new(update, stamp)?;
    let rotation = pages[page].rotation;
    let form = drawing.form(update, area[2] - area[0], area[3] - area[1], rotation)?;
    let appearance = Dict::default().with("N", Object::Ref(form));
    let dict = dict.with("AP", Object::Dict(appearance));
    update.put(widget_id, Object::Dict(dict));
    add_copies(
        update,
        &drawing,
        &pages,
        &stamp.places,
        HashSet::from([page]),
    )
}

/// The page whose `/Annots` has the widget: its own `/P` is optional.
fn page_of(reader: &Reader<'_>, pages: &[Page], widget: Id) -> Result<usize, PdfError> {
    for (number, page) in pages.iter().enumerate() {
        if let Some(Object::Array(items)) = reader.lookup(&page.dict, "Annots")?.as_deref() {
            if items.contains(&Object::Ref(widget)) {
                return Ok(number);
            }
        }
    }
    Err(PdfError::InvalidEntry("a widget"))
}

fn add_copies(
    update: &mut Update<'_>,
    drawing: &Drawing<'_>,
    pages: &[Page],
    places: &[Place],
    mut used: HashSet<usize>,
) -> Result<(), PdfError> {
    for place in places {
        if !used.insert(place.page) {
            return Err(PdfError::InvalidPlace(place.page));
        }
        let copy = annotation(update, drawing, pages, *place)?;
        // Without a name, Adobe's reader says that the annotation was modified after signing.
        let id = update.new_id()?;
        let name = format!("rades-{}", id.0);
        let copy = copy
            .with("Subtype", Object::name("Stamp"))
            .with("NM", Object::Str(name.into_bytes()));
        update.put(id, Object::Dict(copy));
        annotate(update, &pages[place.page], id)?;
    }
    Ok(())
}

/// What the widget and a copy have in common.
fn annotation(
    update: &mut Update<'_>,
    drawing: &Drawing<'_>,
    pages: &[Page],
    place: Place,
) -> Result<Dict, PdfError> {
    let page = pages.get(place.page);
    let page = page.ok_or(PdfError::InvalidPlace(place.page))?;
    let [left, bottom, right, top] = place.rectangle;
    let form = drawing.form(update, right - left, top - bottom, page.rotation)?;
    let appearance = Dict::default().with("N", Object::Ref(form));
    Ok(Dict::default()
        .with("Type", Object::name("Annot"))
        .with("F", Object::Int(PRINT_AND_LOCKED))
        .with("Rect", Object::rectangle(place.rectangle))
        .with("P", Object::Ref(page.id))
        .with("AP", Object::Dict(appearance)))
}

fn annotate(update: &mut Update<'_>, page: &Page, id: Id) -> Result<(), PdfError> {
    let mut dict = page.dict.clone();
    update.append(&mut dict, "/Annots", Object::Ref(id))?;
    update.put(page.id, Object::Dict(dict));
    Ok(())
}
