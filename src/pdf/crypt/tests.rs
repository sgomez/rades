use crate::pdf::{Object, Pdf};

fn fixture(name: &str) -> Vec<u8> {
    let root = env!("CARGO_MANIFEST_DIR");
    std::fs::read(format!("{root}/tests/encrypted/{name}.pdf")).unwrap()
}

/// The `/Contents` of the first annotation of the first page.
fn note(bytes: &[u8]) -> Object {
    let pdf = Pdf::open(bytes, Some("user")).unwrap();
    let reader = pdf.reader();
    let (_, page) = crate::pdf::pages::first(&reader, &pdf.catalog).unwrap();
    let annotations = reader.lookup(&page, "Annots").unwrap().unwrap();
    let Object::Array(annotations) = annotations.into_owned() else {
        panic!("no annotations");
    };
    let note = reader.follow(&annotations[0]).unwrap().into_owned();
    let Object::Dict(note) = note else {
        panic!("no annotation");
    };
    note.get("Contents").unwrap().unwrap().clone()
}

#[test]
fn the_contents_of_an_annotation_are_decrypted() {
    for name in ["rc4-40", "rc4-128", "aes-128", "aes-256"] {
        let expected = Object::Str(b"An ordinary note".to_vec());
        assert_eq!(note(&fixture(name)), expected, "{name}");
    }
}
