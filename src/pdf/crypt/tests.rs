use crate::pdf::budget::Budget;
use crate::pdf::{Dict, Object, Pdf};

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

/// A generator that counts, so that no two blocks are the same.
struct Counter(u8);

impl rand_core::TryRng for Counter {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unimplemented!()
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unimplemented!()
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Self::Error> {
        self.0 += 1;
        bytes.fill(self.0);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for Counter {}

#[test]
fn a_stream_is_encrypted_with_its_method_and_the_strings_of_its_dictionary_with_theirs() {
    let id = (40, 2);
    let text = Object::Str(b"A title".to_vec());
    for (name, strings, streams) in [
        ("rc4-40", true, true),
        ("rc4-128", true, true),
        ("aes-128", true, true),
        ("aes-256", true, true),
        ("aes-256-clear-strings", false, true),
        ("aes-256-clear-streams", true, false),
        ("aes-128-attachments", false, false),
    ] {
        let bytes = fixture(name);
        let pdf = Pdf::open(&bytes, Some("user")).unwrap();
        let crypt = pdf.crypt.as_ref().unwrap();
        for plain in [&b""[..], b"q", &[7; 16]] {
            let dict = Dict::default().with("Title", text.clone());
            let stream = Object::Stream(dict.clone(), plain.to_vec());
            let encrypted = crypt.encrypt(stream, id, &mut Counter(0)).unwrap();
            let Object::Stream(title, data) = encrypted else {
                panic!("no stream");
            };
            assert_eq!(title != dict, strings, "{name}");
            let title = crypt.decrypt(Object::Dict(title), id, &Budget::default());
            assert_eq!(title, Ok(Object::Dict(dict)), "{name}");
            assert_eq!(
                data != plain,
                streams && (name.starts_with("aes") || !plain.is_empty())
            );
            let decrypted = crypt.decrypt_stream(&data, id).unwrap();
            assert_eq!(&*decrypted, plain, "{name}");
        }
    }
}

#[test]
fn only_the_metadata_of_a_pdf_that_does_not_encrypt_it_is_in_clear() {
    let of_type = |name| Dict::default().with("Type", Object::name(name));
    for (name, in_clear) in [("aes-128", false), ("aes-128-clear-metadata", true)] {
        let bytes = fixture(name);
        let pdf = Pdf::open(&bytes, Some("user")).unwrap();
        let crypt = pdf.crypt.as_ref().unwrap();
        assert_eq!(crypt.leaves_clear(&of_type("Metadata")), in_clear, "{name}");
        assert!(!crypt.leaves_clear(&of_type("XObject")), "{name}");
    }
}
