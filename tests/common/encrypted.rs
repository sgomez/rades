//! The encrypted PDFs of `tests/encrypted`, as they are or with their encryption dictionary changed.

use std::fmt::Write as _;

use super::pdf::replace;
use super::read;

/// Those whose passwords are `user` and `owner`.
pub const FILES: [&str; 17] = [
    "rc4-40",
    "rc4-40-r3",
    "rc4-64",
    "rc4-128",
    "v4-rc4-64",
    "v4-rc4-128-clear-metadata",
    "aes-128",
    "aes-128-clear-metadata",
    "aes-128-clear-strings",
    "aes-128-clear-streams",
    "aes-128-attachments",
    "aes-256",
    "aes-256-openpdf",
    "aes-256-clear-metadata",
    "aes-256-clear-strings",
    "aes-256-clear-streams",
    "aes-256-attachments",
];

/// One of them for each revision and cipher.
pub const CIPHERS: [&str; 7] = [
    "rc4-40",
    "rc4-40-r3",
    "rc4-64",
    "rc4-128",
    "v4-rc4-128-clear-metadata",
    "aes-128",
    "aes-256",
];

/// The bytes of a file without object streams, and with them.
pub fn both(name: &str) -> [Vec<u8>; 2] {
    ["", "-streams"].map(|end| read(&format!("encrypted/{name}{end}.pdf")))
}

/// A file without object streams, and what a new revision of it needs.
pub struct Encrypted {
    pub bytes: Vec<u8>,
    trailer: String,
    /// The body of the encryption dictionary, object 23 in the signed files of `PDFBox`.
    pub dictionary: String,
}

impl Encrypted {
    pub fn new(name: &str) -> Self {
        let bytes = read(&format!("encrypted/{name}.pdf"));
        let text: String = bytes.iter().map(|b| char::from(*b)).collect();
        let between = |from: &str, to: &str| {
            let rest = text.rsplit_once(from).unwrap().1;
            rest.split_once(to).unwrap().0.to_owned()
        };
        let trailer = between("trailer\n<<", ">>\nstartxref");
        let start = between("startxref\n", "\n");
        let encryption = number_after(&trailer, "/Encrypt ");
        Self {
            trailer: format!("{trailer} /Prev {start}"),
            dictionary: between(&format!("\n{encryption} 0 obj\n"), "\nendobj"),
            bytes,
        }
    }

    /// The file with a revision that has these objects and this trailer.
    pub fn with(&self, objects: &[(u32, &str)], trailer: &str) -> Vec<u8> {
        let mut bytes = self.bytes.clone();
        let mut table = "xref\n".to_owned();
        for (number, body) in objects {
            writeln!(table, "{number} 1\n{:010} 00000 n ", bytes.len()).unwrap();
            bytes.extend(format!("{number} 0 obj\n{body}\nendobj\n").bytes());
        }
        let at = bytes.len();
        bytes.extend(
            format!("{table}trailer\n<< {trailer} >>\nstartxref\n{at}\n%%EOF\n").into_bytes(),
        );
        bytes
    }

    pub fn with_objects(&self, objects: &[(u32, &str)]) -> Vec<u8> {
        self.with(objects, &self.trailer)
    }

    /// The file with a revision that has these objects, numbered from the end of the file's.
    pub fn with_new_objects(&self, objects: &[(u32, &str)]) -> Vec<u8> {
        let size = number_after(&self.trailer, "/Size ");
        let end = objects.iter().map(|(number, _)| number + 1).max().unwrap();
        let trailer = self.trailer.replace(
            &format!("/Size {size}"),
            &format!("/Size {}", end.max(size)),
        );
        self.with(objects, &trailer)
    }

    /// [`Encrypted::with_new_objects`], ready for another revision.
    pub fn updated(&self, objects: &[(u32, &str)]) -> Self {
        let bytes = self.with_new_objects(objects);
        let at = bytes.windows(5).rposition(|w| w == b"\nxref").unwrap() + 1;
        let (trailer, _) = self.trailer.rsplit_once(" /Prev ").unwrap();
        Self {
            bytes,
            trailer: format!("{trailer} /Prev {at}"),
            dictionary: self.dictionary.clone(),
        }
    }

    /// The file with the only `from` of its encryption dictionary changed to `to`.
    pub fn with_entry(&self, from: &str, to: &str) -> Vec<u8> {
        let changed = replace(self.dictionary.as_bytes(), from, to);
        self.with_objects(&[(23, std::str::from_utf8(&changed).unwrap())])
    }

    pub fn with_trailer(&self, from: &str, to: &str) -> Vec<u8> {
        let changed = replace(self.trailer.as_bytes(), from, to);
        self.with(&[], std::str::from_utf8(&changed).unwrap())
    }
}

fn number_after(text: &str, key: &str) -> u32 {
    let digits = text.split_once(key).unwrap().1.trim_start_matches('[');
    let end = digits.find(|c: char| !c.is_ascii_digit()).unwrap();
    digits[..end].parse().unwrap()
}

/// The unsigned file of a cipher with a second page, turned 90 degrees. The revision that adds it has
/// no string or stream, so there is nothing of it to encrypt.
pub fn two_pages(name: &str) -> Vec<u8> {
    let file = Encrypted::new(&format!("unsigned-{name}"));
    let text: String = file.bytes.iter().map(|b| char::from(*b)).collect();
    let tree = number_after(&text, "/Pages ");
    let first = number_after(&text.replace("/Kids [", "/Kids["), "/Kids");
    let size = number_after(&file.trailer, "/Size ");
    let pages = format!("<< /Type /Pages /Kids [{first} 0 R {size} 0 R] /Count 2 >>");
    let second = format!(
        "<< /Type /Page /Parent {tree} 0 R /MediaBox [0 0 200 200] /Rotate 90 /Resources << >> >>"
    );
    let trailer = file
        .trailer
        .replace(&format!("/Size {size}"), &format!("/Size {}", size + 1));
    file.with(&[(tree, &pages), (size, &second)], &trailer)
}
