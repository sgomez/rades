//! Measures how many CMS and JWS files of a DSS checkout rades reads, never committing them.
//!
//! `just dss-cms <DSS checkout>` prints the totals and the reason of each failure. The files are
//! those DSS's `validation` tests load, evidence records left out, named in `dss_cms/*.txt` from
//! each module's `src/test/resources`; a leading `!` marks one rades does not have to read.

use std::path::Path;

use rades::Error;
use rades::asic::{Container, SignatureKind};
use rades::jades::Jws;
use rades::pades::{Document, FieldSignature, PdfError, SignatureContent};

/// The list of each DSS module's files.
pub const LISTS: [(&str, &str); 4] = [
    ("dss-cades", include_str!("dss_cms/cades.txt")),
    ("dss-pades", include_str!("dss_cms/pades.txt")),
    ("dss-asic-cades", include_str!("dss_cms/asic.txt")),
    ("dss-jades", include_str!("dss_cms/jades.txt")),
];
/// The files of the corpus at the oracles' version.
const FILES: usize = 297;
/// The files read; a ticket that reads a new oddity raises it, never lowers it.
const READ_FLOOR: usize = 284;
/// Those that open the encrypted PDFs of DSS's own tests, besides the empty one.
const PASSWORDS: [&str; 2] = [" ", "AAAA"];

/// Opens a PDF, with the passwords of DSS's own tests if it needs one.
pub fn open(bytes: &[u8]) -> Result<Document<'_>, Error> {
    let mut opened = Document::open(bytes);
    for password in PASSWORDS {
        if matches!(&opened, Err(error) if *error == PdfError::PasswordNeeded.into()) {
            opened = Document::open_with_password(bytes, password);
        }
    }
    opened
}

/// Why the PDF does not open or one of its signatures does not decode.
fn pdf(bytes: &[u8]) -> Result<(), String> {
    let document = open(bytes).map_err(|error| error.to_string())?;
    for field in document.signature_fields() {
        if let Some(SignatureContent::Raw { reason }) =
            field.signature().map(FieldSignature::content)
        {
            return Err(reason.clone());
        }
    }
    Ok(())
}

/// Why the container does not open or one of its CMS files does not decode.
fn asic(bytes: &[u8]) -> Result<(), Error> {
    for file in Container::open(bytes)?.signature_files() {
        match file.kind() {
            SignatureKind::Cades => drop(file.cades()?),
            SignatureKind::TimeStamp => drop(file.time_stamp()?),
            _ => {}
        }
    }
    Ok(())
}

/// Why rades does not read the file `name` of the DSS module `module`.
fn read(module: &str, name: &str, bytes: &[u8]) -> Result<(), String> {
    if Path::new(name).extension().is_some_and(|e| e == "pdf") {
        return pdf(bytes);
    }
    match module {
        "dss-asic-cades" => asic(bytes),
        "dss-jades" => Jws::open(bytes).map(drop),
        _ => rades::cades::decode(bytes).map(drop),
    }
    .map_err(|error| error.to_string())
}

#[test]
#[ignore = "needs a DSS checkout: `just dss-cms`"]
fn the_cms_and_jws_files_of_a_dss_checkout_are_read() {
    let input = std::env::var("RADES_DSS_CMS").expect("RADES_DSS_CMS: the DSS checkout");
    let (mut files, mut read_files) = (0, 0);
    let mut lost = Vec::new();
    for (module, list) in LISTS {
        let root = Path::new(&input).join(module).join("src/test/resources");
        let (mut listed, mut opened) = (0, 0);
        for line in list.lines() {
            let name = line.strip_prefix('!').unwrap_or(line);
            let path = root.join(name);
            let bytes = std::fs::read(&path)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            listed += 1;
            match read(module, name, &bytes) {
                Ok(()) => opened += 1,
                Err(reason) => {
                    println!("not read {module}/{name}: {reason}");
                    if name == line {
                        lost.push(format!("{module}/{name}"));
                    }
                }
            }
        }
        println!("{module}: {opened} of {listed} files read");
        files += listed;
        read_files += opened;
    }
    println!("{read_files} of {files} files read");
    assert_eq!(files, FILES, "the lists are not the corpus");
    assert!(lost.is_empty(), "no longer read: {lost:#?}");
    assert!(
        read_files >= READ_FLOOR,
        "only {read_files} files read, the floor is {READ_FLOOR}"
    );
}
