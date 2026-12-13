//! The encrypted PDFs of a DSS checkout, of which only totals are kept.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use rades::pades::Options;
use sha2::Digest as _;

use crate::common;
use crate::make::{Output, open, sign, time_stamp};

fn pdfs(directory: &Path, found: &mut BTreeSet<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            pdfs(&path, found);
        } else if path.extension().is_some_and(|e| e == "pdf") {
            found.insert(path);
        }
    }
}

pub fn all(checkout: &Path, out: &mut Output) {
    let mut files = BTreeSet::new();
    pdfs(checkout, &mut files);
    let mut seen = BTreeSet::new();
    for path in files {
        let pdf = std::fs::read(path).unwrap();
        let digest = sha2::Sha256::digest(&pdf);
        if !pdf.windows(8).any(|w| w == b"/Encrypt") || !seen.insert(digest) {
            continue;
        }
        let id = common::hex(&digest[..4]);
        println!("\n{id}");
        for password in ["", " ", "AAAA"] {
            let opened = open(&pdf, password).map(|document| {
                let fields = document.signature_fields().iter();
                let (signed, empty): (Vec<_>, Vec<_>) = fields
                    .map(|field| (field.signature().is_some(), field.name().to_owned()))
                    .partition(|(signed, _)| *signed);
                (signed.len(), empty)
            });
            let (signed, empty) = match opened {
                Ok(found) => found,
                Err(error) => {
                    println!("  {password:?}: not opened: {error}");
                    continue;
                }
            };
            println!(
                "  {password:?}: opened, {signed} signed and {} empty",
                empty.len()
            );
            let mut ways = vec![("new", Options::default())];
            if let Some((_, name)) = empty.first() {
                ways.push(("existing", Options::default().field(name.as_str())));
            }
            for (way, options) in ways {
                match sign(&pdf, password, options) {
                    Ok(signed) => {
                        println!("    {way}: signed");
                        let access = if password.is_empty() { "user" } else { "owner" };
                        let name = format!("dss-{id}-{access}-{way}");
                        out.write(&name, &signed, password, "B");
                        if password == " " {
                            time_stamp(out, &name, &signed, password);
                        }
                    }
                    Err(error) => println!("    {way}: {error}"),
                }
            }
        }
    }
}
