//! Opens every distinct PDF under a directory, reads its signatures and signs it again:
//! `cargo run --release --example pades_corpus <directory> <output directory>`.

#[path = "../tests/common/mod.rs"]
mod common;
#[path = "pades_cases/tsa.rs"]
mod tsa;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use rades::pades::{Document, Options};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime, cades};
use sha2::Digest as _;

const RSA: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

fn pdfs(dir: &Path, found: &mut BTreeSet<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            pdfs(&path, found);
        } else if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("pdf"))
        {
            found.insert(path);
        }
    }
}

#[allow(clippy::too_many_lines, clippy::format_collect, clippy::similar_names)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut files = BTreeSet::new();
    pdfs(Path::new(&args[0]), &mut files);
    let out = Path::new(&args[1]);
    let mut seen = BTreeSet::new();
    let mut totals: BTreeMap<String, usize> = BTreeMap::new();
    let mut count = |what: String| *totals.entry(what).or_default() += 1;
    let mut most = [0; 4];
    for path in files {
        let bytes = std::fs::read(&path).unwrap();
        let digest = sha2::Sha256::digest(&bytes);
        if !seen.insert(digest) {
            continue;
        }
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let document = match Document::open(&bytes) {
            Ok(document) => document,
            Err(error) => {
                println!("CLOSED {name}: {error}");
                count(format!("closed: {error}"));
                continue;
            }
        };
        count("opened".into());
        count(format!("opened: {}", document.structure()));
        for field in document.fields() {
            let Some(signed) = field.signed() else {
                count("empty field".into());
                continue;
            };
            count(format!("signature {}", signed.sub_filter()));
            match signed.cms() {
                None if signed.is_unfilled() => count("cms never filled".into()),
                None => {
                    println!("CMS {name}: not ber");
                    count("cms not ber".into());
                }
                Some(cms) => match cades::decode(cms) {
                    Ok(_) => count("cms decoded".into()),
                    Err(error) => {
                        println!("CMS {name} {}: {error}", signed.sub_filter());
                        count(format!("cms error: {error}"));
                    }
                },
            }
        }
        let time = SigningTime::from_unix_seconds(1_792_584_000).unwrap();
        let signer = common::certificate("signer-rsa");
        let options = Options::default().chain(vec![common::certificate("intermediate")]);
        let id: String = digest[..3].iter().map(|b| format!("{b:02x}")).collect();
        for (most, n) in most.iter_mut().zip(document.figures()) {
            *most = n.max(*most);
        }
        match document.sign(&signer, RSA, time, &options) {
            Ok(pending) => {
                let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
                let signed = pending.complete(&[value]).unwrap();
                assert!(signed.starts_with(&bytes));
                Document::open(&signed).unwrap();
                let save = |kind: &str, bytes: &[u8]| {
                    std::fs::write(out.join(format!("{name}-{id}{kind}.pdf")), bytes).unwrap();
                };
                save(".in", &bytes);
                save("", &signed);
                let stamp = Document::open(&signed)
                    .unwrap()
                    .document_time_stamp(8192)
                    .unwrap();
                let request = stamp
                    .request(DigestAlgorithm::Sha256, None, &mut common::FixedRng(0x92))
                    .unwrap();
                save(".t", &stamp.complete(&tsa::token(out, &request)).unwrap());
                count("signed".into());
            }
            Err(error) => {
                println!("UNSIGNED {name}: {error}");
                std::fs::write(out.join(format!("refused-{name}.in.pdf")), &bytes).unwrap();
                count(format!("refused: {error}"));
            }
        }
    }
    println!("most sections, decompressed, largest stream, objects: {most:?}");
    for (what, n) in totals {
        println!("{n:5} {what}");
    }
}
