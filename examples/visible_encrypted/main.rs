//! The trial of visible signatures and encrypted PDFs: signs the inputs of `oracles/trial/Inputs.java`
//! and, if given, the encrypted PDFs of a DSS checkout.

#[path = "../../tests/common/mod.rs"]
mod common;
mod corpus;
mod encrypted;
mod make;
mod visible;

use std::path::PathBuf;

fn main() {
    let mut args = std::env::args().skip(1).map(PathBuf::from);
    let usage = "visible_encrypted <inputs> <output> [DSS checkout]";
    let (input, output) = (args.next().expect(usage), args.next().expect(usage));
    std::fs::create_dir_all(&output).unwrap();
    let mut out = make::Output::new(output);
    visible::all(&input, &mut out);
    encrypted::all(&input, &mut out);
    if let Some(checkout) = args.next() {
        corpus::all(&checkout, &mut out);
    }
    out.finish();
}
