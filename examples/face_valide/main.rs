//! Signs the two files of the upload to `FACe` and `VALIDe` (wayfinder ticket 248) in two phases:
//! `cargo run --example face_valide -- <facturae|age> <cert> <in.xml> <out.xml> [--c14n10]
//! [--role emisor|receptor|tercero] [--v1]`. Writes `<out>.tbs`, waits for the signer to write the
//! signature value to `<out>.sig`, then writes `<out>`.

#![allow(missing_docs, clippy::print_stdout, clippy::similar_names)]

use std::io::BufRead;
use std::time::{SystemTime, UNIX_EPOCH};

use rades::xades::{Canonicalization, Document, Enveloped, Options, Signer};
use rades::{
    Certificate, CommitmentType, DigestAlgorithm, ExplicitPolicy, ObjectIdentifier,
    PolicyHashAlgorithm, SignatureAlgorithm, SignatureValue, SignerAttributesV2, SignerLocation,
    SigningTime,
};

const FACTURAE_V3_1: &str = "http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf";
const FACTURAE_V3_1_SHA1: [u8; 20] = [
    0x3a, 0x18, 0xb1, 0x97, 0xab, 0xa9, 0x0f, 0xa6, 0xaf, 0xf0, 0xde, 0xe9, 0x12, 0xf0, 0xc0, 0x06,
    0x11, 0x0b, 0xea, 0x13,
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [kind, cert, input, output, flags @ ..] = args.as_slice() else {
        return Err(
            "usage: face_valide <facturae|age> <cert> <in.xml> <out.xml> [--c14n10] [--role r] \
             [--place city/country] [--commitment proof-of-origin] [--v1] [--open | --target id]"
                .into(),
        );
    };
    let cert_bytes = std::fs::read(cert)?;
    let certificate = match std::str::from_utf8(&cert_bytes) {
        Ok(pem) if pem.contains("-----BEGIN") => Certificate::from_pem(pem)?,
        _ => Certificate::from_der(&cert_bytes)?,
    };
    let mut options = Options::default().sign_key_info();
    if flags.iter().any(|f| f == "--c14n10") {
        options = options.canonicalization(Canonicalization::Inclusive10);
    }
    if flags.iter().any(|f| f == "--v1") {
        options = options.v1_properties();
    }
    if let Some(role) = value(flags, "--role")? {
        options = options.signer_attributes(SignerAttributesV2::claimed_roles([role]));
    }
    if let Some(place) = value(flags, "--place")? {
        let (city, country) = place.split_once('/').ok_or("--place is city/country")?;
        options = options.signer_location(SignerLocation::new().locality(city).country(country));
    }
    if let Some(commitment) = value(flags, "--commitment")? {
        if commitment != "proof-of-origin" {
            return Err("--commitment takes proof-of-origin".into());
        }
        options = options.commitment_type(CommitmentType::ProofOfOrigin);
    }
    let form = match value(flags, "--target")? {
        Some(id) => Enveloped::Element(id),
        None if flags.iter().any(|f| f == "--open") => Enveloped::Open,
        None => Enveloped::Alone,
    };
    options = match kind.as_str() {
        "facturae" => options
            // The OID is never written: policy_uri replaces it.
            .signature_policy(ExplicitPolicy::new(
                ObjectIdentifier::new_unwrap("2.16.724.1.3.1.1.2.1.9"),
                PolicyHashAlgorithm::Sha1,
                FACTURAE_V3_1_SHA1.to_vec(),
            ))
            .policy_uri(FACTURAE_V3_1),
        "age" => options.signature_policy(ExplicitPolicy::age_v1_9()),
        _ => return Err("the kind is facturae or age".into()),
    };
    let signer = Signer {
        certificate: &certificate,
        algorithm: SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        time: SigningTime::from_unix_seconds(
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        )?,
    };
    let document = Document::open(&std::fs::read(input)?)?;
    let pending = document.sign(form, signer, &options)?;
    let tbs = format!("{output}.tbs");
    let sig = format!("{output}.sig");
    std::fs::write(&tbs, pending.data_to_sign()[0].bytes())?;
    println!("Data to sign: {tbs}. Sign it with RSA PKCS#1 v1.5 and SHA-256, for instance:");
    println!("  openssl dgst -sha256 -sign key.pem -out {sig} {tbs}");
    println!("  pkcs11-tool --sign -m SHA256-RSA-PKCS -i {tbs} -o {sig}");
    println!("Then press Enter.");
    std::io::stdin().lock().lines().next();
    let signed = pending.complete(&[SignatureValue::new(std::fs::read(&sig)?)])?;
    std::fs::write(output, signed)?;
    std::fs::remove_file(&tbs)?;
    std::fs::remove_file(&sig)?;
    println!("Signed: {output}");
    Ok(())
}

fn value<'a>(flags: &'a [String], name: &str) -> Result<Option<&'a str>, String> {
    match flags.iter().position(|f| f == name) {
        None => Ok(None),
        Some(i) => flags
            .get(i + 1)
            .map(|v| Some(v.as_str()))
            .ok_or_else(|| format!("{name} needs a value")),
    }
}
