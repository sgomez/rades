//! The B-B and B-T cases DSS tests itself with, signed by rades:
//! `cargo run --release --example pades_cases <output directory>`. Needs `openssl` for the test TSA.
//! `oracles/dss/ComparePades.java` signs `<case>.in.pdf` with DSS, validates `<case>.pdf` and compares.

mod base;
#[path = "../../tests/common/mod.rs"]
mod common;
mod tsa;

use std::path::PathBuf;

use base::{Kind, pdf};
use rades::pades::{Certification, Document, Options, PendingSignature};
use rades::time_stamp::TimeStampRequest;
use rades::{
    CommitmentType, CommitmentTypeIndication, DigestAlgorithm, ExplicitPolicy, ObjectIdentifier,
    PolicyHashAlgorithm, SignatureAlgorithm, SignerAttributesV2, SigningTime, time_stamp,
};

const TIME: u64 = 1_792_584_000;
const RSA: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ECDSA: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
const ALLOWANCE: usize = 8192;

struct Cases {
    dir: PathBuf,
}

impl Cases {
    fn save(&self, name: &str, input: &[u8], output: &[u8]) {
        assert!(output.len() >= input.len());
        Document::open(output).unwrap();
        std::fs::write(self.dir.join(format!("{name}.in.pdf")), input).unwrap();
        std::fs::write(self.dir.join(format!("{name}.pdf")), output).unwrap();
    }

    fn check(
        &self,
        name: &str,
        input: &[u8],
        algorithm: SignatureAlgorithm,
        options: &Options,
    ) -> Vec<u8> {
        let output = sign(input, algorithm, options);
        assert_eq!(
            output,
            sign(input, algorithm, options),
            "{name} is not reproducible"
        );
        self.save(name, input, &output);
        output
    }

    fn token(&self, request: &TimeStampRequest) -> time_stamp::TimeStampToken {
        tsa::token(&self.dir, request)
    }

    fn stamp(&self, input: &[u8], field: &str, algorithm: DigestAlgorithm) -> Vec<u8> {
        let document = Document::open(input).unwrap();
        let request = document
            .signature_time_stamp_request(field, algorithm, None, &mut common::FixedRng(0x91))
            .unwrap();
        document
            .add_signature_time_stamp(field, &self.token(&request))
            .unwrap()
    }

    fn document_stamp(&self, input: &[u8]) -> Vec<u8> {
        let pending = Document::open(input)
            .unwrap()
            .document_time_stamp(ALLOWANCE)
            .unwrap();
        let request = pending
            .request(DigestAlgorithm::Sha256, None, &mut common::FixedRng(0x92))
            .unwrap();
        pending.complete(&self.token(&request)).unwrap()
    }
}

fn pending(
    input: &[u8],
    algorithm: SignatureAlgorithm,
    options: &Options,
) -> Result<PendingSignature, rades::Error> {
    let signer = match algorithm {
        SignatureAlgorithm::Ecdsa(_) => "signer-ecdsa",
        _ => "signer-rsa",
    };
    let time = SigningTime::from_unix_seconds(TIME).unwrap();
    Document::open(input)?.sign(&common::certificate(signer), algorithm, time, options)
}

fn finish(pending: PendingSignature) -> Vec<u8> {
    let data = &pending.data_to_sign()[0];
    let value = match data.algorithm() {
        SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1("signer-rsa", data),
        SignatureAlgorithm::RsaPss(_) => common::sign_rsa_pss("signer-rsa", data),
        _ => common::sign_ecdsa("signer-ecdsa", data),
    };
    pending.complete(&[value]).unwrap()
}

fn sign(input: &[u8], algorithm: SignatureAlgorithm, options: &Options) -> Vec<u8> {
    finish(pending(input, algorithm, options).unwrap())
}

fn options() -> Options {
    Options::default().chain(vec![common::certificate("intermediate")])
}

fn refused(name: &str, input: &[u8], options: &Options) {
    println!(
        "refused  {name}: {}",
        pending(input, RSA, options).unwrap_err()
    );
}

fn main() {
    let cases = Cases {
        dir: std::env::args().nth(1).unwrap().into(),
    };
    let plain = pdf("1.7", Kind::Table, false, None);
    let form = pdf("1.7", Kind::Table, true, None);
    algorithms(&cases, &plain);
    attributes(&cases, &plain);
    structures(&cases);
    fields(&cases, &plain, &form);
    time_stamps(&cases, &plain, &form);
}

fn algorithms(cases: &Cases, plain: &[u8]) {
    for (digest, name) in [
        (DigestAlgorithm::Sha256, "sha256"),
        (DigestAlgorithm::Sha384, "sha384"),
        (DigestAlgorithm::Sha512, "sha512"),
        (DigestAlgorithm::Sha3_256, "sha3-256"),
        (DigestAlgorithm::Sha3_384, "sha3-384"),
        (DigestAlgorithm::Sha3_512, "sha3-512"),
    ] {
        for (algorithm, scheme) in [
            (SignatureAlgorithm::RsaPkcs1v15(digest), "rsa"),
            (SignatureAlgorithm::RsaPss(digest), "pss"),
            (SignatureAlgorithm::Ecdsa(digest), "ecdsa"),
        ] {
            cases.check(&format!("{scheme}-{name}"), plain, algorithm, &options());
        }
    }
}

fn attributes(cases: &Cases, plain: &[u8]) {
    let texts = options()
        .reason("DSS testing")
        .location("Luxembourg")
        .contact_info("Jira")
        .name("Ñandú 2");
    cases.check("dictionary", plain, RSA, &texts);
    cases.check("only-signer", plain, RSA, &Options::default());
    let chain = vec![
        common::certificate("intermediate"),
        common::certificate("root"),
    ];
    cases.check("with-root", plain, RSA, &options().chain(chain));
    let policy = ExplicitPolicy::new(
        ObjectIdentifier::new_unwrap("1.2.3.4.5.6"),
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        vec![0x5a; 32],
    );
    cases.check("policy", plain, RSA, &options().signature_policy(policy));
    let origin = CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin);
    cases.check(
        "commitment",
        plain,
        RSA,
        &options().commitment_type(origin.clone()),
    );
    let roles = SignerAttributesV2::claimed_roles(["supplier"]);
    cases.check("roles", plain, RSA, &options().signer_attributes(roles));
    refused(
        "reason-and-commitment",
        plain,
        &options().reason("x").commitment_type(origin),
    );
    cases.check(
        "large-space",
        plain,
        RSA,
        &options().time_stamp_allowance(100_000),
    );
    for (name, digest) in [
        ("content-time-stamp", DigestAlgorithm::Sha256),
        ("content-time-stamp-sha512", DigestAlgorithm::Sha512),
    ] {
        let waiting = pending(plain, RSA, &options().time_stamp_allowance(ALLOWANCE)).unwrap();
        let request = waiting
            .content_time_stamp_request(digest, None, &mut common::FixedRng(0x90))
            .unwrap();
        let stamped = waiting
            .with_content_time_stamp(cases.token(&request))
            .unwrap();
        cases.save(name, plain, &finish(stamped));
    }
}

fn structures(cases: &Cases) {
    for (kind, name) in [
        (Kind::Table, "table"),
        (Kind::Stream, "stream"),
        (Kind::Hybrid, "hybrid"),
    ] {
        let input = pdf("1.5", kind, false, None);
        let once = cases.check(&format!("{name}-new-form"), &input, RSA, &options());
        let twice = cases.check(&format!("{name}-second"), &once, ECDSA, &options());
        cases.check(&format!("{name}-third"), &twice, RSA, &options());
        let form = pdf("1.5", kind, true, None);
        cases.check(&format!("{name}-old-form"), &form, RSA, &options());
        cases.check(
            &format!("{name}-existing"),
            &form,
            RSA,
            &options().existing_field("first"),
        );
    }
    let mut spaces = pdf("1.4", Kind::Table, false, None);
    spaces.extend(b"   \n \n");
    cases.check("blank-after-eof", &spaces, RSA, &options());
    let mut unfilled = sign(&spaces, RSA, &options());
    let range = {
        let document = Document::open(&unfilled).unwrap();
        let range = document.fields()[0].signed().unwrap().byte_range().to_vec();
        usize::try_from(range[1]).unwrap() + 1..usize::try_from(range[2]).unwrap() - 1
    };
    unfilled[range].fill(b'0');
    cases.check("unfilled-before", &unfilled, RSA, &options());
    refused("not-pdf", b"Hello world", &options());
}

fn fields(cases: &Cases, plain: &[u8], form: &[u8]) {
    let first = || options().existing_field("first");
    let second = || options().existing_field("second");
    cases.check(
        "same-instant",
        &sign(plain, RSA, &options()),
        RSA,
        &options(),
    );
    for (p, certification) in [
        (1, Certification::NoChanges),
        (2, Certification::FormFilling),
        (3, Certification::Annotations),
    ] {
        let certified = cases.check(
            &format!("certified-{p}"),
            form,
            RSA,
            &first().certification(certification),
        );
        if p == 1 {
            refused("sign-after-certified-1", &certified, &second());
            continue;
        }
        cases.check(
            &format!("certified-{p}-existing"),
            &certified,
            ECDSA,
            &second(),
        );
        cases.check(
            &format!("certified-{p}-new-field"),
            &certified,
            ECDSA,
            &options(),
        );
    }
    let signed = sign(form, RSA, &first());
    refused(
        "certify-after-signature",
        &signed,
        &second().certification(Certification::FormFilling),
    );
    refused("sign-a-signed-field", &signed, &first());
    refused(
        "sign-a-missing-field",
        form,
        &options().existing_field("third"),
    );
    refused("create-a-taken-field", form, &options().new_field("first"));
    for (name, lock) in [
        ("lock-first", "/Action /Include /Fields [(first)]"),
        ("lock-second", "/Action /Include /Fields [(second)]"),
        ("lock-all-but-second", "/Action /Exclude /Fields [(second)]"),
        ("lock-all", "/Action /All"),
    ] {
        let locked = cases.check(
            name,
            &pdf("1.7", Kind::Table, true, Some(lock)),
            RSA,
            &first(),
        );
        for (what, then) in [("existing", second()), ("new-field", options())] {
            let name = format!("{name}-{what}");
            if pending(&locked, ECDSA, &then).is_ok() {
                cases.check(&name, &locked, ECDSA, &then);
            } else {
                std::fs::write(cases.dir.join(format!("{name}.in.pdf")), &locked).unwrap();
                refused(&name, &locked, &then);
            }
        }
    }
}

fn time_stamps(cases: &Cases, plain: &[u8], form: &[u8]) {
    let roomy = options().time_stamp_allowance(ALLOWANCE);
    let signed = sign(plain, RSA, &roomy);
    let stamped = cases.stamp(&signed, "Signature1", DigestAlgorithm::Sha256);
    cases.save("t-signature", plain, &stamped);
    let ecdsa = cases.stamp(
        &sign(plain, ECDSA, &roomy),
        "Signature1",
        DigestAlgorithm::Sha512,
    );
    cases.save("t-signature-ecdsa", plain, &ecdsa);
    cases.save(
        "t-signature-twice",
        plain,
        &cases.stamp(&stamped, "Signature1", DigestAlgorithm::Sha512),
    );
    for (kind, name) in [
        (Kind::Table, "table"),
        (Kind::Stream, "stream"),
        (Kind::Hybrid, "hybrid"),
    ] {
        let signed = sign(&pdf("1.5", kind, false, None), RSA, &options());
        let stamped = cases.document_stamp(&signed);
        cases.save(&format!("t-document-{name}"), &signed, &stamped);
        cases.save(
            &format!("t-document-{name}-twice"),
            &stamped,
            &cases.document_stamp(&stamped),
        );
    }
    cases.save("t-both", plain, &cases.document_stamp(&stamped));
    let after = sign(&stamped, ECDSA, &options());
    cases.save("t-then-signed", &stamped, &after);
    let first = options().existing_field("first");
    let certified = sign(form, RSA, &first.certification(Certification::NoChanges));
    cases.save(
        "t-document-certified-1",
        &certified,
        &cases.document_stamp(&certified),
    );

    let rng = &mut common::FixedRng(0x91);
    let tight = sign(plain, RSA, &options());
    let document = Document::open(&tight).unwrap();
    let request = document
        .signature_time_stamp_request("Signature1", DigestAlgorithm::Sha256, None, rng)
        .unwrap();
    let error = document.add_signature_time_stamp("Signature1", &cases.token(&request));
    println!("refused  t-no-room: {}", error.unwrap_err());
    let error = Document::open(&after)
        .unwrap()
        .signature_time_stamp_request("Signature1", DigestAlgorithm::Sha256, None, rng);
    println!("refused  t-covered: {}", error.unwrap_err());
    let error = Document::open(plain)
        .unwrap()
        .document_time_stamp(ALLOWANCE);
    println!("refused  t-document-unsigned: {}", error.unwrap_err());
}
