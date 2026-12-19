//! XAdES co-signature golden vectors; `oracles/dss` validates every signature in them and
//! co-signs the same to compare, and `oracles/autofirma` verifies them.

use crate::common;

use rades::xades::{Canonicalization, Detached, Document, EnvelopedForm, Options, Root};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

/// 2026-10-21T13:00:00Z, an hour after the first signatures.
const SIGNING_TIME: u64 = 1_792_587_600;

fn co_sign(
    name: &str,
    input: &str,
    form: EnvelopedForm,
    algorithm: SignatureAlgorithm,
    options: &Options,
) -> Vec<u8> {
    let signer = match algorithm {
        SignatureAlgorithm::Ecdsa(_) => "signer-ecdsa",
        _ => "signer-rsa",
    };
    let pending = Document::open(&common::read(input))
        .unwrap()
        .co_sign_enveloped(
            form,
            "text/xml",
            &common::certificate(signer),
            algorithm,
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            options,
        )
        .unwrap();
    let data = &pending.data_to_sign()[0];
    let value = match algorithm {
        SignatureAlgorithm::Ecdsa(_) => common::sign_ecdsa(signer, data),
        _ => common::sign_rsa_pkcs1(signer, data),
    };
    let both = pending.complete(&[value]).unwrap();
    common::assert_golden(&format!("xades/{name}.xml"), &both);
    both
}

#[test]
fn co_signatures_of_the_open_form_match_their_golden_vectors() {
    let ecdsa = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
    let open = co_sign(
        "enveloped-open-cosign",
        "xades/enveloped-open.xml",
        EnvelopedForm::Open,
        ecdsa,
        &Options::default(),
    );
    co_sign(
        "enveloped-open-cosign-alone",
        "xades/enveloped-open.xml",
        EnvelopedForm::Alone,
        ecdsa,
        &Options::default().content_canonicalization(Canonicalization::Exclusive),
    );
    let content = common::replace(&open, b"Hello", b"Jello");
    common::assert_golden("xades/enveloped-open-cosign-tampered.xml", &content);
    let second = common::replace(&open, b"T13:00:00Z<", b"T14:00:00Z<");
    common::assert_golden("xades/enveloped-open-cosign-tampered-second.xml", &second);
}

#[test]
fn co_signatures_of_autofirmas_enveloped_signatures_match_their_golden_vectors() {
    for fixture in ["sha512", "age"] {
        let signed = co_sign(
            &format!("autofirma-enveloped-rsa-{fixture}-cosign"),
            &format!("autofirma/xades-enveloped-rsa-{fixture}.xml"),
            EnvelopedForm::Open,
            SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha384),
            &Options::default(),
        );
        let tampered = common::replace(&signed, b"rades test", b"rades best");
        common::assert_golden(
            &format!("xades/autofirma-enveloped-rsa-{fixture}-cosign-tampered.xml"),
            &tampered,
        );
    }
}

fn co_sign_wrapped(name: &str, input: &str, root: Root, references: &[Detached]) -> Vec<u8> {
    let document = Document::open(&common::read(input)).unwrap();
    let certificate = common::certificate("signer-ecdsa");
    let algorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
    let time = SigningTime::from_unix_seconds(SIGNING_TIME).unwrap();
    let options = Options::default();
    let pending = if references.is_empty() {
        document.co_sign_enveloping(root, &certificate, algorithm, time, &options)
    } else {
        document.co_sign_detached(root, references, &certificate, algorithm, time, &options)
    }
    .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    let both = pending.complete(&[value]).unwrap();
    common::assert_golden(&format!("xades/{name}.xml"), &both);
    both
}

#[test]
fn co_signatures_of_enveloping_signatures_match_their_golden_vectors() {
    for (name, input, root, content) in [
        (
            "enveloping-cosign",
            "xades/enveloping-rsa-sha256.xml",
            "signers",
            &b"SGVsbG8sIFhBZEVTIQo="[..],
        ),
        (
            "autofirma-enveloping-rsa-cosign",
            "autofirma/xades-enveloping-rsa.xml",
            "AFIRMA",
            b"cmFkZXMgdGVzdCBjb250ZW50Cg==",
        ),
    ] {
        let signed = co_sign_wrapped(name, input, Root::new(root), &[]);
        let tampered = common::replace(&signed, content, b"SmVsbG8sIFhBZEVTIQo=");
        common::assert_golden(&format!("xades/{name}-tampered.xml"), &tampered);
        let second = common::replace(&signed, b"T13:00:00Z<", b"T14:00:00Z<");
        common::assert_golden(&format!("xades/{name}-tampered-second.xml"), &second);
    }
}

#[test]
fn co_signatures_of_detached_signatures_match_their_golden_vectors() {
    let hello = common::read("xades/hello.txt");
    let digest = {
        use sha2::Digest as _;
        sha2::Sha256::digest(&hello).to_vec()
    };
    let content = common::read("pki/content.txt");
    for (name, input, root, reference) in [
        (
            "detached-bytes-cosign",
            "xades/detached-bytes.xml",
            "signers",
            Detached::from_bytes("hello.txt", "text/plain", &hello),
        ),
        (
            "detached-digest-cosign",
            "xades/detached-digest.xml",
            "signers",
            Detached::from_digest("hello.txt", "text/plain", &digest),
        ),
        (
            "autofirma-externally-detached-rsa-cosign",
            "autofirma/xades-externally-detached-rsa.xml",
            "AFIRMA",
            Detached::from_bytes("content.txt", "text/plain", &content),
        ),
    ] {
        let signed = co_sign_wrapped(name, input, Root::new(root), &[reference]);
        let second = common::replace(&signed, b"T13:00:00Z<", b"T14:00:00Z<");
        common::assert_golden(&format!("xades/{name}-tampered-second.xml"), &second);
    }
}
