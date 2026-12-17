//! XAdES co-signature golden vectors; `oracles/dss` validates every signature in them and
//! co-signs the same to compare, and `oracles/autofirma` verifies them.

mod common;

use rades::xades::{Canonicalization, Document, EnvelopedForm, Options};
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
