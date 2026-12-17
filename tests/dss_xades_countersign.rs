//! XAdES countersignature golden vectors; `oracles/dss` validates every signature in them and
//! countersigns the same to compare, and `oracles/autofirma` verifies them.

mod common;

use rades::xades::{Canonicalization, CountersignatureForm, Document, Options, SignaturePath};
use rades::{DigestAlgorithm, SignatureAlgorithm, SignatureValue, SigningTime};

/// 2026-10-21T15:00:00Z, three hours after the first signatures.
const SIGNING_TIME: u64 = 1_792_594_800;
const ECDSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
const RSA_SHA384: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha384);

fn countersign(
    name: &str,
    input: &str,
    targets: &[SignaturePath],
    form: CountersignatureForm,
    algorithm: SignatureAlgorithm,
    options: &Options,
) -> Vec<u8> {
    let signer = match algorithm {
        SignatureAlgorithm::Ecdsa(_) => "signer-ecdsa",
        _ => "signer-rsa",
    };
    let pending = Document::open(&common::read(input))
        .unwrap()
        .countersign(
            targets,
            form,
            &common::certificate(signer),
            algorithm,
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            options,
        )
        .unwrap();
    let values: Vec<SignatureValue> = pending
        .data_to_sign()
        .iter()
        .map(|data| match algorithm {
            SignatureAlgorithm::Ecdsa(_) => common::sign_ecdsa(signer, data),
            _ => common::sign_rsa_pkcs1(signer, data),
        })
        .collect();
    let countersigned = pending.complete(&values).unwrap();
    common::assert_golden(&format!("xades/{name}.xml"), &countersigned);
    countersigned
}

fn first() -> [SignaturePath; 1] {
    [SignaturePath::signature(0)]
}

fn tampered(name: &str, signed: &[u8]) {
    let changed = common::replace(signed, b"T15:00:00Z<", b"T16:00:00Z<");
    common::assert_golden(&format!("xades/{name}-tampered.xml"), &changed);
}

#[test]
fn countersignatures_of_rades_signatures_match_their_golden_vectors() {
    let enveloped = CountersignatureForm::Enveloped;
    let c14n11 = countersign(
        "enveloped-open-countersign",
        "xades/enveloped-open.xml",
        &first(),
        enveloped,
        ECDSA_SHA256,
        &Options::default(),
    );
    tampered("enveloped-open-countersign", &c14n11);
    for (name, canonicalization) in [
        ("exclusive", Canonicalization::Exclusive),
        ("c14n10", Canonicalization::Inclusive10),
    ] {
        countersign(
            &format!("enveloped-open-countersign-{name}"),
            "xades/enveloped-open.xml",
            &first(),
            enveloped,
            ECDSA_SHA256,
            &Options::default().content_canonicalization(canonicalization),
        );
    }
    let detached = countersign(
        "enveloped-open-countersign-detached",
        "xades/enveloped-open.xml",
        &first(),
        CountersignatureForm::Detached,
        ECDSA_SHA256,
        &Options::default(),
    );
    tampered("enveloped-open-countersign-detached", &detached);
    countersign(
        "enveloped-open-countersign-nested",
        "xades/enveloped-open-countersign-exclusive.xml",
        &[SignaturePath::signature(0).countersignature(0)],
        enveloped,
        RSA_SHA384,
        &Options::default().content_canonicalization(Canonicalization::Exclusive),
    );
    let over_content = countersign(
        "detached-bytes-countersign",
        "xades/detached-bytes.xml",
        &first(),
        enveloped,
        ECDSA_SHA256,
        &Options::default(),
    );
    tampered("detached-bytes-countersign", &over_content);
    countersign(
        "enveloping-rsa-sha256-countersign",
        "xades/enveloping-rsa-sha256.xml",
        &first(),
        enveloped,
        ECDSA_SHA256,
        &Options::default().content_canonicalization(Canonicalization::Exclusive),
    );
}

#[test]
fn several_targets_in_one_operation_match_their_golden_vectors() {
    for (name, form) in [
        ("enveloped", CountersignatureForm::Enveloped),
        ("detached", CountersignatureForm::Detached),
    ] {
        let signed = countersign(
            &format!("enveloped-open-cosign-countersign-{name}"),
            "xades/enveloped-open-cosign.xml",
            &[SignaturePath::signature(0), SignaturePath::signature(1)],
            form,
            RSA_SHA384,
            &Options::default(),
        );
        tampered(
            &format!("enveloped-open-cosign-countersign-{name}"),
            &signed,
        );
    }
}

#[test]
fn countersignatures_of_autofirmas_and_dsss_signatures_match_their_golden_vectors() {
    let enveloped = CountersignatureForm::Enveloped;
    let detached = CountersignatureForm::Detached;
    for (name, input, targets, form) in [
        (
            "autofirma-enveloping-rsa-countersign",
            "autofirma/xades-enveloping-rsa.xml",
            first().to_vec(),
            enveloped,
        ),
        (
            "autofirma-enveloped-rsa-sha512-countersign",
            "autofirma/xades-enveloped-rsa-sha512.xml",
            first().to_vec(),
            enveloped,
        ),
        (
            "autofirma-enveloped-rsa-sha512-countersign-detached",
            "autofirma/xades-enveloped-rsa-sha512.xml",
            first().to_vec(),
            detached,
        ),
        (
            "autofirma-countersigned-rsa-countersign",
            "autofirma/xades-countersigned-rsa.xml",
            vec![SignaturePath::signature(0).countersignature(0)],
            enveloped,
        ),
        (
            "autofirma-externally-detached-rsa-countersign",
            "autofirma/xades-externally-detached-rsa.xml",
            first().to_vec(),
            enveloped,
        ),
        (
            "dss-enveloping-rsa-countersign",
            "xades-foreign/dss-enveloping-rsa.xml",
            first().to_vec(),
            enveloped,
        ),
        (
            "dss-enveloped-ecdsa-countersign-detached",
            "xades-foreign/dss-enveloped-ecdsa.xml",
            first().to_vec(),
            detached,
        ),
        (
            "dss-countersigned-countersign",
            "xades-foreign/dss-countersigned.xml",
            vec![SignaturePath::signature(0).countersignature(0)],
            enveloped,
        ),
    ] {
        let signed = countersign(
            name,
            input,
            &targets,
            form,
            ECDSA_SHA256,
            &Options::default(),
        );
        tampered(name, &signed);
    }
}
