//! The XML lines rades does not judge as DSS does yet.

/// The files each ticket still to be done has to judge; a file may wait for several.
const PENDING: [(u16, &[&str]); 1] = [
    // Countersignatures.
    (551, &[
        "age-enveloped-open-countersign-tampered.xml",
        "age-enveloped-open-countersign.xml",
        "autofirma-countersigned-rsa-countersign-tampered.xml",
        "autofirma-countersigned-rsa-countersign.xml",
        "autofirma-enveloped-rsa-sha512-countersign-detached-tampered.xml",
        "autofirma-enveloped-rsa-sha512-countersign-detached.xml",
        "autofirma-enveloped-rsa-sha512-countersign-tampered.xml",
        "autofirma-enveloped-rsa-sha512-countersign.xml",
        "autofirma-enveloping-rsa-countersign-tampered.xml",
        "autofirma-enveloping-rsa-countersign.xml",
        "autofirma-externally-detached-rsa-countersign-tampered.xml",
        "autofirma-externally-detached-rsa-countersign.xml",
        "bt-autofirma-countersigned-rsa.xml",
        "bt-dss-countersigned.xml",
        "detached-bytes-countersign-tampered.xml",
        "detached-bytes-countersign.xml",
        "dss-countersigned-countersign-tampered.xml",
        "dss-countersigned-countersign.xml",
        "dss-enveloped-ecdsa-countersign-detached-tampered.xml",
        "dss-enveloped-ecdsa-countersign-detached.xml",
        "dss-enveloping-rsa-countersign-tampered.xml",
        "dss-enveloping-rsa-countersign.xml",
        "enveloped-open-cosign-countersign-detached-tampered.xml",
        "enveloped-open-cosign-countersign-detached.xml",
        "enveloped-open-cosign-countersign-enveloped-tampered.xml",
        "enveloped-open-cosign-countersign-enveloped.xml",
        "enveloped-open-countersign-age-tampered.xml",
        "enveloped-open-countersign-age.xml",
        "enveloped-open-countersign-c14n10.xml",
        "enveloped-open-countersign-detached-tampered.xml",
        "enveloped-open-countersign-detached.xml",
        "enveloped-open-countersign-exclusive.xml",
        "enveloped-open-countersign-nested.xml",
        "enveloped-open-countersign-tampered.xml",
        "enveloped-open-countersign.xml",
        "enveloping-rsa-sha256-countersign.xml",
        "policy-store-countersign.xml",
    ]),
];

pub(super) fn is_pending(file: &str) -> bool {
    PENDING.iter().any(|(_, files)| files.contains(&file))
}
