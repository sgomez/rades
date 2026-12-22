//! The XML lines rades does not judge as DSS does yet.

/// The files each ticket still to be done has to judge; a file may wait for several.
const PENDING: [(u16, &[&str]); 1] = [
    // Detached documents.
    (550, &[
        "autofirma-externally-detached-rsa-cosign-tampered-second.xml",
        "autofirma-externally-detached-rsa-cosign.xml",
        "autofirma-externally-detached-rsa-countersign-tampered.xml",
        "autofirma-externally-detached-rsa-countersign.xml",
        "bt-autofirma-externally-detached-rsa.xml",
        "bt-detached-bytes-cosign.xml",
        "bt-detached-digest.xml",
        "detached-bytes-cosign-tampered-second.xml",
        "detached-bytes-cosign.xml",
        "detached-bytes-countersign-tampered.xml",
        "detached-bytes-countersign.xml",
        "detached-bytes.xml",
        "detached-commitment-objects.xml",
        "detached-digest-cosign-tampered-second.xml",
        "detached-digest-cosign.xml",
        "detached-digest.xml",
        "detached-individual-time-stamp.xml",
        "detached-keyinfo.xml",
        "detached-tampered-digest.xml",
        "detached-two.xml",
    ]),
];

pub(super) fn is_pending(file: &str) -> bool {
    PENDING.iter().any(|(_, files)| files.contains(&file))
}
