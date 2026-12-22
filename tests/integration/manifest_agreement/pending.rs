//! Lines rades does not agree with yet, each waiting for a sub-issue of #544.

/// `AutoFirma`'s XAdES signs through a `ds:Manifest`, whose members are not checked yet (#553).
const PENDING: [&str; 2] = [
    "autofirma-s-xades-bt.asics",
    "autofirma-s-xades-cosign.asics",
];

pub(super) fn is_pending(file: &str) -> bool {
    PENDING.contains(&file)
}
