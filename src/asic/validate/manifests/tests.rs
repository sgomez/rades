use super::octets;
use crate::validation::{FindingKind, FormatFault, Material};

#[test]
fn the_text_of_a_finding_counts() {
    let nonconformant = |name: &str| FindingKind::FormatFailure {
        fault: FormatFault::NonconformantAsicManifest {
            name: name.to_owned(),
        },
    };
    let unsupported = |algorithm: &str| FindingKind::UnsupportedAlgorithm {
        algorithm: algorithm.to_owned(),
        material: Material::MessageDigest,
    };
    let text = "x".repeat(100);
    for (with, without) in [
        (nonconformant(&text), nonconformant("")),
        (unsupported(&text), unsupported("")),
    ] {
        assert_eq!(octets(&with), octets(&without) + text.len());
    }
}
