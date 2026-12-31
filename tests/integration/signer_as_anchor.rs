//! A signing certificate that is itself a trust anchor.

use crate::best_signature_time::{expiring, stamped_at};
use crate::chain::{report, sign};
use crate::common;

use std::time::Duration;

use rades::validation::Context;

/// 2026-12-31T00:00:00Z.
const NOW: Duration = Duration::from_secs(1_798_675_200);
/// 2026-12-20T00:00:00Z.
const EXPIRY: Duration = Duration::from_secs(1_797_724_800);
const PASSED: &str = "TOTAL-PASSED";
const NOT_REVOKED: &str = "INDETERMINATE/OUT_OF_BOUNDS_NOT_REVOKED";

#[test]
fn once_expired_it_goes_on_if_the_signature_existed_before() {
    let expired = expiring("signer-rsa", "intermediate", b"261220000000Z");
    let anchors = [expired.clone(), common::certificate("tsa")];
    let context = Context::new(NOW).trust_anchors(&anchors);
    let signature = sign(&expired, Vec::new());
    let judged = |signature: &[u8], context: &Context<'_>| {
        let report = report(signature, context);
        report.verdict().indication().to_string()
    };
    assert_eq!(judged(&signature, &context), NOT_REVOKED);
    let after = EXPIRY + Duration::from_secs(1);
    for (time, indication) in [(EXPIRY, PASSED), (after, NOT_REVOKED)] {
        assert_eq!(judged(&stamped_at(&signature, &[time]), &context), indication);
        assert_eq!(judged(&signature, &context.existed_at(time)), indication);
    }
}
