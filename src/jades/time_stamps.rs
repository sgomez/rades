//! The tokens of `adoTst` and `sigTst`, as validation reads them.

use super::Signature;
use super::read::base64_either;
use crate::cades::TimeStamps;
use crate::json::{self, Value};
use crate::time_stamp::TimeStampToken;

impl Signature {
    /// Those of a signed `adoTst`.
    pub(super) fn content_time_stamp_values(&self) -> TimeStamps {
        let mut stamps = TimeStamps::default();
        let container = self.get("adoTst").filter(|_| self.is_signed("adoTst"));
        if let Some(container) = container {
            read(Some(container), &mut stamps);
        }
        stamps
    }

    /// Those of the `sigTst` components, in their order.
    pub(super) fn signature_time_stamp_values(&self) -> TimeStamps {
        let mut stamps = TimeStamps::default();
        for component in self.components() {
            if component.name() == Some("sigTst") {
                let root = json::parse(component.json()).ok();
                read(
                    root.as_ref().and_then(|root| root.get("sigTst")),
                    &mut stamps,
                );
            }
        }
        stamps
    }
}

/// Reads a `tstContainer`; whatever is not a token, the container itself included, is kept apart.
fn read(container: Option<&Value>, stamps: &mut TimeStamps) {
    let entries = container.and_then(|container| container.get("tstTokens")?.as_array());
    let Some(entries) = entries else {
        stamps.others.push(Vec::new());
        return;
    };
    for entry in entries {
        let value = entry.get("val").and_then(Value::as_str);
        let der = value.and_then(base64_either).unwrap_or_default();
        match TimeStampToken::read_attribute(&der) {
            Ok(token) => stamps.tokens.push(token),
            Err(_) => stamps.others.push(der),
        }
    }
}
