//! What a signature breaks of TS 119 182-1, or of `crit` where RFC 7515 lets a reader accept it.

use std::fmt;

use crate::json::Value;

/// A fault that does not stop a signature being read but bars co-signing, countersigning and
/// augmenting it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Defect {
    /// `etsiU` is not an array.
    ComponentsNotArray,
    /// `etsiU` is an empty array.
    EmptyComponents,
    /// `etsiU` mixes base64url and clear components.
    MixedComponents,
    /// `etsiU` is in the protected header, where nothing can be appended to it.
    SignedComponents,
    /// `sigD` or `b64` is present and `crit` does not name it.
    NotCritical {
        /// The header parameter.
        name: String,
    },
    /// Neither `iat` nor `sigT`.
    NoSigningTime,
    /// Both `iat` and `sigT`.
    IatAndSigT,
    /// `x5t`, which TS 119 182-1 forbids.
    X5t,
    /// None of `x5t#S256`, `x5t#o`, `sigX5ts` and `x5c` in the protected header.
    NoCertificateReference,
    /// `sigX5ts` with `x5t#S256` or `x5t#o`: more than one reference of the signing certificate.
    SeveralCertificateReferences,
    /// `crit` is not an array.
    CritNotArray,
    /// `crit` is an empty array.
    CritEmpty,
    /// An entry of `crit` is not a string.
    CritEntryNotString,
    /// `crit` names a header parameter twice.
    CritRepeated {
        /// The header parameter.
        name: String,
    },
    /// `crit` names a header parameter RFC 7515 defines.
    CritRegistered {
        /// The header parameter.
        name: String,
    },
    /// `crit` names a header parameter neither header has.
    CritAbsent {
        /// The header parameter.
        name: String,
    },
    /// `crit` names a claim rades reads that no `JAdES` specification defines as a header parameter.
    CritNotJades {
        /// The header parameter.
        name: String,
    },
    /// A header parameter rades reads is not written as its specification says.
    Malformed {
        /// The header parameter.
        name: &'static str,
        /// What is wrong.
        reason: &'static str,
    },
}

impl fmt::Display for Defect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ComponentsNotArray => f.write_str("etsiU is not an array"),
            Self::EmptyComponents => f.write_str("etsiU is empty"),
            Self::MixedComponents => f.write_str("etsiU mixes base64url and clear components"),
            Self::SignedComponents => f.write_str("etsiU is in the protected header"),
            Self::NotCritical { name } => write!(f, "{name} is not in crit"),
            Self::NoSigningTime => f.write_str("neither iat nor sigT"),
            Self::IatAndSigT => f.write_str("both iat and sigT"),
            Self::X5t => f.write_str("x5t is present"),
            Self::NoCertificateReference => {
                f.write_str("no x5t#S256, x5t#o, sigX5ts or x5c in the protected header")
            }
            Self::SeveralCertificateReferences => {
                f.write_str("sigX5ts together with x5t#S256 or x5t#o")
            }
            Self::CritNotArray => f.write_str("crit is not an array"),
            Self::CritEmpty => f.write_str("crit is empty"),
            Self::CritEntryNotString => f.write_str("crit has an entry that is not a string"),
            Self::CritRepeated { name } => write!(f, "crit names {name} twice"),
            Self::CritRegistered { name } => write!(f, "crit names {name}, which rfc 7515 defines"),
            Self::CritAbsent { name } => write!(f, "crit names {name}, which the header lacks"),
            Self::CritNotJades { name } => {
                write!(f, "crit names {name}, which no jades specification defines")
            }
            Self::Malformed { name, reason } => write!(f, "{name} is {reason}"),
        }
    }
}

/// The header parameters RFC 7515 defines, which `crit` must not name (section 4.1.11).
const REGISTERED: &[&str] = &[
    "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit",
];

/// Claims of RFC 7519 rades understands in `crit` that no `JAdES` specification defines as header
/// parameters; `exp` is one of TS 119 411-5.
const NOT_JADES: &[&str] = &["nbf"];

/// The defects of a signature with these headers, as JSON objects.
pub(super) fn find(protected: Option<&Value>, unprotected: Option<&Value>) -> Vec<Defect> {
    let headers = || protected.into_iter().chain(unprotected);
    let get = |name: &str| headers().find_map(|header| header.get(name));
    let signed = |name: &str| protected.and_then(|header| header.get(name)).is_some();
    let mut defects = Vec::new();
    components(get("etsiU"), &mut defects);
    if signed("etsiU") {
        defects.push(Defect::SignedComponents);
    }
    let critical = crit(get("crit"), |name| get(name).is_some(), &mut defects);
    for name in ["sigD", "b64"] {
        if get(name).is_some() && !critical.contains(&name) {
            defects.push(Defect::NotCritical {
                name: name.to_owned(),
            });
        }
    }
    match (get("iat").is_some(), get("sigT").is_some()) {
        (false, false) => defects.push(Defect::NoSigningTime),
        (true, true) => defects.push(Defect::IatAndSigT),
        _ => {}
    }
    if get("x5t").is_some() {
        defects.push(Defect::X5t);
    }
    if !["x5t#S256", "x5t#o", "sigX5ts", "x5c"]
        .into_iter()
        .any(signed)
    {
        defects.push(Defect::NoCertificateReference);
    }
    if signed("sigX5ts") && (signed("x5t#S256") || signed("x5t#o")) {
        defects.push(Defect::SeveralCertificateReferences);
    }
    if get("x5c").is_some_and(|x5c| !is_base64_array(x5c)) {
        defects.push(Defect::Malformed {
            name: "x5c",
            reason: "not an array of base64 certificates",
        });
    }
    defects
}

fn components(etsi_u: Option<&Value>, defects: &mut Vec<Defect>) {
    let Some(etsi_u) = etsi_u else {
        return;
    };
    match etsi_u.as_array() {
        None => defects.push(Defect::ComponentsNotArray),
        Some([]) => defects.push(Defect::EmptyComponents),
        Some(elements) => {
            let clear = elements.iter().filter(|e| e.as_str().is_none()).count();
            if clear != 0 && clear != elements.len() {
                defects.push(Defect::MixedComponents);
            }
        }
    }
}

/// The names `crit` lists, after pushing the defects of how it lists them.
fn crit<'a>(
    crit: Option<&'a Value>,
    present: impl Fn(&str) -> bool,
    defects: &mut Vec<Defect>,
) -> Vec<&'a str> {
    let Some(crit) = crit else {
        return Vec::new();
    };
    let Some(entries) = crit.as_array() else {
        defects.push(Defect::CritNotArray);
        return Vec::new();
    };
    if entries.is_empty() {
        defects.push(Defect::CritEmpty);
    }
    let mut names: Vec<&str> = Vec::new();
    for entry in entries {
        let Some(name) = entry.as_str() else {
            defects.push(Defect::CritEntryNotString);
            continue;
        };
        let owned = name.to_owned();
        if names.contains(&name) {
            defects.push(Defect::CritRepeated { name: owned });
        } else if REGISTERED.contains(&name) {
            defects.push(Defect::CritRegistered { name: owned });
        } else if !present(name) {
            defects.push(Defect::CritAbsent { name: owned });
        } else if NOT_JADES.contains(&name) {
            defects.push(Defect::CritNotJades { name: owned });
        }
        names.push(name);
    }
    names
}

fn is_base64_array(x5c: &Value) -> bool {
    use base64ct::{Base64, Encoding as _};
    x5c.as_array().is_some_and(|entries| {
        entries.iter().all(|entry| {
            entry
                .as_str()
                .is_some_and(|text| Base64::decode_vec(text).is_ok())
        })
    })
}
