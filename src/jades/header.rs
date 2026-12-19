//! The headers of a signature: RFC 7515's rules, which refuse, and TS 119 182-1's, which are
//! defects.

use super::signature::{Facts, base64url, raws, strings};
use super::{
    Attributes, CertificateDigest, ClaimedTime, Commitment, Defect, Mechanism, Place, PolicyId,
    SignedData, TimeStamp,
};
use crate::Error;
use crate::json::{self, Value};

/// The headers RFC 7515 and RFC 7518 register for a JWS.
const REGISTERED: [&str; 11] = [
    "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit",
];
/// The extensions rades understands when `crit` names them.
const UNDERSTOOD: [&str; 11] = [
    "b64", "sigT", "x5t#o", "sigX5ts", "srCms", "sigPl", "srAts", "adoTst", "sigPId", "sigD",
    "etsiU",
];
/// The headers TS 119 182-1 signs.
const SIGNED: [&str; 10] = [
    "alg", "sigT", "x5t#o", "sigX5ts", "srCms", "sigPl", "srAts", "adoTst", "sigPId", "sigD",
];
const SIG_D: &str = "http://uri.etsi.org/19182/";

/// A header's JSON and its parsed value.
#[derive(Clone, Copy)]
pub(super) struct Header<'a> {
    pub(super) text: &'a [u8],
    pub(super) value: &'a Value,
}

impl<'a> Header<'a> {
    fn get(self, name: &str) -> Option<&'a Value> {
        self.value.get(name)
    }
}

pub(super) fn facts(
    protected: Option<Header>,
    unprotected: Option<Header>,
    defects: &mut Vec<Defect>,
) -> Result<Facts, Error> {
    let in_protected = |name: &str| protected.and_then(|h| h.get(name));
    if let Some(unprotected) = unprotected {
        for member in unprotected.value.members().unwrap_or_default() {
            let name = member.name.as_str();
            if in_protected(name).is_some() {
                return Err(Error::JwsHeaderOverlap(name.to_owned()));
            }
            if name == "crit" || name == "b64" {
                return Err(Error::NotJws("crit or b64 is not protected"));
            }
            if SIGNED.contains(&name) {
                defects.push(Defect::Unprotected(name.to_owned()));
            }
        }
    }
    let alg = in_protected("alg")
        .or_else(|| unprotected.and_then(|h| h.get("alg")))
        .ok_or(Error::NotJws("a signature has no alg"))?
        .as_str()
        .ok_or(Error::NotJws("alg is not a string"))?
        .to_owned();
    let mut facts = Facts {
        alg: Some(alg),
        b64: true,
        ..Facts::default()
    };
    if let Some(protected) = protected {
        read(protected, &mut facts, defects);
    }
    crit(protected, unprotected, &mut facts, defects)?;
    Ok(facts)
}

fn read(header: Header, facts: &mut Facts, defects: &mut Vec<Defect>) {
    let mut typed = |name: &str, read: &mut dyn FnMut(&Value) -> Result<(), &'static str>| {
        if let Some(Err(reason)) = header.get(name).map(&mut *read) {
            defects.push(Defect::Malformed {
                header: name.to_owned(),
                reason,
            });
        }
    };
    typed("b64", &mut |v| {
        facts.b64 = v.as_bool().ok_or("not a boolean")?;
        Ok(())
    });
    typed("x5c", &mut |v| {
        facts.certificates = v
            .as_array()
            .and_then(|certs| certs.iter().map(|c| json::base64(c.as_str()?)).collect())
            .ok_or("not an array of base64 certificates")?;
        Ok(())
    });
    typed("x5t#S256", &mut |v| {
        facts.x5t_s256 = Some(base64url(v).ok_or("not base64url")?);
        Ok(())
    });
    typed("x5t#o", &mut |v| {
        facts.x5t_o = Some(certificate_digest(v)?);
        Ok(())
    });
    typed("sigX5ts", &mut |v| {
        facts.sig_x5ts = v
            .as_array()
            .ok_or("not an array")?
            .iter()
            .map(certificate_digest)
            .collect::<Result<_, _>>()?;
        Ok(())
    });
    let mut iat = None;
    let mut sig_t = None;
    typed("iat", &mut |v| {
        iat = Some(v.as_u64(header.text).ok_or("not a non-negative integer")?);
        Ok(())
    });
    typed("sigT", &mut |v| {
        sig_t = Some(v.as_str().ok_or("not a string")?.to_owned());
        Ok(())
    });
    typed("sigD", &mut |v| {
        facts.signed_data = Some(signed_data(v)?);
        Ok(())
    });
    typed("sigPId", &mut |v| {
        facts.policy = Some(policy(header.text, v)?);
        Ok(())
    });
    typed("srCms", &mut |v| {
        facts.commitments = commitments(header.text, v)?;
        Ok(())
    });
    typed("sigPl", &mut |v| {
        facts.place = Some(place(v)?);
        Ok(())
    });
    typed("srAts", &mut |v| {
        facts.attributes = Some(attributes(header.text, v)?);
        Ok(())
    });
    typed("adoTst", &mut |v| {
        facts.content_time_stamp = Some(time_stamp(v)?);
        Ok(())
    });
    let present = |name| header.get(name).is_some();
    let references = ["x5t#S256", "x5t#o", "sigX5ts"];
    if references.into_iter().filter(|n| present(n)).count() > 1 {
        defects.push(Defect::SeveralCertificateReferences);
    }
    facts.claimed_time = match (present("iat"), present("sigT")) {
        (true, true) => {
            defects.push(Defect::IatAndSigT);
            None
        }
        (false, false) => {
            defects.push(Defect::NoSigningTime);
            None
        }
        _ => iat.map(ClaimedTime::Iat).or(sig_t.map(ClaimedTime::SigT)),
    };
}

fn crit(
    protected: Option<Header>,
    unprotected: Option<Header>,
    facts: &mut Facts,
    defects: &mut Vec<Defect>,
) -> Result<(), Error> {
    let has = |name: &str| {
        protected.and_then(|h| h.get(name)).is_some()
            || unprotected.and_then(|h| h.get(name)).is_some()
    };
    if let Some(crit) = protected.and_then(|h| h.get("crit")) {
        match crit.as_array() {
            None => defects.push(Defect::CritNotArray),
            Some([]) => defects.push(Defect::CritEmpty),
            Some(entries) => {
                for entry in entries {
                    let Some(name) = entry.as_str() else {
                        defects.push(Defect::CritEntryNotString);
                        continue;
                    };
                    if REGISTERED.contains(&name) {
                        defects.push(Defect::CritRegistered(name.to_owned()));
                    } else if !UNDERSTOOD.contains(&name) {
                        return Err(Error::UnknownCriticalHeader(name.to_owned()));
                    } else if facts.crit.iter().any(|n| n == name) {
                        defects.push(Defect::CritRepeated(name.to_owned()));
                    } else if !has(name) {
                        defects.push(Defect::CritAbsent(name.to_owned()));
                    }
                    facts.crit.push(name.to_owned());
                }
            }
        }
    }
    let critical = |name: &str| facts.crit.iter().any(|n| n == name);
    if has("b64") && !critical("b64") {
        if !facts.b64 {
            return Err(Error::NotJws("b64 is false and not in crit"));
        }
        defects.push(Defect::NotCritical("b64".to_owned()));
    }
    if has("sigD") && !critical("sigD") {
        defects.push(Defect::NotCritical("sigD".to_owned()));
    }
    Ok(())
}

fn string(value: &Value, name: &str) -> Result<String, &'static str> {
    value
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or("a member is missing or not a string")
}

fn optional_string(value: &Value, name: &str) -> Result<Option<String>, &'static str> {
    value
        .get(name)
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or("a member is not a string")
        })
        .transpose()
}

fn certificate_digest(value: &Value) -> Result<CertificateDigest, &'static str> {
    Ok(CertificateDigest {
        algorithm: string(value, "digAlg")?,
        digest: value
            .get("digVal")
            .and_then(base64url)
            .ok_or("digVal is missing or not base64url")?,
    })
}

fn signed_data(value: &Value) -> Result<SignedData, &'static str> {
    let id = string(value, "mId")?;
    let mechanism = match id.strip_prefix(SIG_D) {
        Some("ObjectIdByURI") => Mechanism::ObjectIdByUri,
        Some("ObjectIdByURIHash") => Mechanism::ObjectIdByUriHash,
        Some("HttpHeaders") => Mechanism::HttpHeaders,
        _ => Mechanism::Other(id),
    };
    let optional_strings = |name| {
        value
            .get(name)
            .map_or(Some(Vec::new()), strings)
            .ok_or("a member is not an array of strings")
    };
    Ok(SignedData {
        mechanism,
        uris: value
            .get("pars")
            .and_then(strings)
            .ok_or("pars is missing or not an array of strings")?,
        hash_algorithm: optional_string(value, "hashM")?,
        hashes: value
            .get("hashV")
            .map_or(Some(Vec::new()), |v| {
                v.as_array()?.iter().map(base64url).collect()
            })
            .ok_or("hashV is not an array of base64url")?,
        content_types: optional_strings("ctys")?,
    })
}

fn policy(text: &[u8], value: &Value) -> Result<PolicyId, &'static str> {
    let id = value.get("id").ok_or("id is missing")?;
    let (id, description) = match id.as_str() {
        Some(id) => (id.to_owned(), optional_string(value, "desc")?),
        None => (string(id, "id")?, optional_string(id, "desc")?),
    };
    Ok(PolicyId {
        id,
        description,
        digest_algorithm: optional_string(value, "digAlg")?,
        digest: value
            .get("digVal")
            .map(|v| base64url(v).ok_or("digVal is not base64url"))
            .transpose()?,
        digest_spec: value
            .get("digPSp")
            .map(|v| v.as_bool().ok_or("digPSp is not a boolean"))
            .transpose()?,
        qualifiers: raws(text, value.get("sigPQuals")).ok_or("sigPQuals is not an array")?,
    })
}

fn commitments(text: &[u8], value: &Value) -> Result<Vec<Commitment>, &'static str> {
    value
        .as_array()
        .ok_or("not an array")?
        .iter()
        .map(|entry| {
            Ok(Commitment {
                id: entry
                    .get("commId")
                    .and_then(|c| c.get("id"))
                    .and_then(Value::as_str)
                    .ok_or("an entry has no commId id")?
                    .to_owned(),
                json: entry.raw(text).to_vec(),
            })
        })
        .collect()
}

fn place(value: &Value) -> Result<Place, &'static str> {
    if value.members().is_none() {
        return Err("not an object");
    }
    Ok(Place {
        country: optional_string(value, "addressCountry")?,
        locality: optional_string(value, "addressLocality")?,
        region: optional_string(value, "addressRegion")?,
        post_office_box: optional_string(value, "postOfficeBoxNumber")?,
        postal_code: optional_string(value, "postalCode")?,
        street_address: optional_string(value, "streetAddress")?,
    })
}

fn attributes(text: &[u8], value: &Value) -> Result<Attributes, &'static str> {
    if value.members().is_none() {
        return Err("not an object");
    }
    let list = |name| raws(text, value.get(name)).ok_or("a member is not an array");
    Ok(Attributes {
        claimed: list("claimed")?,
        certified: list("certified")?,
        signed_assertions: list("signedAssertions")?,
    })
}

pub(super) fn time_stamp(value: &Value) -> Result<TimeStamp, &'static str> {
    let tokens = value
        .get("tstTokens")
        .and_then(Value::as_array)
        .filter(|t| !t.is_empty())
        .ok_or("tstTokens is missing or empty")?
        .iter()
        .map(|t| json::base64(t.get("val")?.as_str()?))
        .collect::<Option<_>>()
        .ok_or("a token has no base64 val")?;
    Ok(TimeStamp {
        tokens,
        canonicalization: optional_string(value, "canonAlg")?,
    })
}
