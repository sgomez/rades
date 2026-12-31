//! Certificate policies, with the graph of RFC 9618 and policy mapping inhibited: any policy is
//! acceptable to the caller, and one that a CA maps to another is deleted.
//!
//! Without mapping a node only expects its own policy, so the graph is NULL if and only if its last
//! depth is empty. That depth, a set of policies, is all that is kept of it.

use std::collections::HashSet;

use der::Tag;
use der::asn1::ObjectIdentifier;

use super::extension::{contents, read};
use super::{Candidate, VERIFICATION};
use crate::Certificate;
use crate::ber::{Element, Error, Result};
use crate::cms::read::SEQUENCE;
use crate::validation::PathRule;

const ID_CERTIFICATE_POLICIES: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.32");
const ID_POLICY_MAPPINGS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.33");
const ID_POLICY_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.36");
const ID_INHIBIT_ANY_POLICY: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.54");

const INTEGER: u8 = 0x02;
const OBJECT_IDENTIFIER: u8 = 0x06;
const REQUIRE_EXPLICIT_POLICY: u8 = 0x80;
const INHIBIT_POLICY_MAPPING: u8 = 0x81;

/// The contents of `anyPolicy`, `2.5.29.32.0`.
const ANY_POLICY: &[u8] = &[0x55, 0x1d, 0x20, 0x00];
/// Those of `id-qt-cps` and `id-qt-unotice`, the qualifiers of RFC 5280.
const QUALIFIERS: [&[u8]; 2] = [
    &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01],
    &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02],
];

/// The contents of an identifier, whose arcs may be longer than [`ObjectIdentifier`] allows.
type Policy = Vec<u8>;

/// What a certificate says about policies.
pub(super) struct Policies {
    /// Those it was issued under, `None` without the extension.
    asserted: Option<HashSet<Policy>>,
    /// Those of its issuer that it maps to others.
    mapped: HashSet<Policy>,
    pub(super) maps_any: bool,
    require_explicit: Option<usize>,
    inhibit_any: Option<usize>,
    /// What cannot be read nor interpreted.
    pub(super) faults: Vec<PathRule>,
}

impl Policies {
    pub(super) fn of(certificate: &Certificate) -> Self {
        let mut faults = Vec::new();
        let mut has_unknown_qualifier = false;
        let asserted = read(certificate, ID_CERTIFICATE_POLICIES, |value| {
            let mut policies = HashSet::new();
            for policy in value.children(SEQUENCE)? {
                let mut fields = policy?.children(SEQUENCE)?;
                policies.insert(identifier(&fields.read()?)?);
                if let Some(qualifiers) = fields.read_if(SEQUENCE)? {
                    has_unknown_qualifier |= !are_known(&qualifiers)?;
                }
                fields.finish()?;
            }
            Ok(policies)
        });
        if has_unknown_qualifier && is_critical(certificate, ID_CERTIFICATE_POLICIES) {
            faults.push(PathRule::CriticalExtension {
                extension: ID_CERTIFICATE_POLICIES,
            });
        }
        let mut maps_any = false;
        let mapped = read(certificate, ID_POLICY_MAPPINGS, |value| {
            let mut mapped = HashSet::new();
            for pair in value.children(SEQUENCE)? {
                let mut pair = pair?.children(SEQUENCE)?;
                let [from, to] = [pair.read()?, pair.read()?];
                let [from, to] = [identifier(&from)?, identifier(&to)?];
                pair.finish()?;
                maps_any |= from == ANY_POLICY || to == ANY_POLICY;
                mapped.insert(from);
            }
            Ok(mapped)
        });
        let require_explicit = read(certificate, ID_POLICY_CONSTRAINTS, |value| {
            let mut fields = value.children(SEQUENCE)?;
            let explicit = fields.read_if(REQUIRE_EXPLICIT_POLICY)?;
            let explicit = explicit.map(|e| skipped(e.contents())).transpose()?;
            // Mapping is inhibited from the start.
            if let Some(mapping) = fields.read_if(INHIBIT_POLICY_MAPPING)? {
                skipped(mapping.contents())?;
            }
            fields.finish()?;
            Ok(explicit)
        });
        let inhibit_any = read(certificate, ID_INHIBIT_ANY_POLICY, |value| {
            skipped(contents(&value, INTEGER)?)
        });
        Self {
            asserted: or_fault(asserted, &mut faults),
            mapped: or_fault(mapped, &mut faults).unwrap_or_default(),
            maps_any,
            require_explicit: or_fault(require_explicit, &mut faults).flatten(),
            inhibit_any: or_fault(inhibit_any, &mut faults),
            faults,
        }
    }

    fn len(&self) -> usize {
        self.asserted.as_ref().map_or(0, HashSet::len) + self.mapped.len()
    }
}

fn or_fault<T>(
    read: std::result::Result<Option<T>, PathRule>,
    faults: &mut Vec<PathRule>,
) -> Option<T> {
    read.unwrap_or_else(|fault| {
        faults.push(fault);
        None
    })
}

fn is_critical(certificate: &Certificate, id: ObjectIdentifier) -> bool {
    let extensions = certificate.inner().tbs_certificate().extensions();
    let mut extensions = extensions.into_iter().flatten();
    extensions.any(|extension| extension.extn_id == id && extension.critical)
}

fn identifier(element: &Element<'_>) -> Result<Policy> {
    Ok(contents(element, OBJECT_IDENTIFIER)?.to_vec())
}

fn are_known(qualifiers: &Element<'_>) -> Result<bool> {
    let mut are_known = true;
    for qualifier in qualifiers.children(SEQUENCE)? {
        let id = qualifier?.children(SEQUENCE)?.read()?;
        are_known &= QUALIFIERS.contains(&contents(&id, OBJECT_IDENTIFIER)?);
    }
    Ok(are_known)
}

/// The value of a `SkipCerts` with these contents, or the highest there is if it is higher.
fn skipped(contents: &[u8]) -> Result<usize> {
    if contents.first().is_none_or(|first| first & 0x80 != 0) {
        return Err(Error::Der(Tag::Integer.value_error().into()));
    }
    Ok(contents.iter().fold(0, |value: usize, byte| {
        value.saturating_mul(256).saturating_add(usize::from(*byte))
    }))
}

/// Lowers `counter` to `limit` if there is one and it is lower.
fn lower(counter: &mut usize, limit: Option<usize>) {
    *counter = limit.map_or(*counter, |limit| limit.min(*counter));
}

/// The certificate at which `path`, which goes up from that of the signer or the TSA and leaves the
/// trust anchor out, lacks a policy that it requires.
pub(super) fn unfit<'c>(path: &[&'c Candidate]) -> Option<&'c Candidate> {
    let mut valid = HashSet::from([ANY_POLICY]);
    // The state variables of RFC 5280, section 6.1.2.
    let unlimited = path.len() + 1;
    let (mut explicit_policy, mut inhibit_any_policy) = (unlimited, unlimited);
    for (left, certificate) in path.iter().enumerate().rev() {
        let is_last = left == 0;
        let policies = certificate.policies();
        // 6.1.3 (d) and (e).
        if let Some(asserted) = &policies.asserted {
            let allows_any = inhibit_any_policy > 0 || (!is_last && certificate.is_self_issued);
            let keeps = allows_any && asserted.contains(ANY_POLICY);
            let had_any = valid.contains(ANY_POLICY);
            let asserted = asserted.iter().map(Vec::as_slice);
            let matched: Vec<_> = asserted
                .filter(|policy| *policy != ANY_POLICY && (had_any || valid.contains(policy)))
                .collect();
            if !keeps {
                valid.clear();
            }
            valid.extend(matched);
        } else {
            valid.clear();
        }
        // 6.1.3 (f).
        if explicit_policy == 0 && valid.is_empty() {
            return Some(certificate);
        }
        if is_last {
            // 6.1.5 (a), (b) and (g).
            let is_required = explicit_policy <= 1 || policies.require_explicit == Some(0);
            return (is_required && valid.is_empty()).then_some(certificate);
        }
        // 6.1.4 (b), and (h) to (j).
        for mapped in &policies.mapped {
            valid.remove(mapped.as_slice());
        }
        if !certificate.is_self_issued {
            explicit_policy = explicit_policy.saturating_sub(1);
            inhibit_any_policy = inhibit_any_policy.saturating_sub(1);
        }
        lower(&mut explicit_policy, policies.require_explicit);
        lower(&mut inhibit_any_policy, policies.inhibit_any);
    }
    None
}

/// What [`unfit`] takes of the work limit: at each certificate, up to all the policies of the path.
pub(super) fn cost(path: &[&Candidate]) -> usize {
    let policies: usize = path.iter().map(|c| c.policies().len()).sum();
    path.len().saturating_mul(1 + policies) / VERIFICATION
}
