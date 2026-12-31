//! The certificate policies of a chain, processed with the graph of RFC 9618.

use crate::chain::sign;
use crate::common;
use crate::path_validation::{assert_fault, kinds, under_root_listing as under_root};

use common::cms::tlv;
use common::issue::{SUBJECT, UTF8, chain, extension, name, set_extensions};
use rades::ObjectIdentifier;
use rades::validation::{FindingKind, PathRule};

const CERTIFICATE_POLICIES: &str = "2.5.29.32";
const POLICY_MAPPINGS: &str = "2.5.29.33";
const POLICY_CONSTRAINTS: &str = "2.5.29.36";
const INHIBIT_ANY_POLICY: &str = "2.5.29.54";

const ANY: &[u8] = b"\x06\x04\x55\x1d\x20\x00";
const GOLD: &[u8] = b"\x06\x03\x2a\x03\x01";
const SILVER: &[u8] = b"\x06\x03\x2a\x03\x02";
const RED: &[u8] = b"\x06\x03\x2a\x03\x03";

type Extensions = Vec<Vec<u8>>;

fn policies(ids: &[&[u8]]) -> Vec<u8> {
    let policies: Vec<_> = ids.iter().map(|id| tlv(0x30, id)).collect();
    extension(CERTIFICATE_POLICIES, true, &tlv(0x30, &policies.concat()))
}

fn mappings(pairs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let pairs: Vec<_> = pairs.iter().map(|(a, b)| tlv(0x30, &[*a, b].concat())).collect();
    extension(POLICY_MAPPINGS, true, &tlv(0x30, &pairs.concat()))
}

/// Requires an explicit policy after `skip` certificates.
fn explicit(skip: u8) -> Vec<u8> {
    extension(POLICY_CONSTRAINTS, true, &tlv(0x30, &tlv(0x80, &[skip])))
}

fn inhibit_any(skip: u8) -> Vec<u8> {
    extension(INHIBIT_ANY_POLICY, true, &tlv(0x02, &[skip]))
}

/// Checks a chain through CAs with these names and extensions to a signer with those of `signer`.
/// `fault` is the position of the certificate at fault, that of the signer after the CAs.
fn assert_links(cas: &[(&str, Extensions)], signer: &[Vec<u8>], fault: Option<(usize, PathRule)>) {
    let (mut certificates, signer) = chain(cas, |tbs| set_extensions(tbs, signer));
    let report = under_root(&sign(&signer, Vec::new()), &certificates);
    certificates.push(signer);
    match fault {
        Some((at, rule)) => {
            assert_fault(report.findings(), report.verdict(), &certificates[at], rule);
        }
        None => assert_eq!(report.verdict().indication().to_string(), "TOTAL-PASSED"),
    }
}

/// The same through CAs with different names.
fn assert_path(cas: &[Extensions], signer: &[Vec<u8>], fault: Option<(usize, PathRule)>) {
    let links: Vec<_> = ["A", "B", "C"].into_iter().zip(cas.iter().cloned()).collect();
    assert_links(&links, signer, fault);
}

const fn no_policy(at: usize) -> (usize, PathRule) {
    (at, PathRule::ExplicitPolicy)
}

#[test]
fn policies_do_not_matter_until_one_is_required() {
    assert_path(&[vec![policies(&[GOLD])]], &[policies(&[SILVER])], None);
    assert_path(&[vec![policies(&[GOLD])]], &[], None);
    assert_path(&[vec![]], &[policies(&[GOLD])], None);
}

#[test]
fn a_required_policy_is_in_every_certificate() {
    let gold = || vec![policies(&[GOLD]), explicit(0)];
    assert_path(&[gold()], &[policies(&[GOLD])], None);
    assert_path(&[gold()], &[policies(&[SILVER, GOLD])], None);
    assert_path(&[gold()], &[policies(&[SILVER])], Some(no_policy(1)));
    assert_path(&[gold()], &[], Some(no_policy(1)));
    assert_path(&[vec![], gold()], &[policies(&[GOLD])], Some(no_policy(2)));
    assert_path(&[gold(), vec![policies(&[SILVER])]], &[policies(&[SILVER])], Some(no_policy(1)));
    assert_path(&[gold(), vec![]], &[policies(&[GOLD])], Some(no_policy(1)));
}

#[test]
fn a_policy_is_required_after_the_certificates_that_the_ca_says() {
    let silver = [policies(&[SILVER])];
    let from = |skip| vec![policies(&[GOLD]), explicit(skip)];
    assert_path(&[from(1)], &silver, Some(no_policy(1)));
    assert_path(&[from(2)], &silver, None);
    assert_path(&[from(2), vec![]], &silver, Some(no_policy(2)));
    assert_path(&[from(3), vec![]], &silver, None);
    // One below cannot put it off.
    assert_path(&[from(0), from(5)], &silver, Some(no_policy(2)));
    // A self-issued certificate does not count.
    assert_links(&[("A", from(2)), ("A", vec![])], &silver, None);
    let huge = tlv(0x30, &tlv(0x80, &[0x7f; 20]));
    let huge = vec![extension(POLICY_CONSTRAINTS, true, &huge)];
    assert_path(&[huge], &silver, None);
}

#[test]
fn the_signer_requires_a_policy_of_its_own() {
    assert_path(&[vec![]], &[explicit(0)], Some(no_policy(1)));
    assert_path(&[vec![]], &[explicit(1)], None);
    assert_path(&[vec![policies(&[GOLD])]], &[policies(&[GOLD]), explicit(0)], None);
}

#[test]
fn any_policy_stands_for_those_above_it() {
    let gold = || vec![policies(&[GOLD]), explicit(0)];
    let any = || vec![policies(&[ANY])];
    let from_any = vec![policies(&[ANY]), explicit(0)];
    assert_path(std::slice::from_ref(&from_any), &[policies(&[GOLD])], None);
    assert_path(&[from_any, any()], &any(), None);
    assert_path(&[gold(), any()], &[policies(&[GOLD])], None);
    assert_path(&[gold(), any()], &any(), None);
    assert_path(&[gold(), any()], &[policies(&[SILVER])], Some(no_policy(2)));
    assert_path(&[gold(), vec![policies(&[SILVER, ANY])]], &[policies(&[SILVER])], Some(no_policy(2)));
}

#[test]
fn any_policy_is_inhibited_after_the_certificates_that_the_ca_says() {
    let from = |skip| vec![policies(&[GOLD]), explicit(0), inhibit_any(skip)];
    let [any, gold] = [ANY, GOLD].map(|id| vec![policies(&[id])]);
    assert_path(&[from(0)], &gold, None);
    assert_path(&[from(0)], &any, Some(no_policy(1)));
    assert_path(&[from(1)], &any, None);
    assert_path(&[from(1), any.clone()], &gold, None);
    assert_path(&[from(1), any.clone()], &any, Some(no_policy(2)));
    assert_path(&[from(0), vec![policies(&[GOLD]), inhibit_any(5)]], &any, Some(no_policy(2)));
    // That of the CA that inhibits it still counts.
    let inhibitor = vec![policies(&[ANY]), explicit(0), inhibit_any(0)];
    assert_path(&[inhibitor], &gold, None);
    // A self-issued certificate may have it, and does not count, unless it is the signer's.
    assert_links(&[("A", from(0)), ("A", any.clone())], &gold, None);
    assert_links(&[("A", from(1)), ("A", any.clone())], &any, None);
    let (cas, signer) = chain(&[("A", from(0))], |tbs| {
        tbs[SUBJECT] = name(UTF8, "rades test", "A");
        set_extensions(tbs, &any);
    });
    let report = under_root(&sign(&signer, Vec::new()), &cas);
    assert_fault(report.findings(), report.verdict(), &signer, PathRule::ExplicitPolicy);
}

#[test]
fn a_mapped_policy_is_not_valid_below() {
    let mapped = |ids: &[&[u8]]| vec![policies(ids), mappings(&[(GOLD, SILVER)]), explicit(0)];
    for signer in [GOLD, SILVER] {
        assert_path(&[mapped(&[GOLD])], &[policies(&[signer])], Some(no_policy(1)));
    }
    assert_path(&[mapped(&[GOLD, RED])], &[policies(&[RED])], None);
    assert_path(&[mapped(&[GOLD, SILVER])], &[policies(&[SILVER])], None);
    assert_path(&[mapped(&[ANY])], &[policies(&[SILVER])], None);
    // Without a required policy nothing depends on the mapping.
    let not_required = vec![policies(&[GOLD]), mappings(&[(GOLD, SILVER)])];
    assert_path(&[not_required], &[policies(&[SILVER])], None);
}

#[test]
fn any_policy_is_not_mapped() {
    for pair in [(ANY, GOLD), (GOLD, ANY)] {
        let ca = vec![mappings(&[(SILVER, RED), pair])];
        assert_path(&[ca], &[], Some((0, PathRule::AnyPolicyMapped)));
    }
}

#[test]
fn an_extension_about_policies_that_cannot_be_read() {
    let not_an_id = tlv(0x30, &tlv(0x30, b"\x05\x00"));
    let no_mapping = tlv(0x30, &tlv(0x30, GOLD));
    let negative = tlv(0x30, &tlv(0x80, &[0xff]));
    let trailing = tlv(0x30, &[tlv(0x80, &[0]), tlv(0x82, &[0])].concat());
    let null = b"\x05\x00".to_vec();
    for (id, value) in [
        (CERTIFICATE_POLICIES, &not_an_id),
        (CERTIFICATE_POLICIES, &null),
        (POLICY_MAPPINGS, &no_mapping),
        (POLICY_CONSTRAINTS, &negative),
        (POLICY_CONSTRAINTS, &trailing),
        (INHIBIT_ANY_POLICY, &null),
        (INHIBIT_ANY_POLICY, &tlv(0x02, &[0x80])),
        (INHIBIT_ANY_POLICY, &tlv(0x02, b"")),
    ] {
        let malformed = [extension(id, false, value)];
        let rule = PathRule::MalformedExtension { extension: ObjectIdentifier::new_unwrap(id) };
        assert_path(&[malformed.to_vec()], &[], Some((0, rule)));
        assert_path(&[vec![]], &malformed, Some((1, rule)));
    }
}

#[test]
fn a_critical_policy_with_an_unknown_qualifier() {
    let policy = |id: &[u8], qualifier: &[u8]| {
        let qualifiers = tlv(0x30, &tlv(0x30, &[id, qualifier].concat()));
        tlv(0x30, &tlv(0x30, &[GOLD, &qualifiers].concat()))
    };
    let cps = policy(b"\x06\x08\x2b\x06\x01\x05\x05\x07\x02\x01", b"\x16\x01a");
    let notice = policy(b"\x06\x08\x2b\x06\x01\x05\x05\x07\x02\x02", b"\x30\x00");
    let unknown = policy(b"\x06\x02\x2a\x03", b"\x05\x00");
    let extension = ObjectIdentifier::new_unwrap(CERTIFICATE_POLICIES);
    let rule = PathRule::CriticalExtension { extension };
    for (is_critical, value, fault) in [
        (true, &cps, None),
        (true, &notice, None),
        (true, &unknown, Some((1, rule))),
        (false, &unknown, None),
    ] {
        let value = common::issue::extension(CERTIFICATE_POLICIES, is_critical, value);
        assert_path(&[vec![]], &[value], fault);
    }
}

#[test]
fn a_ca_with_the_required_policy_is_chosen() {
    let of = |policy| chain(&[("A", vec![policies(&[policy]), explicit(0)])], |tbs| {
        set_extensions(tbs, &[policies(&[GOLD])]);
    });
    let ((bad, signer), (good, _)) = (of(SILVER), of(GOLD));
    let cas = [bad, good].concat();
    let report = under_root(&sign(&signer, Vec::new()), &cas);
    assert_eq!(report.verdict().indication().to_string(), "TOTAL-PASSED");
    assert_eq!(crate::chain::certificates(report.chain())[1], cas[1]);
}

#[test]
fn a_policy_that_the_signer_alone_lacks_does_not_stop_the_search_of_a_better_path() {
    let of = |extensions| chain(&[("A", extensions)], |tbs| set_extensions(tbs, &[explicit(0)]));
    let no_rev_avail = extension("2.5.29.56", false, b"\x05\x00");
    let ((bad, signer), (good, _)) = (of(vec![no_rev_avail]), of(vec![]));
    let report = under_root(&sign(&signer, Vec::new()), &[bad, good].concat());
    assert_fault(report.findings(), report.verdict(), &signer, PathRule::ExplicitPolicy);
}

/// Each CA maps both of its policies to both of the next one, which doubles the tree of RFC 5280.
#[test]
fn a_chain_that_grows_the_policy_tree_exponentially_is_judged() {
    let names: Vec<_> = (0..64).map(|level| format!("level {level}")).collect();
    let pairs = [(GOLD, GOLD), (GOLD, SILVER), (SILVER, GOLD), (SILVER, SILVER)];
    let levels = |ids: &[&[u8]], constraints: &[Vec<u8>]| -> Vec<_> {
        let extensions = [&[policies(ids), mappings(&pairs)], constraints].concat();
        names.iter().map(|name| (name.as_str(), extensions.clone())).collect()
    };
    let signer = [policies(&[GOLD])];
    let both = [GOLD, SILVER];
    assert_links(&levels(&both, &[]), &signer, None);
    assert_links(&levels(&both, &[explicit(0)]), &signer, Some(no_policy(1)));
    assert_links(&levels(&[GOLD, SILVER, ANY], &[explicit(0)]), &signer, None);
}

#[test]
fn a_long_chain_with_many_policies_reaches_the_work_limit() {
    let ids: Vec<_> = (0x81..0xb0_u8)
        .flat_map(|high| (0..0x80_u8).map(move |low| [0x06, 0x04, 0x2a, 0x03, high, low]))
        .collect();
    let ids: Vec<_> = ids.iter().map(<[u8; 6]>::as_slice).collect();
    let names: Vec<_> = (0..48).map(|level| format!("level {level}")).collect();
    let links: Vec<_> = names.iter().map(|name| (name.as_str(), vec![policies(&ids)])).collect();
    let (cas, signer) = chain(&links, |_| ());
    let report = under_root(&sign(&signer, Vec::new()), &cas);
    assert_eq!(kinds(report.findings()), [&FindingKind::ChainWorkLimitReached]);
}
