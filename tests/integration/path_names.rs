//! The name constraints of a chain (RFC 5280, section 4.2.1.10).

use crate::chain::sign;
use crate::common;
use crate::path_validation::{assert_case, assert_fault, kinds, under_root_listing as under_root};

use common::cms::tlv;
use common::issue::{PRINTABLE, SUBJECT, UTF8, chain, extension, name, set_extensions};
use rades::Certificate;
use rades::ObjectIdentifier;
use rades::validation::{FindingKind, PathRule};

const NAME_CONSTRAINTS: &str = "2.5.29.30";
const SUBJECT_ALT_NAME: &str = "2.5.29.17";
const PERMITTED: u8 = 0xa0;
const EXCLUDED: u8 = 0xa1;
const COUNTRY: &[u8] = b"\x06\x03\x55\x04\x06";
const EMAIL_ADDRESS: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01";

/// A `Name` of one attribute.
fn rdn(oid: &[u8], tag: u8, value: &str) -> Vec<u8> {
    let attribute = [oid, &tlv(tag, value.as_bytes())].concat();
    tlv(0x30, &tlv(0x31, &tlv(0x30, &attribute)))
}

fn directory(name: &[u8]) -> Vec<u8> {
    tlv(0xa4, name)
}

fn organization(tag: u8, value: &str) -> Vec<u8> {
    directory(&rdn(b"\x06\x03\x55\x04\x0a", tag, value))
}

fn subtree(base: &[u8]) -> Vec<u8> {
    tlv(0x30, base)
}

/// Name constraints with `subtrees`, each with whether it permits or excludes.
fn constraints(subtrees: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let lists = [PERMITTED, EXCLUDED].map(|list| {
        let of_list = subtrees.iter().filter(|(l, _)| *l == list);
        let content: Vec<_> = of_list.flat_map(|(_, subtree)| subtree.clone()).collect();
        if content.is_empty() { content } else { tlv(list, &content) }
    });
    extension(NAME_CONSTRAINTS, true, &tlv(0x30, &lists.concat()))
}

fn constraint(list: u8, base: &[u8]) -> Vec<u8> {
    constraints(&[(list, subtree(base))])
}

fn alternative(names: &[Vec<u8>]) -> Vec<u8> {
    extension(SUBJECT_ALT_NAME, false, &tlv(0x30, &names.concat()))
}

/// Checks a chain through CAs with these extensions to a signer named `subject` and `names`.
fn assert_signer(cas: &[Vec<u8>], subject: &[u8], names: &[Vec<u8>], rule: Option<PathRule>) {
    let links: Vec<_> = cas.iter().map(|ca| vec![ca.clone()]).collect();
    let links: Vec<_> = ["A", "B", "C"].into_iter().zip(links).collect();
    let (cas, signer) = chain(&links, |tbs| {
        tbs[SUBJECT] = subject.to_vec();
        if !names.is_empty() {
            set_extensions(tbs, &[alternative(names)]);
        }
    });
    assert_chain(&cas, &signer, rule.map(|rule| (&signer, rule)));
}

fn assert_chain(cas: &[Certificate], signer: &Certificate, fault: Option<(&Certificate, PathRule)>) {
    let report = under_root(&sign(signer, Vec::new()), cas);
    match fault {
        Some((at, rule)) => assert_fault(report.findings(), report.verdict(), at, rule),
        None => assert_eq!(report.verdict().indication().to_string(), "TOTAL-PASSED"),
    }
}

fn signer_name() -> Vec<u8> {
    name(UTF8, "rades test", "signer")
}

#[test]
fn a_subject_outside_the_permitted_subtrees() {
    let rule = PathRule::PermittedNames;
    let crls = ["root-good", "ca-name-constraints"];
    assert_case("bb-name-constraints", &crls, "signer-ca-name-constraints", rule);
    let permits = |organization_name| [constraint(PERMITTED, &organization(UTF8, organization_name))];
    assert_signer(&permits("rades test"), &signer_name(), &[], None);
    assert_signer(&permits("rades"), &signer_name(), &[], Some(rule));
    // Compared as RFC 5280, section 7.1, says.
    let printable = [constraint(PERMITTED, &organization(PRINTABLE, "RADES  Test"))];
    assert_signer(&printable, &signer_name(), &[], None);
    // One of several is enough.
    let either = ["other", "rades test"].map(|name| (PERMITTED, subtree(&organization(UTF8, name))));
    assert_signer(&[constraints(&either)], &signer_name(), &[], None);
    // A name shorter than the subtree is outside it.
    let longer = [constraint(PERMITTED, &directory(&signer_name()))];
    assert_signer(&longer, &signer_name(), &[], None);
    let short = rdn(b"\x06\x03\x55\x04\x0a", UTF8, "rades test");
    assert_signer(&longer, &short, &[], Some(rule));
}

#[test]
fn a_subject_within_an_excluded_subtree() {
    let rule = Some(PathRule::ExcludedNames);
    let excluded = (EXCLUDED, subtree(&organization(PRINTABLE, "RADES test")));
    assert_signer(&[constraints(std::slice::from_ref(&excluded))], &signer_name(), &[], rule);
    let other = [constraint(EXCLUDED, &organization(UTF8, "other"))];
    assert_signer(&other, &signer_name(), &[], None);
    // Even if it is permitted too.
    let permitted = (PERMITTED, subtree(&organization(UTF8, "rades test")));
    assert_signer(&[constraints(&[permitted, excluded])], &signer_name(), &[], rule);
}

#[test]
fn an_alternative_name_against_the_subtrees() {
    let test = organization(UTF8, "rades test");
    let other = organization(UTF8, "other");
    let permits = [constraint(PERMITTED, &test)];
    let excludes = [constraint(EXCLUDED, &other)];
    let good = [directory(&signer_name())];
    let bad = [good[0].clone(), directory(&name(UTF8, "other", "signer"))];
    assert_signer(&permits, &signer_name(), &good, None);
    assert_signer(&permits, &signer_name(), &bad, Some(PathRule::PermittedNames));
    assert_signer(&excludes, &signer_name(), &good, None);
    assert_signer(&excludes, &signer_name(), &bad, Some(PathRule::ExcludedNames));
    // An empty subject is no name.
    let empty = tlv(0x30, b"");
    assert_signer(&permits, &empty, &good, None);
    assert_signer(&permits, &empty, &bad[1..], Some(PathRule::PermittedNames));
}

#[test]
fn the_constraints_of_every_ca_add_up() {
    let [test, other] = ["rades test", "other"].map(|name| constraint(PERMITTED, &organization(UTF8, name)));
    let none = extension("1.2.3.4.5", false, b"\x05\x00");
    let rule = Some(PathRule::PermittedNames);
    let (cas, signer) = chain(&[("A", vec![other.clone()]), ("B", vec![none.clone()])], |_| ());
    let report = under_root(&sign(&signer, Vec::new()), &cas);
    let faults = [&cas[1], &signer].map(|certificate| FindingKind::PathFault {
        certificate: certificate.sha256(),
        rule: PathRule::PermittedNames,
    });
    // The certificate of the second CA is outside too, but it keeps to its own constraints.
    assert_eq!(kinds(report.findings()).len(), 2);
    assert!(faults.iter().all(|fault| kinds(report.findings()).contains(&fault)));
    assert_signer(&[test.clone(), other], &signer_name(), &[], rule);
    let narrower = constraint(PERMITTED, &directory(&signer_name()));
    assert_signer(&[none.clone(), test.clone(), narrower], &signer_name(), &[], None);
    assert_signer(&[test.clone(), none, test], &signer_name(), &[], None);
}

#[test]
fn a_self_issued_ca_is_not_constrained_but_a_self_issued_signer_is() {
    let permits = |name| vec![constraint(PERMITTED, &directory(name))];
    let signer_subject = signer_name();
    let links = [("A", permits(&signer_subject)), ("A", Vec::new())];
    let (cas, signer) = chain(&links, |tbs| tbs[SUBJECT].clone_from(&signer_subject));
    assert_chain(&cas, &signer, None);
    let links = [("A", permits(&signer_name()))];
    let (cas, signer) = chain(&links, |tbs| tbs[SUBJECT] = name(UTF8, "rades test", "A"));
    assert_chain(&cas, &signer, Some((&signer, PathRule::PermittedNames)));
}

#[test]
fn another_constrained_form_rejects_only_a_certificate_that_has_it() {
    let rule = Some(PathRule::UnprocessedNameConstraint);
    let host = tlv(0x82, b"rades.invalid");
    let others = [
        tlv(0xa0, b"\x06\x02\x2a\x03\xa0\x02\x05\x00"),
        tlv(0x81, b"a@rades.invalid"),
        host.clone(),
        // An x400Address, which x509-cert cannot read.
        tlv(0xa3, b"\x30\x00"),
        tlv(0xa5, &tlv(0xa1, &tlv(UTF8, b"party"))),
        tlv(0x86, b"http://rades.invalid"),
        tlv(0x87, &[127, 0, 0, 1]),
        tlv(0x88, b"\x2a\x03"),
    ];
    for form in others {
        for list in [PERMITTED, EXCLUDED] {
            let constrained = [constraint(list, &form)];
            assert_signer(&constrained, &signer_name(), &[], None);
            assert_signer(&constrained, &signer_name(), std::slice::from_ref(&form), rule);
            let different = if form == host { tlv(0x86, b"urn:x") } else { host.clone() };
            assert_signer(&constrained, &signer_name(), &[different], None);
        }
    }
}

#[test]
fn an_email_address_in_the_subject_is_an_rfc822_name() {
    let constrained = [constraint(EXCLUDED, &tlv(0x81, b"other.invalid"))];
    let rule = Some(PathRule::UnprocessedNameConstraint);
    let email = rdn(EMAIL_ADDRESS, 0x16, "a@rades.invalid");
    assert_signer(&constrained, &email, &[], rule);
    assert_signer(&constrained, &rdn(COUNTRY, PRINTABLE, "ES"), &[], None);
}

#[test]
fn a_subtree_with_distances_is_not_processed() {
    let base = organization(UTF8, "rades test");
    let rule = Some(PathRule::UnprocessedNameConstraint);
    for (distances, rule) in [
        (tlv(0x80, &[1]), rule),
        (tlv(0x81, &[3]), rule),
        (tlv(0x80, &[0]), None),
    ] {
        let constrained = constraint(PERMITTED, &[base.clone(), distances].concat());
        assert_signer(&[constrained], &signer_name(), &[], rule);
    }
}

#[test]
fn names_or_constraints_that_cannot_be_read() {
    let malformed = |id| PathRule::MalformedExtension { extension: ObjectIdentifier::new_unwrap(id) };
    let one = constraint(EXCLUDED, &organization(UTF8, "other"));
    let empty_list = extension(NAME_CONSTRAINTS, true, &tlv(0x30, &tlv(PERMITTED, b"")));
    let not_one = extension(NAME_CONSTRAINTS, false, b"\x05\x00");
    let no_form = constraint(EXCLUDED, &tlv(0x89, b""));
    let not_a_name = constraint(EXCLUDED, &tlv(0xa4, b"\x05\x00"));
    let trailing = constraint(EXCLUDED, &[organization(UTF8, "other"), tlv(0x82, b"")].concat());
    let repeated = vec![one.clone(), one.clone()];
    for extensions in [vec![empty_list], vec![not_one], vec![no_form], vec![not_a_name], vec![trailing], repeated] {
        let (cas, signer) = chain(&[("A", extensions)], |_| ());
        assert_chain(&cas, &signer, Some((&cas[0], malformed(NAME_CONSTRAINTS))));
    }
    let unreadable = [tlv(0xa4, b"\x05\x00")];
    assert_signer(&[one], &signer_name(), &unreadable, Some(malformed(SUBJECT_ALT_NAME)));
    let unconstrained = extension("1.2.3.4.5", false, b"");
    assert_signer(&[unconstrained], &signer_name(), &unreadable, None);
}

#[test]
fn a_ca_whose_constraints_allow_the_signer_is_chosen() {
    let of = |organization_name| {
        let constraint = constraint(PERMITTED, &organization(UTF8, organization_name));
        chain(&[("A", vec![constraint])], |_| ())
    };
    let ((bad, signer), (good, _)) = (of("other"), of("rades test"));
    let cas = [bad, good].concat();
    let report = under_root(&sign(&signer, Vec::new()), &cas);
    assert_eq!(report.verdict().indication().to_string(), "TOTAL-PASSED");
    assert_eq!(crate::chain::certificates(report.chain())[1], cas[1]);
}

#[test]
fn many_names_against_many_subtrees_reach_the_work_limit() {
    let base = directory(&rdn(COUNTRY, PRINTABLE, "ES"));
    let names = vec![base.clone(); 3000];
    let many = vec![(PERMITTED, subtree(&base)); 2500];
    let links = ["A", "B", "C"].map(|name| (name, vec![constraints(&many)]));
    let (cas, signer) = chain(&links, |tbs| set_extensions(tbs, &[alternative(&names)]));
    let report = under_root(&sign(&signer, Vec::new()), &cas);
    assert_eq!(kinds(report.findings()), [&FindingKind::ChainWorkLimitReached]);
}
