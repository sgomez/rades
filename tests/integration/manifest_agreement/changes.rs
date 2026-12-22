//! The changes rades sees after each signature of a PDF, against the kinds DSS sees.

use super::{NOW, manifests, not_allowed, password};

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rades::pades::{Change, Document, Revision, Routine, SignatureField};
use rades::validation::Context;

/// Files with kinds of change that rades does not name yet.
pub(super) const PENDING: [&str; 0] = [];

/// What stands for the changes of a revision that rades could not analyse.
const NOT_ANALYSED: &str = "not-analysed";

/// The kinds of change of each field that sees any.
type Kinds<'a> = BTreeMap<&'a str, BTreeSet<&'a str>>;

/// What DSS calls a change, or `None` if it does not see it.
fn kind(change: &Change) -> Option<&'static str> {
    Some(match change {
        // It does not compare the value of a field that is drawn in another way.
        Change::SignatureAdded { .. }
        | Change::FieldFilled { .. }
        | Change::FieldAppearanceChanged { .. }
        | Change::FormResources
        | Change::Routine(Routine::PieceInfo)
        // It takes what is under /Names and the output intents for form filling.
        | Change::Script(_)
        | Change::Attachment(_)
        | Change::OutputIntent(_) => "form",
        // DSS tells a new field from an annotation only by its value.
        Change::SignatureFieldAdded { .. }
        | Change::FieldAdded { .. }
        | Change::AnnotationAdded { .. }
        | Change::AnnotationModified { .. }
        | Change::AnnotationRemoved { .. } => "annotation",
        Change::DocumentTimeStampAdded { .. }
        | Change::ValidationDataAdded
        | Change::ValidationDataReplaced
        | Change::ValidationDataRemoved
        | Change::StructureTree
        | Change::Routine(Routine::Metadata | Routine::Version | Routine::Extensions) => {
            "extension"
        }
        // It compares only what the catalog reaches.
        Change::Routine(Routine::Information) => return None,
        Change::PageAdded { .. } | Change::PageRemoved { .. } => "pages",
        Change::PageAltered { .. }
        | Change::SignatureAltered { .. }
        | Change::SignatureRemoved { .. }
        | Change::CertificationAltered { .. }
        | Change::CertificationRemoved { .. }
        | Change::AutomaticAction(_)
        | Change::OptionalContent(_)
        | Change::Unrecognized { .. } => "undefined",
        other => panic!("{other:?} has no kind of DSS"),
    })
}

fn seen<'a>(fields: &'a [SignatureField], revisions: &[Revision]) -> Kinds<'a> {
    let mut seen = Kinds::new();
    for field in fields.iter().filter(|field| field.signature().is_some()) {
        let own = |revision: &Revision| revision.signature_field() == Some(field.name());
        // The first signature is before all of them.
        let after = revisions.iter().position(own).map_or(0, |own| own + 1);
        let kinds = revisions[after..].iter().flat_map(|r| match r.changes() {
            Ok(changes) => changes.iter().filter_map(kind).collect(),
            Err(_) => vec![NOT_ANALYSED],
        });
        let kinds: BTreeSet<_> = kinds.collect();
        if !kinds.is_empty() {
            seen.insert(field.name(), kinds);
        }
    }
    seen
}

/// The rest of each line of `file` with this prefix, after the kinds, and the kinds.
fn lines<'a>(
    manifest: &'a str,
    prefix: &str,
    file: &str,
) -> impl Iterator<Item = (&'a str, BTreeSet<&'a str>)> {
    let lines = manifest.lines().filter_map(move |l| l.strip_prefix(prefix));
    lines.filter_map(move |line| {
        let mut parts = line.trim_start().splitn(3, ' ');
        let of_file = parts.next() == Some(file);
        let kinds = parts.next()?.split(',').filter(|kind| *kind != "none");
        of_file.then_some((parts.next()?, kinds.collect()))
    })
}

/// What rades is to see: the `#dss-changes` lines but, where rades differs on purpose, the
/// `#rades-changes` ones, which need a reason and a difference.
fn expected<'a>(manifest: &'a str, file: &str) -> Kinds<'a> {
    let mut expected: Kinds<'_> = lines(manifest, "#dss-changes ", file).collect();
    for (rest, kinds) in lines(manifest, "#rades-changes ", file) {
        let (field, reason) = rest.split_once(": ").expect("a field and a reason");
        assert!(!reason.trim().is_empty(), "{file}: no reason");
        let dss = expected.remove(field).unwrap_or_default();
        assert_ne!(dss, kinds, "{file}: no difference for {field}");
        if !kinds.is_empty() {
            expected.insert(field, kinds);
        }
    }
    expected
}

#[test]
fn rades_sees_the_kinds_of_change_that_dss_sees() {
    let mut pending = BTreeSet::from(PENDING);
    let mut mismatches = Vec::new();
    for path in manifests() {
        let dir = path.parent().unwrap();
        let manifest = std::fs::read_to_string(&path).unwrap();
        let mut files = BTreeSet::new();
        for line in manifest.lines().filter(|line| !line.starts_with('#')) {
            let file = line.split_whitespace().next().unwrap_or_default();
            if Path::new(file).extension() != Some("pdf".as_ref()) {
                continue;
            }
            files.insert(file);
            let bytes = std::fs::read(dir.join(file)).unwrap();
            let document = match password(&manifest, file) {
                Some(password) => Document::open_with_password(&bytes, password),
                None => Document::open(&bytes),
            };
            let document = document.unwrap();
            let revisions = document.revisions_after_signing();
            let seen = seen(document.signature_fields(), &revisions);
            let expected = expected(&manifest, file);
            let agree = seen == expected;
            if agree == pending.remove(file) {
                let whether = if agree { "no longer pending" } else { "differs" };
                mismatches.push(format!(
                    "{file} {whether}: {seen:?}, expected {expected:?}\n{revisions:?}"
                ));
            }
        }
        let named = manifest.lines().filter_map(|l| l.strip_prefix("#rades-changes "));
        for file in named.filter_map(|line| line.split(' ').next()) {
            assert!(files.contains(file), "#rades-changes names no file: {file}");
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    assert!(pending.is_empty(), "not in the manifests: {pending:?}");
}

/// Whether DSS fails a signature of `file`, or a line says that rades does on purpose.
fn fails(manifest: &str, file: &str) -> bool {
    let entry = |line: &str| line.split_whitespace().next() == Some(file);
    let own = |line: &str| line.strip_prefix("#rades-verdict ").is_some_and(entry);
    let failed = |line: &str| entry(line) && line.contains("TOTAL_FAILED");
    manifest.lines().any(|line| own(line) || failed(line))
}

#[test]
fn no_change_that_was_allowed_has_a_finding() {
    let mut unexplained = Vec::new();
    for path in manifests() {
        let dir = path.parent().unwrap();
        let manifest = std::fs::read_to_string(&path).unwrap();
        let lines = manifest.lines().filter(|line| !line.starts_with('#'));
        for file in lines.filter_map(|line| line.split_whitespace().next()) {
            let pdf = Path::new(file).extension() == Some("pdf".as_ref());
            if !pdf || PENDING.contains(&file) || fails(&manifest, file) {
                continue;
            }
            let bytes = std::fs::read(dir.join(file)).unwrap();
            let password = password(&manifest, file).unwrap_or_default();
            let document = Document::open_with_password(&bytes, password).unwrap();
            let report = document.validate(&Context::new(NOW));
            let signatures = report.signatures().iter().map(|(_, node)| node.findings());
            let stamps = report.document_time_stamps().iter();
            let findings = signatures.chain(stamps.map(|(_, stamp)| stamp.findings()));
            let found: Vec<_> = findings.flatten().filter(|f| not_allowed(f)).collect();
            if !found.is_empty() {
                unexplained.push(format!("{file}: {found:?}"));
            }
        }
    }
    assert!(unexplained.is_empty(), "{}", unexplained.join("\n"));
}

#[test]
fn a_line_of_rades_takes_the_place_of_that_of_dss() {
    let dss = "#dss-changes f form,extension First\n#dss-changes f form Second name\n";
    let kinds = |kinds: &[&'static str]| kinds.iter().copied().collect::<BTreeSet<_>>();
    let both = Kinds::from([
        ("First", kinds(&["extension", "form"])),
        ("Second name", kinds(&["form"])),
    ]);
    assert_eq!(expected(dss, "f"), both);
    assert_eq!(expected(dss, "other"), Kinds::new());
    let rades = format!("{dss}#rades-changes f none Second name: a reason: with a colon\n");
    let first = Kinds::from([("First", kinds(&["extension", "form"]))]);
    assert_eq!(expected(&rades, "f"), first);
}

#[test]
#[should_panic(expected = "no difference")]
fn a_line_of_rades_that_says_the_same_as_dss_is_refused() {
    let dss = "#dss-changes f form First\n";
    expected(&format!("{dss}#rades-changes f form First: a reason\n"), "f");
}
