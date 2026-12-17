//! libxml2's C14N cases (MIT) and the W3C's C14N 1.1 vectors, from the directory
//! `RADES_C14N_VECTORS` that `just c14n-vectors` fills; never committed.
//!
//! Node sets run when they are subtrees: `ancestor-or-self::A or …`, optionally
//! `and not(ancestor-or-self::B or …)`. A DOCTYPE, any other `XPath` or one of Merlin's archives,
//! which state no licence, skips the case.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::output;
use crate::xml::Document;
use crate::xml::base;
use crate::xml::c14n::{Canonicalization, Method, NodeSet};
use crate::xml::tree::{Kind, NodeId};

const LIBXML2_MODES: [(&str, Method, bool); 4] = [
    ("without-comments", Method::Inclusive10, false),
    ("with-comments", Method::Inclusive10, true),
    ("exc-without-comments", Method::Exclusive, false),
    ("1-1-without-comments", Method::Inclusive11, false),
];

#[derive(Default)]
struct Tally {
    passed: Vec<String>,
    skipped: Vec<String>,
    failed: Vec<String>,
}

impl Tally {
    fn check(&mut self, label: String, expected: &[u8], actual: &str) {
        if actual.as_bytes() == expected {
            self.passed.push(label);
        } else {
            self.failed.push(format!(
                "{label}\n--- expected\n{}\n--- actual\n{actual}",
                String::from_utf8_lossy(expected)
            ));
        }
    }

    fn report(self, source: &str) {
        println!("{source}: passed {}: {:?}", self.passed.len(), self.passed);
        println!(
            "{source}: skipped {}:\n  {}",
            self.skipped.len(),
            self.skipped.join("\n  ")
        );
        assert!(
            self.failed.is_empty(),
            "{source}: failed {}:\n{}",
            self.failed.len(),
            self.failed.join("\n\n")
        );
        assert!(!self.passed.is_empty(), "{source}: no case ran");
    }
}

fn vectors(source: &str) -> PathBuf {
    let root = std::env::var_os("RADES_C14N_VECTORS")
        .expect("RADES_C14N_VECTORS: the directory `just c14n-vectors` fills");
    Path::new(&root).join(source)
}

fn sorted(dir: &Path, extension: &str) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == extension))
        .collect();
    paths.sort();
    paths
}

#[test]
#[ignore = "needs RADES_C14N_VECTORS; run `just c14n-vectors`"]
fn libxml2() {
    let root = vectors("libxml2");
    let mut tally = Tally::default();
    for (mode, method, comments) in LIBXML2_MODES {
        for input in sorted(&root.join("test/c14n").join(mode), "xml") {
            let name = input.file_stem().unwrap().to_string_lossy().into_owned();
            let label = format!("{mode}/{name}");
            if name.starts_with("merlin-") {
                continue;
            }
            let Ok(expected) = std::fs::read(root.join("result/c14n").join(mode).join(&name))
            else {
                tally.skipped.push(format!("{label} (no expected output)"));
                continue;
            };
            let doc = match Document::parse(&std::fs::read(&input).unwrap()) {
                Ok(doc) => doc,
                Err(e) => {
                    tally.skipped.push(format!("{label} ({e})"));
                    continue;
                }
            };
            let mut c14n = Canonicalization::new(method, comments);
            if let Ok(list) = std::fs::read_to_string(input.with_extension("ns")) {
                c14n.inclusive_prefixes = list.split_whitespace().map(str::to_owned).collect();
            }
            let sets = match std::fs::read(input.with_extension("xpath")) {
                Err(_) => Some(vec![NodeSet::document()]),
                Ok(xpath) => Document::parse(&xpath).ok().and_then(|x| {
                    let element = x.root();
                    subtrees(&doc, &text(&x, element), &x.namespaces(element))
                }),
            };
            let Some(sets) = sets else {
                tally
                    .skipped
                    .push(format!("{label} (xpath beyond subtrees)"));
                continue;
            };
            let actual: String = sets.iter().map(|s| output(&doc, s, &c14n)).collect();
            tally.check(label, &expected, &actual);
        }
    }
    tally.report("libxml2");
}

#[test]
#[ignore = "needs RADES_C14N_VECTORS; run `just c14n-vectors`"]
fn w3c_c14n_1_1() {
    let root = vectors("w3c");
    let mut tally = Tally::default();
    for xpath in sorted(&root, "xpath") {
        let name = xpath.file_stem().unwrap().to_string_lossy().into_owned();
        let stem = name.trim_end_matches(|c: char| c.is_ascii_digit());
        let input = root.join(format!("{stem}input.xml"));
        let doc = match Document::parse(&std::fs::read(&input).unwrap()) {
            Ok(doc) => doc,
            Err(e) => {
                tally.skipped.push(format!("{name} ({e})"));
                continue;
            }
        };
        let expression = std::fs::read_to_string(&xpath).unwrap();
        let Some(sets) = subtrees(&doc, &expression, &doc.namespaces(doc.root())) else {
            tally
                .skipped
                .push(format!("{name} (xpath beyond subtrees)"));
            continue;
        };
        let c14n = Canonicalization::new(Method::Inclusive11, false);
        let actual: String = sets.iter().map(|s| output(&doc, s, &c14n)).collect();
        let expected = std::fs::read(xpath.with_extension("output")).unwrap();
        tally.check(name, &expected, &actual);
    }
    let inputs = std::fs::read_to_string(root.join("appendixa/inputs.txt")).unwrap();
    let outputs = std::fs::read_to_string(root.join("appendixa/outputs.txt")).unwrap();
    assert_eq!(inputs.lines().count(), outputs.lines().count());
    for (input, expected) in inputs.lines().zip(outputs.lines()) {
        tally.check(
            format!("appendixa {input}"),
            expected.as_bytes(),
            &base::remove_dots(input),
        );
    }
    tally.report("w3c");
}

fn text(doc: &Document, element: NodeId) -> String {
    doc.children(element)
        .iter()
        .filter_map(|&n| match &doc.node(n).kind {
            Kind::Text(t) => Some(t.as_str()),
            _ => None,
        })
        .collect()
}

/// The node sets of an `XPath` that selects whole subtrees, `None` for any other.
fn subtrees(doc: &Document, xpath: &str, scope: &BTreeMap<String, String>) -> Option<Vec<NodeSet>> {
    let text: String = xpath.chars().filter(|c| !c.is_whitespace()).collect();
    let predicate = text
        .strip_prefix("(//.|//@*|//namespace::*)[")?
        .strip_suffix(']')?;
    let (include, exclude) = match predicate.split_once("andnot(") {
        Some((i, e)) => (i, Some(e.strip_suffix(')')?)),
        None => (predicate, None),
    };
    let names = |list: &str| -> Option<Vec<(Option<String>, String)>> {
        list.strip_prefix("ancestor-or-self::")?
            .split("orancestor-or-self::")
            .map(|name| {
                if !name
                    .chars()
                    .all(|c| c.is_alphanumeric() || "_-.:".contains(c))
                {
                    return None;
                }
                Some(match name.split_once(':') {
                    Some((p, l)) => (Some(scope.get(p)?.clone()), l.to_owned()),
                    None => (None, name.to_owned()),
                })
            })
            .collect()
    };
    let matching = |names: &[(Option<String>, String)]| -> Vec<NodeId> {
        (0..doc.nodes.len())
            .map(NodeId)
            .filter(|&n| {
                doc.element(n).is_some_and(|e| {
                    names
                        .iter()
                        .any(|(ns, l)| e.local == *l && e.namespace == *ns)
                })
            })
            .collect()
    };
    let apexes = matching(&names(include)?);
    let excluded = match exclude {
        Some(e) => matching(&names(e)?),
        None => Vec::new(),
    };
    Some(
        apexes
            .iter()
            .filter(|&&a| !doc.ancestors(a).any(|p| apexes.contains(&p)))
            .map(|&a| NodeSet::subtree(a).without(excluded.clone()))
            .collect(),
    )
}
