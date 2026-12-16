//! libxml2's C14N vectors (MIT), read from a checkout named by `RADES_LIBXML2`; skipped without it.
//!
//! Only whole documents and node sets that are subtrees run: `ancestor-or-self::A or …`, optionally
//! `and not(ancestor-or-self::B or …)`. A DOCTYPE, or any other `XPath`, skips the case.

use std::path::Path;

use crate::xml::{Canonicalization, Document, Method, NodeId, NodeSet};

const MODES: [(&str, Method, bool); 4] = [
    ("without-comments", Method::Inclusive10, false),
    ("with-comments", Method::Inclusive10, true),
    ("exc-without-comments", Method::Exclusive, false),
    ("1-1-without-comments", Method::Inclusive11, false),
];

#[test]
fn libxml2_vectors() {
    let Some(root) = std::env::var_os("RADES_LIBXML2") else {
        return;
    };
    let root = Path::new(&root);
    let (mut passed, mut skipped, mut failed) = (Vec::new(), Vec::new(), Vec::new());
    for (mode, method, comments) in MODES {
        let mut inputs: Vec<_> = std::fs::read_dir(root.join("test/c14n").join(mode))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "xml"))
            .collect();
        inputs.sort();
        for input in inputs {
            let name = input.file_stem().unwrap().to_string_lossy().into_owned();
            let label = format!("{mode}/{name}");
            let Ok(expected) = std::fs::read(root.join("result/c14n").join(mode).join(&name))
            else {
                skipped.push(format!("{label} (no expected output)"));
                continue;
            };
            let doc = match Document::parse(&std::fs::read(&input).unwrap()) {
                Ok(doc) => doc,
                Err(e) => {
                    skipped.push(format!("{label} ({e})"));
                    continue;
                }
            };
            let mut c14n = Canonicalization::new(method, comments);
            if let Ok(list) = std::fs::read_to_string(input.with_extension("ns")) {
                c14n.inclusive_prefixes = list.split_whitespace().map(str::to_owned).collect();
            }
            let sets = match std::fs::read(input.with_extension("xpath")) {
                Err(_) => Some(vec![NodeSet::document()]),
                Ok(xpath) => subtrees(&doc, &xpath),
            };
            let Some(sets) = sets else {
                skipped.push(format!("{label} (xpath beyond subtrees)"));
                continue;
            };
            let actual: Vec<u8> = sets
                .iter()
                .flat_map(|s| doc.canonicalize(s, &c14n))
                .collect();
            if actual == expected {
                passed.push(label);
            } else {
                failed.push(format!(
                    "{label}\n--- expected\n{}\n--- actual\n{}",
                    String::from_utf8_lossy(&expected),
                    String::from_utf8_lossy(&actual)
                ));
            }
        }
    }
    println!("passed {}: {passed:?}", passed.len());
    println!("skipped {}:\n  {}", skipped.len(), skipped.join("\n  "));
    assert!(
        failed.is_empty(),
        "failed {}:\n{}",
        failed.len(),
        failed.join("\n\n")
    );
}

fn subtrees(doc: &Document, xpath: &[u8]) -> Option<Vec<NodeSet>> {
    let xpath_doc = Document::parse(xpath).ok()?;
    let element = xpath_doc.root();
    let scope = xpath_doc.namespaces(element);
    let text: String = xpath_doc
        .text(element)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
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
        doc.descendants(Document::document_node())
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
    let outermost = apexes
        .iter()
        .filter(|&&a| !doc.ancestors(a).any(|p| apexes.contains(&p)));
    Some(
        outermost
            .map(|&a| NodeSet::subtree(a).without(excluded.clone()))
            .collect(),
    )
}
