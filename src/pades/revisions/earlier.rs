//! Earlier signatures, document time stamps and certifications that a revision alters or removes.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;

use super::annotations::Pages;
use super::change::Change;
use super::classify::Findings;
use super::form::Node;
use super::signatures::signatures;
use super::{FieldSignature, SignatureField, State};
use crate::pdf::{self, Cursor, Id, Marks, Object, PdfError, Reader};

/// The fields of a revision, with the one above each.
type Above<'t> = HashMap<Id, (&'t Node, Option<Id>)>;

fn above(tree: &[Node]) -> Above<'_> {
    let mut above = HashMap::new();
    let mut nodes: Vec<_> = tree.iter().map(|node| (node, None)).collect();
    while let Some((node, parent)) = nodes.pop() {
        above.insert(node.id, (node, parent));
        nodes.extend(node.kids.iter().map(|kid| (kid, Some(node.id))));
    }
    above
}

/// A field with a signature in one of the revisions.
struct Signed<'a> {
    field: &'a SignatureField,
    signature: &'a FieldSignature,
    node: &'a Node,
    parent: Option<Id>,
}

impl<'a> Signed<'a> {
    fn all(state: &'a State<'_>, above: &Above<'a>) -> Vec<Self> {
        let signed = signatures(&state.form.fields).filter_map(|(field, signature)| {
            let (node, parent) = *above.get(&field.object()?)?;
            Some(Self {
                field,
                signature,
                node,
                parent,
            })
        });
        signed.collect()
    }

    fn name(&self) -> &'a str {
        self.field.name()
    }

    /// Its signature dictionary, which may be of a field above it.
    fn value(&self, reader: &Reader<'_>, above: &Above<'_>) -> Result<Option<Cursor>, PdfError> {
        let mut next = Some(self.node.id);
        while let Some(id) = next {
            if let Some(value) = Cursor::object(reader, id)?.child(reader, "V")? {
                return Ok(Some(value));
            }
            next = above.get(&id).and_then(|(_, parent)| *parent);
        }
        Ok(None)
    }
}

struct Search<'s> {
    older: Reader<'s>,
    newer: Reader<'s>,
    pages: Option<&'s Pages>,
    marks: Marks,
    /// The fields of the older revision and of the newer one.
    above: (Above<'s>, Above<'s>),
}

pub(super) fn find(
    before: &State<'_>,
    after: &State<'_>,
    (old_tree, new_tree): (&[Node], &[Node]),
    pages: Option<&Pages>,
    findings: &mut Findings,
) -> Result<(), PdfError> {
    let above = (above(old_tree), above(new_tree));
    let (old, new) = (Signed::all(before, &above.0), Signed::all(after, &above.1));
    if old.is_empty() {
        return Ok(());
    }
    let mut marks = pages.map(|pages| pages.marks.clone()).unwrap_or_default();
    let (older, newer) = (before.reader(), after.reader());
    mark_roots(&older, &newer, &mut marks)?;
    let search = Search {
        older,
        newer,
        pages,
        marks,
        above,
    };
    let matched = pair(&old, &new);
    let fields = after.form.fields.iter();
    let fields: HashMap<_, _> = fields.map(|field| (field.name(), field.object())).collect();

    let (mut gone, mut moved) = (HashSet::new(), HashSet::new());
    for (one, other) in old.iter().zip(&matched) {
        let id = one.node.id;
        findings.settled.extend(&one.node.widgets);
        let Some(other) = other else {
            findings.changes.push(Change::SignatureRemoved {
                field: one.name().to_owned(),
            });
            let empty = fields.get(one.name()).copied().flatten();
            match empty.and_then(|id| search.above.1.get(&id)) {
                Some((empty, _)) => settle(one.node, empty, findings),
                None => drop(gone.insert(id)),
            }
            continue;
        };
        settle(one.node, other.node, findings);
        if search.compare(one, other, findings)? && id != other.node.id {
            gone.insert(id);
            moved.insert(other.node.id);
        }
    }
    explain_fields(
        (before, after),
        (old_tree, new_tree),
        &gone,
        &moved,
        findings,
    )?;
    search.certification(&old, &matched, findings)
}

/// What each `old` signature is now, if it is still there.
fn pair<'n, 'a>(old: &[Signed<'a>], new: &'n [Signed<'a>]) -> Vec<Option<&'n Signed<'a>>> {
    let mut pairs = vec![None; old.len()];
    let mut taken = HashSet::new();
    // Those that keep both first, so that no copy of one is taken for it.
    pair_by(old, new, &mut pairs, &mut taken, |one| {
        (one.name(), one.signature.contents())
    });
    pair_by(old, new, &mut pairs, &mut taken, Signed::name);
    pair_by(old, new, &mut pairs, &mut taken, |one| {
        one.signature.contents()
    });
    pairs
}

fn pair_by<'n, 'a, K: Hash + Eq>(
    old: &[Signed<'a>],
    new: &'n [Signed<'a>],
    pairs: &mut [Option<&'n Signed<'a>>],
    taken: &mut HashSet<Id>,
    key: impl Fn(&Signed<'a>) -> K,
) {
    let mut left: HashMap<K, VecDeque<&Signed<'_>>> = HashMap::new();
    for signed in new.iter().filter(|signed| !taken.contains(&signed.node.id)) {
        left.entry(key(signed)).or_default().push_back(signed);
    }
    for (one, pair) in old.iter().zip(pairs).filter(|(_, pair)| pair.is_none()) {
        *pair = left.get_mut(&key(one)).and_then(VecDeque::pop_front);
        taken.extend(pair.map(|signed| signed.node.id));
    }
}

/// Makes the catalog and the form, which the `/Data` of a signature reference may name, count by
/// what they are.
fn mark_roots(older: &Reader<'_>, newer: &Reader<'_>, marks: &mut Marks) -> Result<(), PdfError> {
    let (one, other) = (Cursor::catalog(older)?, Cursor::catalog(newer)?);
    let forms = (
        one.child(older, "AcroForm")?,
        other.child(newer, "AcroForm")?,
    );
    let forms = (forms.0.and_then(|f| f.id()), forms.1.and_then(|f| f.id()));
    for (name, (old, new)) in [("catalog", (one.id(), other.id())), ("form", forms)] {
        if let Some(id) = old {
            marks.older.insert(id, name.to_owned());
        }
        // The signature keeps naming the older one if there is another now.
        for id in new.into_iter().chain(old) {
            marks.newer.entry(id).or_insert_with(|| name.to_owned());
        }
    }
    Ok(())
}

/// Leaves both fields and their widgets, already judged, out of the comparison.
fn settle(old: &Node, new: &Node, findings: &mut Findings) {
    findings.settled.extend(&new.widgets);
    findings.rules.judged(old.id, new.id);
    for (old, new) in old.widgets.iter().zip(&new.widgets) {
        findings.rules.judged(*old, *new);
    }
}

/// Leaves out of the form the fields that are `gone` and where those that `moved` are now.
fn explain_fields(
    (before, after): (&State<'_>, &State<'_>),
    (old, new): (&[Node], &[Node]),
    gone: &HashSet<Id>,
    moved: &HashSet<Id>,
    findings: &mut Findings,
) -> Result<(), PdfError> {
    let is_gone = |node: &Node| gone.contains(&node.id);
    let mut nodes: Vec<&Node> = old.iter().collect();
    while let Some(node) = nodes.pop() {
        if node.all(&is_gone) {
            findings.rules.lose(node.id);
        } else {
            nodes.extend(&node.kids);
        }
    }
    let mut nodes: Vec<&Node> = new.iter().collect();
    while let Some(node) = nodes.pop() {
        if node.all(&|node| moved.contains(&node.id)) {
            findings.rules.explain(node.spot.clone());
        } else {
            nodes.extend(&node.kids);
        }
    }
    if new.is_empty() && old.iter().all(|node| node.all(&is_gone)) {
        let reader = after.reader();
        let catalog = Cursor::catalog(&reader)?;
        match catalog.child(&reader, "AcroForm")? {
            Some(form) if form.child(&reader, "Fields")?.is_none() => {
                findings.rules.explain(form.entry("Fields"));
            }
            // XFA data says more than the fields.
            None if !before.form.xfa => findings.rules.explain(catalog.entry("AcroForm")),
            _ => {}
        }
    }
    Ok(())
}

impl Search<'_> {
    fn same(&self, one: &Object, other: &Object) -> Result<bool, PdfError> {
        pdf::same_values(&self.older, &self.newer, one, other, &self.marks)
    }

    /// Whether the signature, its field or what is seen of it changed, noting what did.
    fn compare(
        &self,
        one: &Signed<'_>,
        other: &Signed<'_>,
        findings: &mut Findings,
    ) -> Result<bool, PdfError> {
        let field = one.name().to_owned();
        let old = one.value(&self.older, &self.above.0)?;
        let values = (old, other.value(&self.newer, &self.above.1)?);
        let (Some(old), Some(new)) = values else {
            return Ok(false);
        };
        if let (Some(old), Some(new)) = (old.id(), new.id()) {
            findings.rules.judged(old, new);
        }
        let levels = (
            one.signature.certification(),
            other.signature.certification(),
        );
        let certification = match levels {
            (Some(old), Some(new)) if old != new => Some(Change::CertificationAltered {
                field: field.clone(),
            }),
            (Some(_), None) => Some(Change::CertificationRemoved {
                field: field.clone(),
            }),
            _ => None,
        };
        // What changed in it is then the certification.
        let left_out: &[&str] = match certification {
            Some(_) => &["Reference"],
            None => &[],
        };
        let altered = one.name() != other.name()
            || !self.same(&without(&old, left_out), &without(&new, left_out))?
            || self.field_differs(one, other)?;
        let any = altered || certification.is_some();
        if altered {
            findings.changes.push(Change::SignatureAltered { field });
        }
        findings.changes.extend(certification);
        Ok(any)
    }

    fn field_differs(&self, one: &Signed<'_>, other: &Signed<'_>) -> Result<bool, PdfError> {
        let (old, new) = (one.node, other.node);
        if old.widgets.len() != new.widgets.len()
            || self.differ((old.id, one.parent), (new.id, other.parent))?
        {
            return Ok(true);
        }
        for (one, other) in old.widgets.iter().zip(&new.widgets) {
            let apart = *one != old.id || *other != new.id;
            if apart && self.differ((*one, Some(old.id)), (*other, Some(new.id)))? {
                return Ok(true);
            }
            if self
                .pages
                .is_some_and(|pages| !pages.both_show(*one, *other))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether two fields or widgets differ, each with the field above it, but for the signature.
    fn differ(&self, one: (Id, Option<Id>), other: (Id, Option<Id>)) -> Result<bool, PdfError> {
        let read = |reader: &Reader<'_>, (id, parent): (Id, Option<Id>)| {
            let node = Cursor::object(reader, id)?;
            let named = node.child(reader, "Parent")?.and_then(|named| named.id());
            Ok::<_, PdfError>((without(&node, &["Kids", "Parent", "V"]), named == parent))
        };
        let (one, right) = read(&self.older, one)?;
        let (other, still_right) = read(&self.newer, other)?;
        Ok(right != still_right || !self.same(&one, &other)?)
    }

    /// Notes what happened to the `/Perms` that names one of the `old` signatures.
    fn certification(
        &self,
        old: &[Signed<'_>],
        new: &[Option<&Signed<'_>>],
        findings: &mut Findings,
    ) -> Result<(), PdfError> {
        let named = |reader: &Reader<'_>| {
            let perms = Cursor::catalog(reader)?.child(reader, "Perms")?;
            let named = perms.as_ref().map(|perms| perms.child(reader, "DocMDP"));
            let named = named.transpose()?.flatten();
            Ok::<_, PdfError>((perms, named))
        };
        let Some(certified) = named(&self.older)?.1.filter(|named| named.id().is_some()) else {
            return Ok(());
        };
        let mut signature = None;
        for (one, other) in old.iter().zip(new) {
            let value = one.value(&self.older, &self.above.0)?;
            if value.is_some_and(|value| value.id() == certified.id()) {
                signature = Some((one.name().to_owned(), other));
                break;
            }
        }
        let Some((field, matched)) = signature else {
            return Ok(());
        };
        let (perms, current) = named(&self.newer)?;
        let change = match current {
            Some(current) => {
                let value = matched.map(|matched| matched.value(&self.newer, &self.above.1));
                let value = value.transpose()?;
                let id = value.flatten().and_then(|value| value.id());
                let still = id.is_some() && current.id() == id;
                if still || self.same(certified.value(), current.value())? {
                    return Ok(());
                }
                Some(Change::CertificationAltered { field })
            }
            // It goes with its signature.
            None => matched.map(|_| Change::CertificationRemoved { field }),
        };
        let spot = match perms {
            Some(perms) => perms.entry("DocMDP"),
            None => Cursor::catalog(&self.newer)?.entry("Perms"),
        };
        findings.rules.explain(spot);
        let change = change.filter(|change| !findings.changes.contains(change));
        findings.changes.extend(change);
        Ok(())
    }
}

/// The dictionary at `cursor` without these entries.
fn without(cursor: &Cursor, keys: &[&str]) -> Object {
    let mut value = cursor.value().clone();
    if let Object::Dict(dict) = &mut value {
        for key in keys {
            dict.remove(key);
        }
    }
    value
}
