//! Earlier signatures, document time stamps and certifications that a revision alters or removes.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;

use super::annotations::Pages;
use super::change::Change;
use super::classify::Findings;
use super::explain::Touched;
use super::form::{self, Entry, Field, Node};
use super::signatures::signatures;
use super::{SignatureField, State};
use crate::pades::FieldSignature;
use crate::pdf::{self, Cursor, Id, Mark, Marks, Object, PdfError, Reader};

/// A field with a signature in one of the revisions.
struct Signed<'a> {
    field: &'a SignatureField,
    signature: &'a FieldSignature,
    place: Field<'a>,
}

impl<'a> Signed<'a> {
    fn all(
        reader: &Reader<'_>,
        state: &'a State<'_>,
        tree: &'a [Node],
    ) -> Result<Vec<Self>, PdfError> {
        let terminals = form::terminals(reader, tree)?.into_iter();
        let mut places: HashMap<_, _> = terminals.map(|place| (place.node.id, place)).collect();
        let signed = signatures(&state.form.fields).filter_map(|(field, signature)| {
            Some(Self {
                field,
                signature,
                place: places.remove(&field.object()?)?,
            })
        });
        Ok(signed.collect())
    }

    fn name(&self) -> &'a str {
        self.field.name()
    }

    fn node(&self) -> &'a Node {
        self.place.node
    }

    fn parent(&self) -> Option<Id> {
        self.place.path.iter().rev().nth(1).copied()
    }

    /// The object of its signature dictionary, if it is one of its own.
    fn value_id(&self) -> Option<Id> {
        match self.place.value(Entry::Value) {
            Some(Object::Ref(id)) => Some(*id),
            _ => None,
        }
    }
}

struct Search<'s> {
    older: Reader<'s>,
    newer: Reader<'s>,
    pages: Option<&'s Pages>,
    marks: Marks,
}

pub(super) fn find(
    before: &State<'_>,
    after: &State<'_>,
    (old_tree, new_tree): (&[Node], &[Node]),
    pages: Option<&Pages>,
    touched: &mut Touched,
    findings: &mut Findings,
) -> Result<(), PdfError> {
    let (older, newer) = (before.reader(), after.reader());
    let old = Signed::all(&older, before, old_tree)?;
    let new = Signed::all(&newer, after, new_tree)?;
    if old.is_empty() {
        return Ok(());
    }
    let mut marks = pages.map(|pages| pages.marks.clone()).unwrap_or_default();
    mark_roots(&older, &newer, &mut marks)?;
    let search = Search {
        older,
        newer,
        pages,
        marks,
    };
    let matched = pair(&old, &new);
    let unsigned: HashMap<_, _> = after
        .form
        .fields
        .iter()
        .map(|field| (field.name(), field.object()))
        .collect();
    let mut nodes: HashMap<Id, &Node> = HashMap::new();
    for field in form::terminals(&search.newer, new_tree)? {
        nodes.insert(field.node.id, field.node);
    }

    let mut gone = HashSet::new();
    for (one, other) in old.iter().zip(&matched) {
        let id = one.node().id;
        findings.settled.0.extend(&one.node().widgets);
        let Some(other) = other else {
            findings.changes.push(Change::SignatureRemoved {
                field: one.name().to_owned(),
            });
            let empty = unsigned.get(one.name()).copied().flatten();
            match empty.and_then(|id| nodes.get(&id)) {
                Some(empty) => settle(one.node(), empty, findings),
                None => drop(gone.insert(id)),
            }
            continue;
        };
        settle(one.node(), other.node(), findings);
        if search.compare(one, other, findings)? && id != other.node().id {
            gone.insert(id);
            touched.new.insert(other.node().id);
        }
    }
    explain_gone((before, after), (old_tree, new_tree), &gone, findings)?;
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
    for signed in new
        .iter()
        .filter(|signed| !taken.contains(&signed.node().id))
    {
        left.entry(key(signed)).or_default().push_back(signed);
    }
    for (one, pair) in old.iter().zip(pairs).filter(|(_, pair)| pair.is_none()) {
        *pair = left.get_mut(&key(one)).and_then(VecDeque::pop_front);
        taken.extend(pair.map(|signed| signed.node().id));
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
            marks.older.insert(id, Mark::Always(name.to_owned()));
        }
        // The signature keeps naming the older one if there is another now.
        for id in new.into_iter().chain(old) {
            let mark = || Mark::Always(name.to_owned());
            marks.newer.entry(id).or_insert_with(mark);
        }
    }
    Ok(())
}

/// Leaves both fields and their widgets, already judged, out of the comparison.
fn settle(old: &Node, new: &Node, findings: &mut Findings) {
    findings.settled.1.extend(&new.widgets);
    findings.rules.judged(old.id, new.id);
    for (old, new) in old.widgets.iter().zip(&new.widgets) {
        findings.rules.judged(*old, *new);
    }
}

/// Leaves out of the form the fields that are `gone`.
fn explain_gone(
    (before, after): (&State<'_>, &State<'_>),
    (old, new): (&[Node], &[Node]),
    gone: &HashSet<Id>,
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
        pdf::same_values(&self.older, &self.newer, (one, other), &[], &self.marks)
    }

    /// Whether the signature, its field or what is seen of it changed, noting what did.
    fn compare(
        &self,
        one: &Signed<'_>,
        other: &Signed<'_>,
        findings: &mut Findings,
    ) -> Result<bool, PdfError> {
        let field = one.name().to_owned();
        let values = (
            one.place.value(Entry::Value),
            other.place.value(Entry::Value),
        );
        let (Some(old), Some(new)) = values else {
            return Ok(false);
        };
        let (old, new) = (self.older.follow(old)?, self.newer.follow(new)?);
        if let (Some(old), Some(new)) = (one.value_id(), other.value_id()) {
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
        let (old, new) = (one.node(), other.node());
        if old.widgets.len() != new.widgets.len()
            || self.differ((old.id, one.parent()), (new.id, other.parent()))?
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
            Ok::<_, PdfError>((
                without(node.value(), &["Kids", "Parent", "V"]),
                named == parent,
            ))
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
            if one.value_id() == certified.id() {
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
                let id = matched.and_then(Signed::value_id);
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

/// The dictionary `value` without these entries.
fn without(value: &Object, keys: &[&str]) -> Object {
    let mut value = value.clone();
    if let Object::Dict(dict) = &mut value {
        for key in keys {
            dict.remove(key);
        }
    }
    value
}
