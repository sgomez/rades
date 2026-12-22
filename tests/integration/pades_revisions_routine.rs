//! What a save updates, validation data, and what only comes with other changes, as changes.

use crate::common;
use crate::pades_revisions::{ROOT, last, signed_with, update};

use common::pades::sign;
use common::pdf::{PdfBuilder, one_page};
use rades::pades::{Change, Options, Routine};

const EXTENSIONS: &str = "/Extensions << /ADBE << /BaseVersion /1.7 /ExtensionLevel 8 >> >>";
const EMPTY: &str = "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Other) /Rect [0 0 0 0] /P 3 0 R /F 132 >>";

fn unrecognized(path: &str) -> Change {
    let path = path.split('/').map(str::to_owned).collect();
    Change::Unrecognized { path }
}

fn catalog(more: &str) -> String {
    format!("<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R {more} >>")
}

fn page(more: &str) -> String {
    format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> {more} >>")
}

/// The changes when the catalog goes from one of these entries to the other.
fn catalogs(before: &str, after: &str) -> Vec<Change> {
    let pdf = update(signed_with(&[]), &[(1, &catalog(before))]);
    last(update(pdf, &[(1, &catalog(after))]))
}

#[test]
fn what_a_save_updates_in_the_catalog_is_routine() {
    for (entry, routine) in [
        ("/Metadata << /A 1 /B 2 >>", Routine::Metadata),
        ("/Version /2.0", Routine::Version),
        (EXTENSIONS, Routine::Extensions),
        ("/PieceInfo << /A 1 /B 2 >>", Routine::PieceInfo),
    ] {
        let changed = entry.replace("/A 1 /B 2", "/A 3 /B 4").replace("Level 8", "Level 9");
        let changed = changed.replace("/2.0", "/1.8");
        let expected = [Change::Routine(routine)];
        for (before, after) in [("", entry), (entry, ""), (entry, &changed)] {
            assert_eq!(catalogs(before, after), expected, "{before} to {after}");
        }
        assert_eq!(catalogs(entry, entry), []);
    }
}

#[test]
fn only_those_of_the_catalog_and_the_pages_are_routine() {
    let info = "/PieceInfo << /Program << /LastModified (D:20261021120000Z) >> >>";
    let piece_info = [Change::Routine(Routine::PieceInfo)];
    let modified = page(&format!("{info} /LastModified (D:20261021120000Z)"));
    assert_eq!(last(update(signed_with(&[]), &[(3, &modified)])), piece_info);
    let metadata = page("/Metadata << >>");
    let changes = last(update(signed_with(&[]), &[(3, &metadata)]));
    assert_eq!(changes, [Change::Routine(Routine::Metadata)]);

    // An image under that name.
    let with = |body: &str| page("").replace("/Resources << >>", &format!("/Resources << /XObject << {body} >> >>"));
    let pdf = signed_with(&[(3, &with("/PieceInfo 7 0 R")), (7, "<< /Width 1 >>")]);
    let changes = last(update(pdf, &[(7, "<< /Width 2 >>")]));
    assert_eq!(changes, [Change::PageAltered { page: 1 }]);
}

#[test]
fn what_the_page_uses_is_not_routine_though_routine_entries_name_it_too() {
    let content = |text: &str| format!("<< /Length {} >>\nstream\n{text}\nendstream", text.len());
    let names = "/Metadata 7 0 R /PieceInfo 7 0 R /DSS 7 0 R /StructTreeRoot 7 0 R /Extensions 7 0 R";
    let page = page("/Contents 7 0 R /PieceInfo 7 0 R");
    let pdf = signed_with(&[(1, &catalog(names)), (3, &page), (7, &content("(100) Tj"))]);
    let changes = last(update(pdf, &[(7, &content("(900) Tj"))]));
    assert_eq!(changes, [Change::PageAltered { page: 1 }, unrecognized("StructTreeRoot")]);
}

#[test]
fn validation_data_added_replaced_or_removed_is_one_change() {
    let one = "/DSS << /Certs [<< /A 1 >>] /CRLs [<< >>] >>";
    let more = "/DSS << /Certs [<< /A 1 >> << /A 2 >>] /OCSPs [<< >>] >>";
    assert_eq!(catalogs("", one), [Change::ValidationDataAdded]);
    assert_eq!(catalogs(one, more), [Change::ValidationDataReplaced]);
    assert_eq!(catalogs(one, ""), [Change::ValidationDataRemoved]);
    assert_eq!(catalogs(one, one), []);
}

/// The changes when the structure tree and the resources of the form change, with these objects.
fn accompanied(more: &str, objects: &[(u32, &str)]) -> Vec<Change> {
    let form = format!("<< /Fields [4 0 R {more}] /DA (/Helv 0 Tf) /DR << /Font << /Helv << >> >> >> >>");
    let catalog = catalog("/StructTreeRoot << /K [] /ParentTree << >> >>");
    let both = [(1, catalog.as_str()), (6, &form)];
    last(update(signed_with(&[]), &[&both, objects].concat()))
}

#[test]
fn the_structure_tree_and_the_form_resources_are_told_apart_with_another_change() {
    let field = "Other".to_owned();
    assert_eq!(
        accompanied("7 0 R", &[(7, EMPTY)]),
        [
            Change::SignatureFieldAdded { field },
            Change::FormResources,
            Change::StructureTree,
        ]
    );
}

#[test]
fn the_structure_tree_and_the_form_resources_are_unrecognized_on_their_own() {
    let alone = ["AcroForm/DA", "AcroForm/DR", "StructTreeRoot"].map(unrecognized);
    assert_eq!(accompanied("", &[]), alone);
    // Routine changes need neither, and one in a page is never allowed.
    let info = page("/PieceInfo << >> /Rotate 90");
    let mut expected = vec![Change::PageAltered { page: 1 }, Change::Routine(Routine::PieceInfo)];
    expected.extend(alone);
    assert_eq!(accompanied("", &[(3, &info)]), expected);
}

#[test]
fn what_a_page_says_of_the_structure_tree_goes_with_it() {
    let tagged = page("/StructParents 1 /Tabs /S /Annots [7 0 R]");
    let field = "Other".to_owned();
    let form = (6, "<< /Fields [4 0 R 7 0 R] >>");
    let changes = last(update(signed_with(&[]), &[(3, &tagged), form, (7, EMPTY)]));
    assert_eq!(changes, [Change::SignatureFieldAdded { field }, Change::StructureTree]);

    let alone = page("/StructParents 1 /Tabs /S");
    let changes = last(update(signed_with(&[]), &[(3, &alone)]));
    let paths = ["Pages/Kids/0/StructParents", "Pages/Kids/0/Tabs"];
    assert_eq!(changes, paths.map(unrecognized));
}

#[test]
fn the_named_appearances_go_with_an_annotation() {
    let names = "/Names << /AP << /Names [(Note) 8 0 R] >> >>";
    let icon = "<< /Type /XObject /Subtype /Form /BBox [0 0 1 1] /Length 3 >>\nstream\n1 g\nendstream";
    let owned = [(1, catalog(names)), (8, icon.to_owned())];
    let icons = owned.each_ref().map(|(number, body)| (*number, body.as_str()));
    let changes = last(update(signed_with(&[]), &icons));
    assert_eq!(changes, [unrecognized("Names/AP")]);

    let comment = (7, "<< /Type /Annot /Subtype /Text /Rect [0 0 1 1] >>");
    let page = page("/Annots [7 0 R]");
    let noted = [&icons[..], &[(3, page.as_str()), comment]].concat();
    let changes = last(update(signed_with(&[]), &noted));
    assert_eq!(changes, [Change::AnnotationAdded { page: 1 }, Change::FormResources]);

    let more = names.replace(">> >>", ">> /Dests << >> >>");
    let more = catalog(&more);
    let changes = last(update(signed_with(&[]), &[&noted[..], &[(1, more.as_str())]].concat()));
    let added = Change::AnnotationAdded { page: 1 };
    assert_eq!(changes, [added, Change::FormResources, unrecognized("Names/Dests")]);
}

/// The catalog of a PDF that rades signed, with this form and these entries.
fn signed_catalog(fields: &str, more: &str) -> String {
    let form = format!("<< /Fields [{fields}] /SigFlags 3 {more}");
    format!("<< /Type /Catalog /Pages 2 0 R /AcroForm {form} >>")
}

#[test]
fn what_other_programs_append_matches_its_golden_vectors() {
    let signed = PdfBuilder::after(sign(&one_page("", &[]).build(), &Options::default()));
    let same = |pdf: PdfBuilder, name: &str, expected: &[Change]| {
        common::assert_golden(&format!("pades/changes-{name}.pdf"), &pdf.clone().build());
        assert_eq!(last(pdf), expected, "{name}");
    };

    let xmp = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"></x:xmpmeta>";
    let length = xmp.len();
    let metadata = format!("<< /Type /Metadata /Subtype /XML /Length {length} >>\nstream\n{xmp}\nendstream");
    let catalog = signed_catalog(
        "5 0 R",
        ">> /Version /2.0 /Metadata 7 0 R /PieceInfo << /Program << /LastModified (D:20261021120000Z) >> >> \
         /Extensions << /ADBE << /BaseVersion /1.7 /ExtensionLevel 9 >> >>",
    );
    let saved = signed.clone().object(1, &catalog).object(7, &metadata);
    let saved = saved.object(8, "<< /Producer (Another program) >>");
    let routine = [
        Routine::Metadata,
        Routine::Version,
        Routine::Extensions,
        Routine::PieceInfo,
        Routine::Information,
    ];
    let saved = saved.table(&format!("{ROOT} /Info 8 0 R"));
    same(saved, "routine", &routine.map(Change::Routine));

    let der = common::certificate_der("intermediate");
    let extensions = format!(">> {EXTENSIONS}");
    let with_data = |certificates: &str| {
        let data = format!("/DSS << /Type /DSS /Certs [{certificates}] >>");
        signed_catalog("5 0 R", &format!("{extensions} {data}"))
    };
    let first = with_data("7 0 R");
    let added = signed.clone().stream(7, "", &der).object(1, &first).table(ROOT);
    same(added.clone(), "validation-data-added", &[Change::ValidationDataAdded]);
    let root = common::certificate_der("root");
    let more = added.stream(8, "", &root).object(1, &with_data("7 0 R 8 0 R"));
    let more = more.table(ROOT);
    same(more.clone(), "validation-data-replaced", &[Change::ValidationDataReplaced]);
    let none = signed_catalog("5 0 R", &extensions);
    let removed = update(more, &[(1, &none)]);
    same(removed, "validation-data-removed", &[Change::ValidationDataRemoved]);

    let tagged = "/DA (/Helv 0 Tf 0 g) /DR << /Font << /Helv << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> >>";
    let tree = "/StructTreeRoot << /Type /StructTreeRoot /ParentTreeNextKey 1 >>";
    let catalog = signed_catalog("5 0 R 7 0 R", &format!("{tagged} {tree} {EXTENSIONS}"));
    let annotated = page("/Annots [5 0 R 7 0 R]");
    let field = "Other".to_owned();
    same(
        update(signed.clone(), &[(1, &catalog), (3, &annotated), (7, EMPTY)]),
        "empty-field-tagged",
        &[
            Change::SignatureFieldAdded { field },
            Change::FormResources,
            Change::StructureTree,
        ],
    );

    let tagged = "/Annots [5 0 R 7 0 R] /StructParents 1 /Tabs /S";
    let catalog = signed_catalog("5 0 R 7 0 R", &format!(">> {tree} {EXTENSIONS}"));
    let field = "Other".to_owned();
    same(
        update(signed.clone(), &[(1, &catalog), (3, &page(tagged)), (7, EMPTY)]),
        "empty-field-tagged-page",
        &[Change::SignatureFieldAdded { field }, Change::StructureTree],
    );

    let comment = "<< /Type /Annot /Subtype /Text /Rect [10 10 30 30] /F 28 /P 3 0 R /Contents (Note) \
                /AP << /N 8 0 R >> >>";
    let icon = "<< /Type /XObject /Subtype /Form /BBox [0 0 20 20] /Length 23 >>\n\
                stream\n1 1 0 rg 0 0 20 20 re f\nendstream";
    let names = format!(">> /Names << /AP << /Names [(Note) 8 0 R] >> >> {EXTENSIONS}");
    let catalog = signed_catalog("5 0 R", &names);
    same(
        update(signed, &[(1, &catalog), (3, &annotated), (7, comment), (8, icon)]),
        "annotation-named-appearance",
        &[Change::AnnotationAdded { page: 1 }, Change::FormResources],
    );
}
