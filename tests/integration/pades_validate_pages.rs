//! What `Document::validate` finds of the pages that change after a certification.

use crate::common;
use crate::pades_revisions::{ROOT, update};
use crate::pades_validate_changes::{golden, judged};

use common::pades::sign;
use common::pdf::{PdfBuilder, one_page};
use rades::pades::{CertificationLevel, Change, Options};
use rades::validation::ChangeRule;

const TEMPLATE: &str = "<< /Type /Template /MediaBox [0 0 200 200] /Resources << >> >>";

fn tree(kids: &str, count: usize) -> String {
    format!("<< /Type /Pages /Kids [{kids}] /Count {count} >>")
}

fn page(more: &str) -> String {
    format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> {more} >>")
}

/// A signature over two pages, 3 and 7, of which the last one shows the content 8.
fn two_pages(options: &Options) -> PdfBuilder {
    let pdf = one_page("/Names << /Templates << /Names [(Annex) 9 0 R] >> >>", &[(9, TEMPLATE)]);
    let pdf = pdf.object(2, &tree("3 0 R 7 0 R", 2)).object(7, &page("/Contents 8 0 R"));
    let pdf = pdf.stream(8, "", b"0 0 100 100 re f").table(ROOT);
    PdfBuilder::after(sign(&pdf.build(), options))
}

#[test]
fn a_page_added_removed_or_altered_is_never_allowed() {
    let levels = [
        CertificationLevel::NoChanges,
        CertificationLevel::FormFilling,
        CertificationLevel::Annotations,
    ];
    let check = |pdf: &[u8], change: Change, rule| {
        assert_eq!(judged(pdf), [("Signature1".to_owned(), vec![(0, change, rule)])]);
    };
    for (p, level) in (1..).zip(levels) {
        let rule = ChangeRule::Certification(level);
        let signed = two_pages(&Options::default().certify(level));
        let three = tree("3 0 R 20 0 R 7 0 R", 3);
        let added = update(signed.clone(), &[(2, &three), (20, &page(""))]).build();
        golden(&format!("certified-{p}-page-added"), &added);
        check(&added, Change::PageAdded { page: 2 }, rule);

        let removed = update(signed.clone(), &[(2, &tree("3 0 R", 1))]).build();
        golden(&format!("certified-{p}-page-removed"), &removed);
        check(&removed, Change::PageRemoved { page: 2 }, rule);

        let altered = signed.clone().stream(8, "", b"0 0 100 200 re f");
        let altered = altered.table(ROOT).build();
        golden(&format!("certified-{p}-page-altered"), &altered);
        check(&altered, Change::PageAltered { page: 2 }, rule);

        let from_template = page("/TemplateInstantiated /Annex");
        let spawned = tree("3 0 R 7 0 R 20 0 R", 3);
        let spawned = update(signed, &[(2, &spawned), (20, &from_template)]).build();
        check(&spawned, Change::PageAdded { page: 3 }, rule);
    }
    let signed = two_pages(&Options::default());
    let removed = update(signed, &[(2, &tree("7 0 R", 1))]).build();
    let revisions = judged(&removed);
    assert_eq!(revisions[0].1[0], (0, Change::PageRemoved { page: 1 }, ChangeRule::General));
}
