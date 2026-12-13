//! Stamps by content, rotation, number of pages and what the PDF already has.

use std::path::Path;

use rades::pades::{CertificationLevel, Document, Options, Place, Stamp};

use crate::make::{Output, sign, time_stamp};

const TEXT: &str = "Firmado digitalmente por ÁNGELA MUÑOZ PRUEBA\nFecha: 21/10/2026 14:00:00 CEST\nMotivo: revisión y aprobación del «acta» nº 3 – 100 €";
const LONG: &str = "Firmado por PERSONA DE PRUEBA con un certificado de la autoridad de pruebas. Verificable en https://sede.example.org/verificacion/documentos?csv=ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ01-2345 con el código seguro de verificación.";

fn place(page: usize, rectangle: [f64; 4]) -> Place {
    Place { page, rectangle }
}

#[allow(clippy::too_many_lines)]
pub fn all(input: &Path, out: &mut Output) {
    let read = |name: &str| std::fs::read(input.join(name)).unwrap();
    let (rgb, gray) = (read("rubric-rgb.jpg"), read("rubric-gray.jpg"));
    let one = vec![place(0, [50.0, 100.0, 270.0, 170.0])];
    let three = vec![
        place(0, [50.0, 100.0, 270.0, 170.0]),
        place(1, [200.0, 300.0, 400.0, 420.0]),
        place(2, [20.0, 450.0, 120.0, 540.0]),
    ];
    let both = |places: &[Place]| Stamp::new(TEXT, places.to_vec()).rubric(rgb.clone());
    let visible = |stamp: Stamp| Options::default().stamp(stamp);

    for rotation in [0, 90, 180, 270] {
        let pdf = read(&format!("plain-{rotation}.pdf"));
        for (what, stamp) in [
            ("text", Stamp::new(TEXT, one.clone())),
            ("rubric", Stamp::new("", one.clone()).rubric(rgb.clone())),
            (
                "tall-rubric",
                Stamp::new("", one.clone()).rubric(gray.clone()),
            ),
            ("both", both(&one)),
            ("pages", both(&three)),
        ] {
            let name = format!("vis-{what}-{rotation}");
            let signed = sign(&pdf, "", visible(stamp)).unwrap();
            out.write(&name, &signed, "", "B");
            if what == "pages" {
                time_stamp(out, &name, &signed, "");
            }
        }
        let preview = both(&one).preview(220.0, 70.0, rotation).unwrap();
        out.write(&format!("preview-{rotation}"), &preview, "", "none");
    }

    let plain = read("plain-0.pdf");
    for (what, stamp) in [
        ("long", Stamp::new(LONG, one.clone())),
        ("short", Stamp::new("Firmado", one.clone())),
        ("fixed-8", Stamp::new(TEXT, one.clone()).font_size(8.0)),
        ("fixed-20", Stamp::new(TEXT, one.clone()).font_size(20.0)),
        (
            "tiny",
            Stamp::new(LONG, vec![place(0, [50.0, 100.0, 110.0, 115.0])]),
        ),
        (
            "narrow",
            Stamp::new(TEXT, vec![place(0, [50.0, 100.0, 90.0, 400.0])]),
        ),
        (
            "decomposed",
            Stamp::new("A\u{301}ngela Mun\u{303}oz 中 Ł", one.clone()),
        ),
        (
            "outside",
            Stamp::new(TEXT, vec![place(0, [350.0, 100.0, 570.0, 170.0])]),
        ),
    ] {
        let warnings = Document::open(&plain)
            .unwrap()
            .stamp_warnings(&stamp)
            .unwrap();
        println!("{what}: {warnings:?}");
        let signed = sign(&plain, "", visible(stamp)).unwrap();
        out.write(&format!("vis-{what}"), &signed, "", "B");
    }

    for (name, pdf) in [
        ("field", read("field.pdf")),
        ("streams", read("streams.pdf")),
    ] {
        let existing = || Options::default().field("Approval");
        let signed = sign(&pdf, "", existing().stamp(both(&[]))).unwrap();
        out.write(&format!("vis-existing-{name}"), &signed, "", "B");
        let copies = [three[0], three[2]];
        let signed = sign(&pdf, "", existing().stamp(both(&copies))).unwrap();
        out.write(&format!("vis-existing-{name}-copies"), &signed, "", "B");
    }

    let over = [place(0, [50.0, 200.0, 270.0, 270.0])];
    let several = [over[0], place(1, [50.0, 200.0, 270.0, 270.0])];
    let pdf = read("field.pdf");
    let earlier = [
        ("signed", Options::default()),
        (
            "certified-2",
            Options::default().certify(CertificationLevel::FormFilling),
        ),
        (
            "certified-3",
            Options::default().certify(CertificationLevel::Annotations),
        ),
    ];
    for (name, options) in earlier {
        for (kind, first) in [
            ("invisible", options.clone()),
            ("visible", options.stamp(both(&three))),
        ] {
            let first = sign(&pdf, "", first).unwrap();
            for (what, options) in [
                ("one", visible(both(&over))),
                ("several", visible(both(&several))),
                ("existing", visible(both(&[])).field("Approval")),
                (
                    "existing-copies",
                    visible(both(&several[..1])).field("Approval"),
                ),
            ] {
                let name = format!("over-{name}-{kind}-{what}");
                match sign(&first, "", options) {
                    Ok(signed) => out.write(&name, &signed, "", "B"),
                    Err(error) => println!("{name}: {error}"),
                }
            }
        }
    }
}
