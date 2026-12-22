//! When `Document::revisions_after_signing` takes two streams for the same.

use crate::common;
use crate::pades_revisions::{CATALOG, TALLER, changed, listed, signed_with, update, with_extra};

use common::deflate::{wrap, zlib};
use common::pdf::PdfBuilder;

/// A stream by its dictionary and its data.
type Written<'a> = (&'a str, &'a [u8]);

/// The paths changed when the `/Extra` of the catalog goes from one stream to another.
fn stream(before: Written<'_>, after: Written<'_>) -> Vec<String> {
    let catalog = CATALOG.replace(">>", "/Extra 7 0 R >>");
    let objects = [(8, "/FlateDecode"), (9, "18")];
    let pdf = signed_with(&objects).stream(7, before.0, before.1);
    let pdf = update(pdf, &[(1, &catalog)]);
    let pdf = update(pdf.stream(7, after.0, after.1), &[]);
    let [(None, first), (None, second)] = &listed(&pdf.build())[..] else {
        panic!("two revisions expected")
    };
    assert_eq!(first[..], ["Extra"]);
    second.clone()
}

#[test]
fn a_stream_compressed_in_another_way_is_no_change() {
    let text = b"BT (Pay 100) Tj ET";
    let stored = wrap(&[&[1, 18, 0, !18, 0xff], &text[..]].concat(), text);
    let flate = ("/Filter /FlateDecode", &zlib(text)[..]);
    let twice = zlib(&zlib(text));
    let png = zlib(&[&[0], &text[..]].concat());
    let referred = "/Filter /FlateDecode /DecodeParms << /Predictor 15 /Columns 9 0 R >>";
    let rows = "<< /Predictor 15 /Columns 18 >>";
    for other in [
        ("", &text[..]),
        ("/Filter [/FlateDecode]", &stored),
        ("/Filter 8 0 R", flate.1),
        ("/Filter [8 0 R /FlateDecode]", &twice),
        (referred, &png),
        (&format!("/Filter /FlateDecode /DecodeParms {rows}"), &png),
    ] {
        assert_eq!(stream(flate, other), [""; 0], "{}", other.0);
        assert_eq!(stream(other, flate), [""; 0], "{}", other.0);
        let changed = stream(other, ("", b"BT (Pay 900) Tj ET"));
        assert_eq!(changed, ["Extra"], "{}", other.0);
    }
    let entry = stream(flate, ("/Filter /FlateDecode /Width 1", flate.1));
    assert_eq!(entry, ["Extra/Width"]);
}

#[test]
fn a_stream_with_an_unsupported_filter_is_compared_by_its_raw_data() {
    let jpeg = ("/Filter /DCTDecode", &b"jpeg"[..]);
    let wrapped = zlib(b"jpeg");
    assert_eq!(stream(jpeg, jpeg), [""; 0]);
    assert_eq!(stream(jpeg, ("/Filter [/FlateDecode /DCTDecode]", &wrapped)), [""; 0]);
    assert_eq!(stream(jpeg, ("/Filter /DCTDecode", b"JPEG")), ["Extra"]);
    assert_eq!(stream(jpeg, ("/Filter /JPXDecode", b"jpeg")), ["Extra"]);
    assert_eq!(stream(jpeg, ("", b"jpeg")), ["Extra"]);
    let parms = ("/Filter /DCTDecode /DecodeParms << /ColorTransform 0 >>", jpeg.1);
    assert_eq!(stream(jpeg, parms), ["Extra/DecodeParms"]);
    let damaged = ("/Filter /FlateDecode", &b"no zlib"[..]);
    assert_eq!(stream(damaged, damaged), [""; 0]);
    assert_eq!(stream(damaged, ("/Filter /FlateDecode", b"none")), ["Extra"]);
}

#[test]
fn what_a_filter_refers_to_is_compared_though_the_stream_is_the_same() {
    let catalog = CATALOG.replace(">>", "/Extra 7 0 R >>");
    let dict = "/Filter [/FlateDecode 8 0 R] /DecodeParms [null << /JBIG2Globals 9 0 R /A 10 0 R >>]";
    let pdf = signed_with(&[(8, "/JBIG2Decode"), (10, "1")])
        .stream(7, dict, &zlib(b"image"))
        .stream(9, "", b"globals");
    let pdf = update(pdf, &[(1, &catalog)]);
    let after = |pdf: PdfBuilder| listed(&update(pdf, &[]).build())[1].1.clone();
    let globals = after(pdf.clone().stream(9, "", b"GLOBALS"));
    assert_eq!(globals, ["Extra/DecodeParms/JBIG2Globals"]);
    let number = after(pdf.clone().object(10, "2"));
    assert_eq!(number, ["Extra/DecodeParms/A"]);
    assert_eq!(after(pdf.object(8, "/DCTDecode")), ["Extra"]);
}

#[test]
fn the_length_of_a_stream_kept_elsewhere_changes_its_data() {
    let catalog = CATALOG.replace(">>", "/Extra 7 0 R >>");
    let data = b"BT ET\nendstream\nendobj\n(more)\nendstream\nendobj\n";
    let pdf = signed_with(&[(8, "5")]).open_stream(7, "/Length 8 0 R", data);
    let pdf = update(pdf, &[(1, &catalog)]);
    let pdf = update(pdf, &[(8, "30")]);
    assert_eq!(listed(&pdf.build())[1].1, ["Extra"]);
}

#[test]
fn a_stream_that_stays_where_it_is_is_not_decompressed() {
    let too_large = zlib(&vec![b' '; 17 << 20]);
    let dict = format!("/Filter /FlateDecode /Length {}", too_large.len());
    let pdf = signed_with(&[]).open_stream(7, &dict, &too_large);
    let pdf = pdf.raw("\nendstream\nendobj\n");
    let pdf = update(pdf, &[(1, &CATALOG.replace(">>", "/Extra 7 0 R >>"))]);
    let paths = listed(&update(pdf, &[(3, TALLER)]).build()).pop().unwrap().1;
    assert_eq!(paths, ["Pages/Kids/0/MediaBox/3"]);
}

#[test]
fn a_dictionary_that_becomes_a_stream_is_a_change() {
    let pdf = with_extra(&[(7, "<< >>")]).stream(7, "", b"data");
    assert_eq!(changed(update(pdf, &[])), ["Extra"]);
}

