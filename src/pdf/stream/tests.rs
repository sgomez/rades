use super::super::PdfError;
use super::super::object::{Dict, Object};
use super::super::parser::Parser;
use super::undo_predictor;

fn parms(text: &str) -> Dict {
    match Parser::new(text.as_bytes(), 0).object().unwrap() {
        Object::Dict(dict) => dict,
        other => panic!("not a dictionary: {other:?}"),
    }
}

#[test]
fn each_png_row_type_is_undone() {
    for (above, kind, row, expected) in [
        ([10, 20, 30], 0, [1, 2, 3], [1, 2, 3]),
        ([10, 20, 30], 1, [1, 2, 255], [1, 3, 2]),
        ([10, 20, 30], 2, [1, 2, 255], [11, 22, 29]),
        ([10, 20, 30], 3, [1, 2, 3], [6, 15, 25]),
        // The predictor is the byte above, the one on the left and the one in the corner.
        ([10, 10, 5], 4, [1, 2, 3], [11, 13, 13]),
        // On a tie with the corner, the left or the upper byte wins.
        ([5, 6, 0], 4, [254, 0, 0], [3, 3, 0]),
        ([5, 3, 0], 4, [1, 0, 0], [6, 3, 0]),
    ] {
        let data = [&[0][..], &above, &[kind], &row].concat();
        let plain = undo_predictor(data, &parms("<< /Predictor 12 /Columns 3 >>"));
        let expected = [above, expected].concat();
        assert_eq!(plain, Ok(expected), "row type {kind}");
    }
}

#[test]
fn the_first_row_is_predicted_from_zeros() {
    for (kind, expected) in [(1, [4, 8]), (2, [4, 4]), (3, [4, 6]), (4, [4, 8])] {
        let plain = undo_predictor(vec![kind, 4, 4], &parms("<< /Predictor 10 /Columns 2 >>"));
        assert_eq!(plain, Ok(expected.to_vec()), "row type {kind}");
    }
}

#[test]
fn the_left_byte_is_that_of_the_previous_pixel() {
    for (entries, expected) in [
        ("/Columns 4", [1, 2, 3, 4]),
        ("/Columns 2 /Colors 2", [1, 1, 2, 2]),
        ("/Columns 2 /BitsPerComponent 16", [1, 1, 2, 2]),
        ("/Columns 32 /BitsPerComponent 1", [1, 2, 3, 4]),
        // Pixels of 12 bits take two bytes, and the last bits of the row are padding.
        ("/Columns 2 /Colors 3 /BitsPerComponent 4", [1, 1, 2, 0]),
    ] {
        let padded = expected[3] == 0;
        let mut data = vec![1, 1, 1, 1];
        let mut expected = expected.to_vec();
        if padded {
            expected.pop();
        } else {
            data.push(1);
        }
        let plain = undo_predictor(data, &parms(&format!("<< /Predictor 11 {entries} >>")));
        assert_eq!(plain, Ok(expected), "{entries}");
    }
}

#[test]
fn rows_and_parameters_that_make_no_sense_are_errors() {
    let damaged = PdfError::DamagedStream("its png rows");
    let columns = format!("/Columns {}", i64::MAX);
    let colors = format!("/Colors {}", i64::MAX);
    for (data, entries, expected) in [
        (vec![5, 1], "", damaged.clone()),
        (vec![0, 1, 0], "", damaged.clone()),
        (vec![0, 1], "/Columns 2", damaged.clone()),
        (vec![0, 1], "/Columns 0", PdfError::InvalidEntry("/Columns")),
        (vec![0, 1], &columns, PdfError::InvalidEntry("/Columns")),
        (vec![0, 1], "/Colors -1", PdfError::InvalidEntry("/Colors")),
        (vec![0, 1], &colors, PdfError::InvalidEntry("/Colors")),
        (
            vec![0, 1],
            "/BitsPerComponent 3",
            PdfError::InvalidEntry("/BitsPerComponent"),
        ),
    ] {
        let plain = undo_predictor(data, &parms(&format!("<< /Predictor 15 {entries} >>")));
        assert_eq!(plain, Err(expected), "{entries}");
    }
}

#[test]
fn only_the_png_predictors_are_supported() {
    let undo = |predictor: &str| {
        let parms = parms(&format!("<< {predictor} /Columns 1 >>"));
        undo_predictor(vec![2, 7], &parms)
    };
    assert_eq!(undo(""), Ok(vec![2, 7]));
    assert_eq!(undo("/Predictor 1"), Ok(vec![2, 7]));
    let name = "FlateDecode with /Predictor 2".to_owned();
    assert_eq!(undo("/Predictor 2"), Err(PdfError::UnsupportedFilter(name)));
    let invalid = PdfError::InvalidEntry("/Predictor");
    assert_eq!(undo("/Predictor /Up"), Err(invalid));
}
