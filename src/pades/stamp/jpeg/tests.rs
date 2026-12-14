use super::{Frame, frame};
use crate::pdf::PdfError;

/// A file of segments given whole, between a start and an end of image.
fn file(segments: &[&[u8]]) -> Vec<u8> {
    let mut file = vec![0xff, 0xd8];
    file.extend(segments.concat());
    file.extend([0xff, 0xd9]);
    file
}

const APP0: &[u8] = &[0xff, 0xe0, 0, 4, 1, 2];
const GRAY: &[u8] = &[0xff, 0xc2, 0, 11, 8, 0, 7, 0, 9, 1, 1, 0x11, 0];
const SCAN: &[u8] = &[0xff, 0xda, 0, 2];

#[test]
fn the_frame_is_found_after_other_segments_and_fill_bytes() {
    let expected = Frame {
        width: 9,
        height: 7,
        components: 1,
    };
    assert_eq!(frame(&file(&[APP0, GRAY, SCAN])), Ok(expected));
    assert_eq!(frame(&file(&[APP0, &[0xff, 0xff], GRAY])), Ok(expected));
}

#[test]
fn the_end_of_a_thumbnail_is_not_that_of_the_image() {
    let mut thumbnail = vec![0xff, 0xe1, 0, 0];
    thumbnail.extend(file(&[GRAY, SCAN]));
    thumbnail[3] = u8::try_from(thumbnail.len() - 2).unwrap();
    let mut whole = file(&[&thumbnail, GRAY, SCAN, &[1, 2, 3]]);
    assert!(frame(&whole).is_ok());
    for cut in [2, 3] {
        whole.truncate(whole.len() - cut);
        assert_eq!(
            frame(&whole),
            Err(PdfError::DamagedRubric("it has no end of image"))
        );
    }
}

#[test]
fn a_kind_that_a_pdf_lacks_says_which() {
    for (marker, why) in [
        (0xc3, "is lossless"),
        (0xc5, "is hierarchical"),
        (0xc9, "uses arithmetic coding"),
        (0xcf, "is hierarchical"),
    ] {
        let mut sof = GRAY.to_vec();
        sof[1] = marker;
        assert_eq!(
            frame(&file(&[&sof])),
            Err(PdfError::UnsupportedRubric(why)),
            "{marker:x}"
        );
    }
}

#[test]
fn twelve_bits_and_a_cut_frame_are_refused() {
    let mut deep = GRAY.to_vec();
    deep[4] = 12;
    assert_eq!(
        frame(&file(&[&deep])),
        Err(PdfError::UnsupportedRubric("is not 8 bits"))
    );
    assert_eq!(
        frame(&file(&[&GRAY[..8]])),
        Err(PdfError::DamagedRubric("a segment is cut short"))
    );
}

#[test]
fn bytes_where_a_marker_should_be_are_refused() {
    let mut damaged = file(&[APP0]);
    damaged.splice(2..2, [0x12, 0x34]);
    assert_eq!(
        frame(&damaged),
        Err(PdfError::DamagedRubric(
            "a marker is not where it should be"
        ))
    );
}

#[test]
fn a_single_fill_byte_before_a_marker_is_accepted() {
    let expected = Frame {
        width: 9,
        height: 7,
        components: 1,
    };
    assert_eq!(frame(&file(&[APP0, &[0xff], GRAY, SCAN])), Ok(expected));
}

#[test]
fn markers_with_no_segment_before_the_frame_are_accepted() {
    for marker in [0x00, 0x01, 0xd0, 0xd7, 0xd8] {
        assert!(
            frame(&file(&[APP0, &[0xff, marker], GRAY, SCAN])).is_ok(),
            "{marker:x}"
        );
    }
}

#[test]
fn the_first_frame_header_gives_the_size() {
    let mut second = GRAY.to_vec();
    second[1] = 0xc0;
    second[6] = 20;
    second[8] = 30;
    let expected = Frame {
        width: 9,
        height: 7,
        components: 1,
    };
    assert_eq!(frame(&file(&[GRAY, &second, SCAN])), Ok(expected));
}

#[test]
fn a_frame_header_too_short_for_its_components_is_refused() {
    let mut three = GRAY.to_vec();
    three[9] = 3;
    assert_eq!(
        frame(&file(&[&three, SCAN])),
        Err(PdfError::DamagedRubric("a segment is cut short"))
    );
}
