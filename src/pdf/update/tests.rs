use super::{PdfError, Revision, check_file_size};

#[test]
fn what_does_not_fit_in_the_reserved_space_is_refused_with_both_sizes() {
    let revision = Revision {
        bytes: b"a<0000>b".to_vec(),
        space: 1..7,
    };
    assert_eq!(revision.clone().fill(&[1, 0xab]), Ok(b"a<01ab>b".to_vec()));
    assert_eq!(revision.clone().fill(&[1]), Ok(b"a<0100>b".to_vec()));
    let error = PdfError::NotEnoughSpace {
        needed: 3,
        reserved: 2,
    };
    assert_eq!(revision.fill(&[1, 2, 3]), Err(error.clone()));
    assert_eq!(error.to_string(), "3 bytes do not fit in the 2 reserved");
}

#[test]
fn a_file_may_be_as_long_as_the_widest_offset_of_a_table() {
    assert_eq!(check_file_size(9_999_999_999), Ok(()));
    let error = PdfError::Limit("the size of the file");
    assert_eq!(check_file_size(10_000_000_000), Err(error));
}
