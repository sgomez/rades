use super::{PdfError, Revision};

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
