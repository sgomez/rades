use super::{Budget, PdfError};

const MIB: usize = 1 << 20;

#[test]
fn exactly_64_mib_may_be_read_and_not_one_byte_more() {
    let budget = Budget::default();
    assert_eq!(budget.spend(64 * MIB), Ok(()));
    let error = PdfError::Limit("the bytes read from objects");
    assert_eq!(budget.spend(1), Err(error));
}

#[test]
fn a_stream_names_the_limit_that_it_would_exceed() {
    let one = PdfError::Limit("the decompressed size of a stream");
    let total = PdfError::Limit("the decompressed size of all streams");
    let budget = Budget::default();
    budget.decompressed(48 * MIB);
    assert_eq!(budget.decompression(), (16 * MIB, one));
    budget.decompressed(1);
    assert_eq!(budget.decompression(), (16 * MIB - 1, total));
}

#[test]
fn tables_count_only_in_an_operation_that_opens_the_file_many_times() {
    let once = Budget::default();
    assert_eq!(once.spend_table(65 * MIB), Ok(()));
    let many = Budget::for_many_openings();
    assert_eq!(many.spend_table(64 * MIB), Ok(()));
    let error = PdfError::Limit("the bytes read from objects");
    assert_eq!(many.spend_table(1), Err(error));
}
