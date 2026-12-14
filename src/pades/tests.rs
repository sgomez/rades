use super::Document;

#[test]
fn the_password_of_a_document_shows_in_debug_only_that_there_is_one() {
    let root = env!("CARGO_MANIFEST_DIR");
    let pdf = std::fs::read(format!("{root}/tests/encrypted/aes-256.pdf")).unwrap();
    let document = Document::open_with_password(&pdf, "owner").unwrap();
    assert_eq!(format!("{:?}", document.password), "Some(Password(..))");
}
