use super::Change;

#[test]
fn the_size_of_a_change_is_that_of_the_name_or_the_path_it_holds() {
    let field = "A".repeat(100);
    assert_eq!(Change::FieldAdded { field }.size(), 100);
    let path = vec!["A".repeat(100), "B".repeat(20)];
    let headers = 2 * size_of::<String>();
    assert_eq!(Change::Unrecognized { path }.size(), headers + 120);
    assert_eq!(Change::AnnotationAdded { page: 1 }.size(), 0);
}
