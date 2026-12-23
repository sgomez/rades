use super::Step;

#[test]
fn a_key_takes_its_length_more_than_an_index() {
    let index = Step::Index(0).size();
    assert_eq!(Step::Key(b"Kids".to_vec()).size(), index + 4);
}
