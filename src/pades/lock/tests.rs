use super::{Lock, Locks};

fn naming(names: &[&str]) -> Locks {
    let names = names.iter().map(|name| name.as_bytes().to_vec());
    Locks {
        fields: vec![Lock::Include(names.collect())],
        permission: None,
    }
}

#[test]
fn what_locks_cost_to_check_grows_with_each_name_and_its_length() {
    let none = naming(&[]).size();
    let one = naming(&["Notes"]).size();
    assert_eq!(naming(&["Notes and more"]).size(), one + " and more".len());
    assert_eq!(naming(&["Notes", "Notes"]).size() - one, one - none);
}
