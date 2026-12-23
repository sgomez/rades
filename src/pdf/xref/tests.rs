use super::{blanks_after, revision_end};

#[test]
fn only_what_is_after_the_startxref_is_read_to_find_where_a_revision_ends() {
    let tail = "\n9\n%%EOF";
    for blanks in ["", "\n", " \r\n"] {
        let bytes = format!("%PDF-1.7\nstartxref{tail}{blanks}");
        let end = bytes.len() - blanks.len();
        let read = tail.len() + blanks.len();
        assert_eq!(revision_end(bytes.as_bytes()), (Some(end), read));
    }
}

#[test]
fn the_blanks_after_a_revision_are_those_up_to_the_next_one() {
    for (blanks, next) in [
        ("", ""),
        ("", "1 0 obj"),
        ("\r\n", ""),
        (" \r\n", "1 0 obj\n"),
    ] {
        let bytes = format!("%%EOF{blanks}{next}");
        assert_eq!(blanks_after(bytes.as_bytes(), 5), blanks.len());
    }
}
