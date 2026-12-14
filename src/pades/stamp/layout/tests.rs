use super::Layout;

/// The size and the lines of `text` in a box.
fn layout(text: &str, size: Option<f64>, width: f64, height: f64) -> (f64, Vec<String>) {
    let layout = Layout::new(text, size, width, height);
    let lines = layout.lines.into_iter();
    let lines = lines.map(|line| String::from_utf8(line).unwrap());
    (layout.size, lines.collect())
}

fn lines(text: &str, width: f64) -> Vec<String> {
    layout(text, Some(10.0), width, 1000.0).1
}

#[test]
fn lines_wrap_between_words_and_keep_the_breaks_and_spaces_of_the_text() {
    // At 10 points a character is 6 wide.
    assert_eq!(lines("one two three", 60.0), ["one two", "three"]);
    assert_eq!(lines("one two three", 42.0), ["one two", "three"]);
    assert_eq!(lines("one two three", 41.9), ["one", "two", "three"]);
    assert_eq!(lines("one\r\n\ntwo\n\n", 60.0), ["one", "", "two"]);
    assert_eq!(lines("a\rb", 60.0), ["a", "b"]);
    assert_eq!(lines("a\r\r\nb", 60.0), ["a", "", "b"]);
    assert_eq!(lines("  a:  b", 60.0), ["  a:  b"]);
    assert_eq!(lines("  one   two ", 24.0), ["one", "two"]);
    assert_eq!(lines("one      ", 24.0), ["one"]);
}

#[test]
fn a_word_longer_than_a_line_is_broken() {
    assert_eq!(
        lines("a threefour five", 30.0),
        ["a", "three", "four", "five"]
    );
    assert_eq!(lines("abc", 1.0), ["a", "b", "c"]);
}

#[test]
fn a_fitted_text_takes_the_largest_size_from_12_to_5() {
    // One line of 10 characters is 72 wide and 13.8 high at 12 points, and 30 and 5.75 at 5.
    let text = "0123456789";
    let one = |size| (size, vec![text.to_owned()]);
    assert_eq!(layout(text, None, 500.0, 500.0), one(12.0));
    assert_eq!(layout(text, None, 72.0, 13.8), one(12.0));
    assert_eq!(layout(text, None, 71.9, 13.8), one(11.75));
    assert_eq!(layout(text, None, 72.0, 13.7), one(11.75));
    assert_eq!(layout(text, None, 30.0, 5.75), one(5.0));
}

#[test]
fn a_word_is_broken_only_if_no_size_keeps_it_whole() {
    let whole = vec!["0123456789".to_owned()];
    assert_eq!(layout("0123456789", None, 30.0, 500.0), (5.0, whole));
    let broken = vec!["0123".to_owned(), "4567".to_owned(), "89".to_owned()];
    assert_eq!(layout("0123456789", None, 29.9, 500.0), (12.0, broken));
}

#[test]
fn what_does_not_fit_at_5_is_cut_with_no_word_broken() {
    let cut = vec!["one".to_owned(), "two".to_owned()];
    assert_eq!(layout("one two three", None, 15.0, 11.5), (5.0, cut));
    let one = vec!["one".to_owned()];
    assert_eq!(layout("one two", None, 9.0, 1.0), (5.0, one));
}

#[test]
fn a_fixed_size_stays_and_what_does_not_fit_is_cut() {
    for size in [0.5, 4.0, 40.0] {
        assert_eq!(layout("one", Some(size), 200.0, 50.0).0, size);
    }
    let (size, lines) = layout("one two three", Some(40.0), 100.0, 92.0);
    assert_eq!(
        (size, lines),
        (40.0, vec!["one".to_owned(), "two".to_owned()])
    );
}
