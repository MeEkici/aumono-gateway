//! The saved failures of the property tests: proptest only looks for them under the name of the
//! source that has the `proptest!`. It never reads a file with another name and does not say so.

use std::path::Path;

/// The names in `seeds` that proptest does not read, since their source is missing or has no
/// `proptest!`. `source` returns the text of the source with a name.
fn unread(seeds: &[String], source: impl Fn(&str) -> Option<String>) -> Vec<&str> {
    let carries_properties = |text: String| {
        text.lines()
            .any(|line| line.trim_start().starts_with("proptest! {"))
    };
    seeds
        .iter()
        .map(String::as_str)
        .filter(|name| !source(name).is_some_and(carries_properties))
        .collect()
}

/// Every file in `proptest-regressions/` has the name of a source in `src/` with a
/// `proptest!`.
#[test]
fn every_seed_file_is_read_by_its_source() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut seeds: Vec<String> = std::fs::read_dir(root.join("proptest-regressions"))
        .expect("a readable directory")
        .map(|entry| {
            let path = entry.expect("a readable entry").path();
            path.file_stem()
                .expect("a file name")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    seeds.sort();
    assert!(!seeds.is_empty(), "the cell reads the directory");
    let source = |name: &str| std::fs::read_to_string(root.join(format!("src/{name}.rs"))).ok();
    assert_eq!(unread(&seeds, source), Vec::<&str>::new());
}

/// Neither a source that only names `proptest!` in a comment nor a missing source is
/// enough.
#[test]
fn a_seed_file_without_a_source_or_a_property_test_is_unread() {
    let seeds = ["with", "commented", "missing"].map(String::from);
    let source = |name: &str| match name {
        "with" => Some("mod proptests {\n    proptest! {\n".to_owned()),
        "commented" => Some("// proptest! {\n".to_owned()),
        _ => None,
    };
    assert_eq!(unread(&seeds, source), ["commented", "missing"]);
}
