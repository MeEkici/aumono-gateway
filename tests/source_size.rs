//! The size of the sources of the gateway: no `.rs` in `src/` and `tests/` has more than [`LIMIT`]
//! lines. There is no exception.

use std::collections::BTreeMap;
use std::path::Path;

/// A source has at most so many lines.
const LIMIT: usize = 2_000;

/// The sources in `files` (path and lines) above the limit.
fn breaches(files: &BTreeMap<String, usize>) -> Vec<String> {
    files
        .iter()
        .filter(|&(_, &lines)| lines > LIMIT)
        .map(|(name, lines)| format!("{name}: {lines} lines"))
        .collect()
}

/// Collects every `.rs` in `dir` of the crate in `root` and in its subfolders, with its path from
/// `root` on and the number of its lines (`str::lines`).
fn sources(root: &Path, dir: &str, into: &mut BTreeMap<String, usize>) {
    let mut open = vec![root.join(dir)];
    while let Some(folder) = open.pop() {
        for entry in std::fs::read_dir(&folder).expect("a readable directory") {
            let path = entry.expect("a readable entry").path();
            if path.is_dir() {
                open.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let text = std::fs::read_to_string(&path).expect("a readable source");
                let name = path.strip_prefix(root).expect("under the crate");
                into.insert(name.to_string_lossy().into_owned(), text.lines().count());
            }
        }
    }
}

/// No source of the crate is above the limit. There is no target that Cargo would find by itself
/// but the cell would not read.
#[test]
fn no_source_of_the_crate_outgrows_its_limit() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for target in ["benches", "examples", "build.rs"] {
        assert!(
            !root.join(target).exists(),
            "{target}: a target outside the cell"
        );
    }
    let mut files = BTreeMap::new();
    sources(root, "src", &mut files);
    sources(root, "tests", &mut files);
    assert!(
        files.contains_key("src/lib.rs") && files.contains_key("tests/source_size.rs"),
        "the cell reads both directories: {:?}",
        files.keys().collect::<Vec<_>>()
    );
    let found = breaches(&files);
    assert!(found.is_empty(), "{found:#?}");
}

/// 2 000 lines are within the limit, and 2 001 are not.
#[test]
fn the_limit_holds_at_2000_and_breaks_at_2001() {
    let of = |lines| BTreeMap::from([("a.rs".to_owned(), lines)]);
    assert!(breaches(&of(2_000)).is_empty());
    assert_eq!(breaches(&of(2_001)), ["a.rs: 2001 lines"]);
}
