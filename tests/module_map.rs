//! The map of the modules in `src/lib.rs`: it names every module of the library exactly once and no
//! other.

/// The modules that `source` declares in files of their own (`mod name;`), sorted.
fn declared(source: &str) -> Vec<&str> {
    let mut names: Vec<&str> = source
        .lines()
        .filter_map(|line| {
            let line = line.trim_start();
            let item = line.strip_prefix("pub(crate) ").unwrap_or(line);
            item.strip_prefix("mod ")?.strip_suffix(';')
        })
        .collect();
    names.sort_unstable();
    names
}

/// The modules that the map in `source` has an entry for, sorted; an entry begins with the name in
/// backticks and a colon.
fn mapped(source: &str) -> Vec<&str> {
    let mut names: Vec<&str> = source
        .lines()
        .filter_map(|line| Some(line.strip_prefix("// - `")?.split_once("`: ")?.0))
        .collect();
    names.sort_unstable();
    names
}

/// The control names two modules that the library has in any case, so the cell cannot pass because
/// it finds none.
#[test]
fn the_map_names_every_module_exactly_once() {
    let lib = include_str!("../src/lib.rs");
    let modules = declared(lib);
    assert!(
        modules.contains(&"boot") && modules.contains(&"audit"),
        "control: the cell finds the modules: {modules:?}"
    );
    assert_eq!(
        mapped(lib),
        modules,
        "left: the map, right: the modules of the library"
    );
}

/// A module without an entry, an entry without a module and a second entry each make a difference,
/// whether the module is visible in the crate or not.
#[test]
fn a_missing_a_foreign_and_a_second_entry_are_seen() {
    let whole = "// - `one`: a.\n// - `two`: b.\npub(crate) mod one;\nmod two;\n";
    assert_eq!(mapped(whole), declared(whole), "control: the whole map");
    for (case, source) in [
        (
            "no entry",
            "// - `one`: a.\npub(crate) mod one;\nmod two;\n",
        ),
        ("no module", "// - `one`: a.\n// - `two`: b.\nmod one;\n"),
        (
            "two entries",
            "// - `one`: a.\n// - `one`: b.\npub(crate) mod one;\n",
        ),
    ] {
        assert_ne!(mapped(source), declared(source), "{case}");
    }
}
