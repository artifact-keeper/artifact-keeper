//! Shared helper for the tests that read this crate's own source: which part
//! of a file is production code. Test code only.
//!
//! A test-only item can stand anywhere in a file, for example a
//! `#[cfg(test)] use` next to the other imports. Cutting the file at its first
//! `#[cfg(test)]` would then hide all the production code below it, and the
//! test would pass without having read anything. Use [`production_code`].

/// Byte spans of the top-level `#[cfg(test)]` items in `src`.
///
/// An import, an out-of-line `mod name;`, a constant and a type alias end at
/// their `;`. Every other item ends at the next line that is exactly `}` in
/// column 0, which rustfmt guarantees for a top-level item.
pub(crate) fn test_spans(src: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = src[from..].find("\n#[cfg(test)]\n") {
        let start = from + rel + 1;
        let mut item = start;
        for line in src[start..].split_inclusive('\n') {
            if !(line.starts_with("#[") || line.starts_with("//")) {
                break;
            }
            item += line.len();
        }
        let close = if ends_at_semicolon(&src[item..]) {
            ";\n"
        } else {
            "\n}\n"
        };
        let end = src[item..]
            .find(close)
            .map_or(src.len(), |at| item + at + close.len());
        spans.push((start, end));
        // The newline before the next item may be the last byte of this one.
        from = end.saturating_sub(1).max(start + 1);
    }
    spans
}

/// `src` without its top-level `#[cfg(test)]` items.
pub(crate) fn production_code(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut from = 0usize;
    for (start, end) in test_spans(src) {
        out.push_str(&src[from..start]);
        from = end;
    }
    out.push_str(&src[from..]);
    out
}

/// Whether the item `rest` starts with ends at a `;` instead of a `}`.
fn ends_at_semicolon(rest: &str) -> bool {
    let line = rest.lines().next().unwrap_or("");
    let item = match line.strip_prefix("pub") {
        Some(r) if r.starts_with('(') => r.split_once(')').map_or("", |(_, r)| r).trim_start(),
        Some(r) => r.trim_start(),
        None => line,
    };
    ["use ", "const ", "static ", "type "]
        .iter()
        .any(|kind| item.starts_with(kind) && !item.starts_with("const fn "))
        || (item.starts_with("mod ") && item.trim_end().ends_with(';'))
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::production_code;

    #[test]
    fn production_code_keeps_what_follows_a_test_only_import() {
        let src = "use a;\n#[cfg(test)]\nuse b::{\n    c,\n    d,\n};\nfn kept() {\n    x();\n}\n\
                   \n#[cfg(test)]\n#[path = \"t.rs\"]\npub(crate) mod helpers;\nfn also_kept() {}\n\
                   #[cfg(test)]\nconst N: usize = 1;\n#[cfg(test)]\nfn fixture() {\n    y();\n}\n\
                   fn last() {}\n#[cfg(feature = \"x\")]\n#[cfg(test)]\nmod tests {\n    z();\n}\n";
        assert_eq!(
            production_code(src),
            "use a;\nfn kept() {\n    x();\n}\n\nfn also_kept() {}\nfn last() {}\n\
             #[cfg(feature = \"x\")]\n"
        );
    }

    /// The case that hid files from the gates: production functions below a
    /// test-only import. Every file of the crate must keep them.
    #[test]
    fn no_file_loses_production_functions_to_a_test_only_import() {
        let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        let mut imports = 0usize;
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).expect("read src dir") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    dirs.push(path);
                    continue;
                }
                if path.extension().is_none_or(|ext| ext != "rs") {
                    continue;
                }
                let src = std::fs::read_to_string(&path).expect("read source");
                for (start, end) in super::test_spans(&src) {
                    let item = &src[start..end];
                    if item.lines().nth(1).is_some_and(|l| l.contains("use ")) {
                        imports += 1;
                        assert!(
                            !item.contains("\nfn ") && !item.contains("fn "),
                            "{}: {item}",
                            path.display()
                        );
                    }
                }
            }
        }
        assert!(imports > 10, "found only {imports} test-only imports");
    }
}
