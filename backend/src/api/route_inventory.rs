//! Route and egress classification ratchet (#6823).
//!
//! The download gate and the access checks are applied per route, not at one
//! choke point, so nothing used to fail when a new route started serving
//! artifact bytes. This test keeps a checked-in classification of every
//! surface by which bytes can leave, in `route_inventory.txt` next to this
//! file, and fails on anything unclassified or stale.
//!
//! Four inventories, each enumerated mechanically rather than by reading
//! `.route(` literals:
//!
//! * **Routes.** The production router is built by
//!   [`crate::api::routes::create_router`] with every conditional surface
//!   switched on (plugins, Swagger, demo mode), and its routes are read from
//!   axum's `Debug` rendering of the built router. That rendering lists every
//!   flattened (nested and merged) path with its method router, and the
//!   fallback router with every custom `.fallback(..)`, so computed and
//!   multi-line registrations are seen exactly as axum routes them. axum is
//!   pinned to 0.7 here; if a version bump changes the rendering,
//!   [`enumerate`] panics rather than returning an empty set.
//! * **Dispatch arms.** A wildcard route (`*path`) or a fallback hands the
//!   rest of the path to one handler that branches internally. Each such
//!   route names its handler function(s) in a `dispatch` line, and the arms
//!   are read from those functions' source: every `if` condition and every
//!   `match` arm pattern at the top level of the function body. A new arm is
//!   a new key and must be classified; an edited or removed one leaves a
//!   stale entry.
//! * **gRPC methods**, from the descriptor set `build.rs` compiles for the
//!   gRPC server.
//! * **Storage reads outside the HTTP layer.** Bytes leave the system other
//!   than through a route (replication, backup and export, promotion,
//!   scanners) only after a storage read, so every non-test function outside
//!   `api/` and `storage/` that calls a byte-reading storage method
//!   (`get`, `get_stream`, `get_range`, `get_presigned_url`,
//!   `get_presigned_download_url`, `copy`, `promote`, awaited) is listed. The
//!   match is by method name, so it over-approximates; a call that is not a
//!   storage read is classified `not-a-storage-read`.
//!
//! The file format and the classes are described at the top of
//! `route_inventory.txt`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sqlx::PgPool;

use crate::api::AppState;
use crate::storage::filesystem::FilesystemStorage;
use crate::storage::{StorageBackend, StorageRegistry};

const INVENTORY: &str = include_str!("route_inventory.txt");

const ROUTE_CLASSES: [&str; 6] = [
    "serves-bytes",
    "metadata-leading-to-bytes",
    "metadata-only",
    "write",
    "admin",
    "public-by-design",
];
/// Arms take the route classes plus `guard`: a top-level condition that
/// selects no response kind of its own (a refusal, a repository-type split
/// that leads to the arms below it, a pre-check).
const ARM_EXTRA_CLASSES: [&str; 1] = ["guard"];
const EGRESS_CLASSES: [&str; 5] = [
    "egress-bytes",
    "cross-repo-copy",
    "route-helper",
    "internal-read",
    "not-a-storage-read",
];

// ---------------------------------------------------------------------------
// Routes, from the built router
// ---------------------------------------------------------------------------

/// One registration in the built router: an HTTP method (or `ANY`, `OTHER`
/// for a method router's own fallback, `FALLBACK` for a router fallback) and
/// the matched path as axum stores it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RouteKey {
    pub method: String,
    pub path: String,
}

impl std::fmt::Display for RouteKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.method, self.path)
    }
}

const METHODS: [&str; 9] = [
    "GET", "HEAD", "DELETE", "OPTIONS", "PATCH", "POST", "PUT", "TRACE", "CONNECT",
];

fn tidy_path(raw: &str) -> String {
    raw.replace("__private__axum_nest_tail_param", "__nest_tail")
        .replace("__private__axum_fallback", "__fallback")
}

/// Parse one `PathRouter { routes: {..}, node: Node { paths: {..} } }`
/// rendering into route keys.
fn parse_path_router(
    section: &str,
    is_fallback: bool,
    out: &mut BTreeSet<RouteKey>,
    not_found: &mut BTreeSet<RouteKey>,
) {
    let (routes, node) = section
        .split_once("node: Node { paths: {")
        .expect("axum PathRouter Debug rendering changed: no `node: Node { paths:`");
    let path_re = regex::Regex::new(r#"RouteId\((\d+)\): "((?:[^"\\]|\\.)*)""#).unwrap();
    let paths: BTreeMap<String, String> = path_re
        .captures_iter(node)
        .map(|c| (c[1].to_string(), tidy_path(&c[2])))
        .collect();
    let ep_re = regex::Regex::new(
        r"RouteId\((\d+)\): (?:MethodRouter\(MethodRouter \{ get: (\w+), head: (\w+), delete: (\w+), options: (\w+), patch: (\w+), post: (\w+), put: (\w+), trace: (\w+), connect: (\w+), fallback: (\w+)|(Route)\(Route\))",
    )
    .unwrap();
    let mut seen = 0usize;
    for c in ep_re.captures_iter(routes) {
        seen += 1;
        let path = paths
            .get(&c[1])
            .unwrap_or_else(|| panic!("axum Debug rendering: RouteId({}) has no path", &c[1]))
            .clone();
        let mut push = |method: &str| {
            out.insert(RouteKey {
                method: method.to_string(),
                path: path.clone(),
            });
        };
        if is_fallback {
            push("FALLBACK");
            // A bare `Route` in the fallback router may be axum's own
            // not-found; a custom `.fallback(handler)` renders as a method
            // router. `.fallback_service(svc)` is a bare `Route` too, so
            // [`enumerate`] keeps only the candidates axum's default can be.
            if c.get(12).is_some() {
                not_found.insert(RouteKey {
                    method: "FALLBACK".to_string(),
                    path,
                });
            }
            continue;
        }
        if c.get(12).is_some() {
            push("ANY");
            continue;
        }
        let set: Vec<&str> = (0..9)
            .filter(|i| &c[2 + i] != "None")
            .map(|i| METHODS[i])
            .collect();
        // `any(..)` sets no method and a fallback; `on(MethodFilter::all())`
        // sets them all.
        if set.len() == METHODS.len() || (set.is_empty() && &c[11] != "Default") {
            push("ANY");
            continue;
        }
        for m in set {
            push(m);
        }
        if &c[11] != "Default" {
            push("OTHER");
        }
    }
    assert_eq!(
        seen,
        paths.len(),
        "axum Debug rendering changed: {} endpoints parsed for {} paths",
        seen,
        paths.len()
    );
}

/// Every (method, matched path) the given router answers, read from axum's
/// `Debug` rendering of the built router, and the fallback entries that are
/// axum's own not-found rather than a handler.
pub(crate) fn enumerate<S>(router: &axum::Router<S>) -> (BTreeSet<RouteKey>, BTreeSet<RouteKey>) {
    let dbg = format!("{router:?}");
    let (main, fallback) = dbg
        .split_once(", fallback_router: PathRouter {")
        .expect("axum Router Debug rendering changed: no `fallback_router`");
    let mut out = BTreeSet::new();
    let mut not_found = BTreeSet::new();
    parse_path_router(main, false, &mut out, &mut not_found);
    parse_path_router(fallback, true, &mut out, &mut not_found);
    // `Route`'s `Debug` names no service, so axum's `NotFound` and a
    // `.fallback_service(svc)` render alike. axum's own not-found sits only at
    // the root fallback router's `/` and `/*__fallback`, and only while the
    // router's `default_fallback` is true: a nested router's fallback is
    // merged in only when it is custom, and setting any fallback clears the
    // flag.
    let default_fallback = match dbg.rsplit_once(", default_fallback: ") {
        Some((_, t)) if t.starts_with("true") => true,
        Some((_, t)) if t.starts_with("false") => false,
        _ => panic!("axum Router Debug rendering changed: no `default_fallback`"),
    };
    not_found.retain(|r| default_fallback && (r.path == "/" || r.path == "/*__fallback"));
    (out, not_found)
}

/// The production router with every conditionally mounted surface on.
pub(crate) fn full_router() -> axum::Router {
    let pool = PgPool::connect_lazy("postgres://fake:fake@127.0.0.1:1/fake")
        .expect("connect_lazy does not connect");
    let storage: Arc<dyn StorageBackend> =
        Arc::new(FilesystemStorage::new("/tmp/ak-route-inventory-test"));
    let registry = Arc::new(StorageRegistry::new(
        std::collections::HashMap::new(),
        "filesystem".to_string(),
    ));
    let mut config = crate::config::Config::test_config();
    config.plugins_enabled = true;
    config.swagger_enabled = true;
    config.demo_mode = true;
    crate::api::routes::create_router(Arc::new(AppState::new(config, pool, storage, registry)))
}

// ---------------------------------------------------------------------------
// Rust source scanning (dispatch arms, storage reads)
// ---------------------------------------------------------------------------

fn src_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// Blank comments and the contents of string and char literals, keeping
/// every byte offset and newline, so braces and keywords can be found by
/// position and the original text cut out at the same offsets.
fn mask(src: &str) -> Vec<u8> {
    let s = src.as_bytes();
    let mut out = s.to_vec();
    let n = s.len();
    let blank = |out: &mut Vec<u8>, a: usize, b: usize| {
        for c in &mut out[a..b.min(n)] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
    };
    let ident = |i: usize| i > 0 && (s[i - 1].is_ascii_alphanumeric() || s[i - 1] == b'_');
    let mut i = 0;
    while i < n {
        if s[i..].starts_with(b"//") {
            let j = s[i..].iter().position(|&c| c == b'\n').map_or(n, |p| i + p);
            blank(&mut out, i, j);
            i = j;
            continue;
        }
        if s[i..].starts_with(b"/*") {
            let (mut depth, mut j) = (1, i + 2);
            while j < n && depth > 0 {
                if s[j..].starts_with(b"/*") {
                    depth += 1;
                    j += 2;
                } else if s[j..].starts_with(b"*/") {
                    depth -= 1;
                    j += 2;
                } else {
                    j += 1;
                }
            }
            blank(&mut out, i, j);
            i = j;
            continue;
        }
        // Raw strings: r"..", r#".."#, br#".."#.
        if !ident(i) && (s[i] == b'r' || s[i..].starts_with(b"br")) {
            let mut j = i + if s[i] == b'b' { 2 } else { 1 };
            let mut hashes = 0;
            while j < n && s[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && s[j] == b'"' {
                let start = j + 1;
                let mut close = vec![b'"'];
                close.extend(std::iter::repeat_n(b'#', hashes));
                let end = (start..n)
                    .find(|&k| s[k..].starts_with(&close))
                    .unwrap_or(n);
                blank(&mut out, start, end);
                i = end + close.len();
                continue;
            }
        }
        if s[i] == b'"' {
            let start = i + 1;
            let mut j = start;
            while j < n && s[j] != b'"' {
                j += if s[j] == b'\\' { 2 } else { 1 };
            }
            blank(&mut out, start, j);
            i = j + 1;
            continue;
        }
        if s[i] == b'\'' {
            if s[i..].starts_with(b"'\\") {
                let end = (i + 2..n).find(|&k| s[k] == b'\'').unwrap_or(n);
                blank(&mut out, i + 1, end);
                i = end + 1;
                continue;
            }
            // `'x'` (with a multi-byte x) is a char; `'a` is a lifetime.
            let ch_len = src[i + 1..].chars().next().map_or(1, char::len_utf8);
            if i + 1 + ch_len < n && s[i + 1 + ch_len] == b'\'' {
                blank(&mut out, i + 1, i + 1 + ch_len);
                i += 2 + ch_len;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn match_brace(m: &[u8], open: usize) -> usize {
    let mut depth = 0i32;
    for (j, &c) in m.iter().enumerate().skip(open) {
        match c {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return j;
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced braces from offset {open}");
}

/// Blank every item annotated `#[cfg(test)]`.
fn strip_tests(m: &mut [u8]) {
    let pat = b"#[cfg(test)]";
    let mut i = 0;
    while let Some(p) = m[i..].windows(pat.len()).position(|w| w == pat) {
        let start = i + p;
        let mut k = start + pat.len();
        while k < m.len() && m[k] != b';' && m[k] != b'{' {
            k += 1;
        }
        let end = if k < m.len() && m[k] == b'{' {
            match_brace(m, k) + 1
        } else {
            (k + 1).min(m.len())
        };
        for c in &mut m[start..end] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
        i = end;
    }
}

/// Production source of one file: (raw text, masked bytes with tests blanked).
fn load_source(rel: &str) -> (String, Vec<u8>) {
    let raw = std::fs::read_to_string(src_root().join(rel))
        .unwrap_or_else(|e| panic!("cannot read backend/src/{rel}: {e}"));
    let mut m = mask(&raw);
    strip_tests(&mut m);
    (raw, m)
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// The body (offsets of `{` and `}`) of the first non-test `fn <name>` with
/// a body in the masked source.
fn fn_body(m: &[u8], name: &str) -> Option<(usize, usize)> {
    let text = std::str::from_utf8(m).expect("masked source is UTF-8");
    let re = regex::Regex::new(&format!(r"\bfn\s+{}\b", regex::escape(name))).unwrap();
    for hit in re.find_iter(text) {
        let mut j = hit.end();
        // Skip generics and the parameter list, then find `{` or `;`.
        let mut paren = 0i32;
        let mut seen_params = false;
        while j < m.len() {
            match m[j] {
                b'(' => {
                    paren += 1;
                    seen_params = true;
                }
                b')' => paren -= 1,
                b'{' if paren == 0 && seen_params => return Some((j, match_brace(m, j))),
                b';' if paren == 0 => break,
                _ => {}
            }
            j += 1;
        }
    }
    None
}

/// Collapse whitespace and drop what a rustfmt reflow adds or removes:
/// spaces next to `(`, `)`, `[`, `]` and `.`, and a trailing comma before a
/// closing bracket or brace. The spaces inside `{ }` are kept (rustfmt writes
/// `K::A { x }` on one line), so only the comma goes: `K::A { x, }` and
/// `K::A { x }` give the same key.
fn norm(t: &str) -> String {
    let collapsed = t.split_whitespace().collect::<Vec<_>>().join(" ");
    let chars: Vec<char> = collapsed.chars().collect();
    let mut out = String::with_capacity(collapsed.len());
    for (i, &c) in chars.iter().enumerate() {
        if c == ' ' {
            let prev = out.chars().last();
            let next = chars.get(i + 1).copied();
            if matches!(prev, Some('(' | '[' | '.')) || matches!(next, Some(')' | ']' | '.')) {
                continue;
            }
        }
        if matches!(c, ')' | ']') && out.ends_with(',') {
            out.pop();
        }
        if c == '}' && out.ends_with(", ") {
            out.truncate(out.len() - 2);
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// The patterns of the arms of the `match` block `m[open..=close]`.
fn match_arms(raw: &str, m: &[u8], open: usize, close: usize) -> Vec<String> {
    let mut pats = Vec::new();
    let mut i = open + 1;
    loop {
        while i < close && (m[i].is_ascii_whitespace() || m[i] == b',') {
            i += 1;
        }
        if i >= close {
            break;
        }
        let mut j = i;
        let mut depth = 0i32;
        while j < close && !(depth == 0 && m[j..].starts_with(b"=>")) {
            match m[j] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                _ => {}
            }
            j += 1;
        }
        if j >= close {
            break;
        }
        pats.push(norm(&raw[i..j]));
        let mut k = j + 2;
        while k < close && m[k].is_ascii_whitespace() {
            k += 1;
        }
        if m[k] == b'{' {
            k = match_brace(m, k) + 1;
        } else {
            let mut depth = 0i32;
            while k < close && !(depth == 0 && m[k] == b',') {
                match m[k] {
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' | b'}' => depth -= 1,
                    _ => {}
                }
                k += 1;
            }
        }
        i = k;
    }
    pats
}

/// The dispatch arms of a function: every `if` condition and every `match`
/// arm (as `match <scrutinee> => <pattern>`) at the top level of its body,
/// in source order. A key that repeats is numbered (`<key> #2`, ...) so each
/// branch is classified on its own.
pub(crate) fn dispatch_arms(rel: &str, func: &str) -> Vec<String> {
    let raw = std::fs::read_to_string(src_root().join(rel))
        .unwrap_or_else(|e| panic!("cannot read backend/src/{rel}: {e}"));
    arms_of(&raw, func).unwrap_or_else(|| panic!("no fn `{func}` with a body in backend/src/{rel}"))
}

/// Number repeated keys in order: the first keeps its text, the n-th gets
/// ` #n` appended.
fn number_repeats(keys: Vec<String>) -> Vec<String> {
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    keys.into_iter()
        .map(|k| {
            let n = seen.entry(k.clone()).or_insert(0);
            *n += 1;
            if *n == 1 {
                k
            } else {
                format!("{k} #{n}")
            }
        })
        .collect()
}

/// [`dispatch_arms`] on source text.
fn arms_of(raw: &str, func: &str) -> Option<Vec<String>> {
    let mut m = mask(raw);
    strip_tests(&mut m);
    let (open, close) = fn_body(&m, func)?;
    let mut keys = Vec::new();
    let mut depth = 0i32;
    // Parentheses and brackets at the top level: an `if` inside them (a
    // closure argument, a `matches!(k, K::A if f)` guard) is not a branch of
    // this function.
    let mut paren = 0i32;
    let mut i = open;
    while i <= close {
        let c = m[i];
        match c {
            b'{' => depth += 1,
            b'}' => depth -= 1,
            b'(' | b'[' if depth == 1 => paren += 1,
            b')' | b']' if depth == 1 => paren -= 1,
            _ if depth == 1 && paren == 0 && c.is_ascii_alphabetic() && !is_ident(m[i - 1]) => {
                let kw = if m[i..].starts_with(b"if") && !is_ident(m[i + 2]) {
                    Some("if")
                } else if m[i..].starts_with(b"match") && !is_ident(m[i + 5]) {
                    Some("match")
                } else {
                    None
                };
                if let Some(kw) = kw {
                    let mut j = i + kw.len();
                    let mut inner = 0i32;
                    while j < close && !(inner == 0 && m[j] == b'{') {
                        match m[j] {
                            b'(' | b'[' => inner += 1,
                            b')' | b']' => inner -= 1,
                            b';' if inner == 0 => break,
                            _ => {}
                        }
                        j += 1;
                    }
                    if j >= close || m[j] != b'{' {
                        // No block follows: not a branch (or not one we can read).
                        i += kw.len();
                        continue;
                    }
                    let head = norm(&raw[i + kw.len()..j]);
                    if kw == "if" {
                        keys.push(format!("if {head}"));
                        i = j;
                        continue;
                    }
                    let end = match_brace(&m, j);
                    for pat in match_arms(raw, &m, j, end) {
                        keys.push(format!("match {head} => {pat}"));
                    }
                    i = end + 1;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    Some(number_repeats(keys))
}

/// Whether a file under `src/` is test-only by its name.
fn test_only_name(name: &str) -> bool {
    let re = regex::Regex::new(r"(^|_)tests?(_|\.rs$)|^testing|^testdata$").unwrap();
    re.is_match(name)
}

fn walk_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for p in entries {
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if test_only_name(&name) {
            continue;
        }
        if p.is_dir() {
            walk_rs(&p, out);
        } else if name.ends_with(".rs") {
            out.push(p);
        }
    }
}

/// Files under `api/` scanned for storage reads anyway, because they move
/// bytes outside the response to the request (the generic promotion copy).
const EGRESS_SCANNED_API_FILES: [&str; 1] = ["api/handlers/promotion.rs"];

/// Every `<file>::<fn>` outside `api/` and `storage/` (plus
/// [`EGRESS_SCANNED_API_FILES`]) whose production code awaits a byte-reading
/// storage method, with the methods it calls. The n-th function of the same
/// name in one file is `<file>::<fn>#n`.
pub(crate) fn storage_read_sites() -> BTreeMap<String, BTreeSet<String>> {
    let root = src_root();
    let mut files = Vec::new();
    walk_rs(&root, &mut files);
    let call = regex::Regex::new(
        r"\.(get|get_stream|get_range|get_presigned_url|get_presigned_download_url|copy|promote)\s*\(",
    )
    .unwrap();
    let await_re = regex::Regex::new(r"^\s*\.await\b").unwrap();
    let fn_re = regex::Regex::new(r"\bfn\s+(\w+)").unwrap();
    let mut sites: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for path in files {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if (rel.starts_with("api/") && !EGRESS_SCANNED_API_FILES.contains(&rel.as_str()))
            || rel.starts_with("storage/")
            || rel.starts_with("grpc/generated")
        {
            continue;
        }
        let (_, m) = load_source(&rel);
        let text = String::from_utf8(m).expect("masked source is UTF-8");
        for c in call.captures_iter(&text) {
            let whole = c.get(0).unwrap();
            let bytes = text.as_bytes();
            let mut i = whole.end();
            let mut depth = 1;
            while depth > 0 && i < bytes.len() {
                match bytes[i] {
                    b'(' => depth += 1,
                    b')' => depth -= 1,
                    _ => {}
                }
                i += 1;
            }
            if !await_re.is_match(&text[i..]) {
                continue;
            }
            let defs: Vec<String> = fn_re
                .captures_iter(&text[..whole.start()])
                .map(|f| f[1].to_string())
                .collect();
            let func = match defs.last() {
                None => "<top>".to_string(),
                Some(name) => {
                    let nth = defs.iter().filter(|d| *d == name).count();
                    if nth == 1 {
                        name.clone()
                    } else {
                        format!("{name}#{nth}")
                    }
                }
            };
            sites
                .entry(format!("{rel}::{func}"))
                .or_default()
                .insert(c[1].to_string());
        }
    }
    sites
}

/// `/<package>.<Service>/<Method>` for every RPC the gRPC server serves.
pub(crate) fn grpc_methods() -> BTreeSet<String> {
    use prost::Message;
    let set = prost_types::FileDescriptorSet::decode(
        &include_bytes!(concat!(env!("OUT_DIR"), "/sbom_descriptor.bin"))[..],
    )
    .expect("gRPC descriptor set decodes");
    let mut out = BTreeSet::new();
    // main.rs also mounts the reflection service when GRPC_REFLECTION_ENABLED
    // is set; it is not in this descriptor set.
    out.insert("/grpc.reflection.v1.ServerReflection/ServerReflectionInfo".to_string());
    for file in &set.file {
        let pkg = file.package();
        for svc in &file.service {
            for m in &svc.method {
                out.insert(format!("/{pkg}.{}/{}", svc.name(), m.name()));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// The classification file
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub(crate) struct Inventory {
    /// route -> (class, probe, line)
    pub routes: BTreeMap<RouteKey, (String, Option<String>, usize)>,
    /// route -> handler functions `<file>::<fn>` (empty: axum's own fallback)
    pub dispatch: BTreeMap<RouteKey, (Vec<String>, usize)>,
    /// (`<file>::<fn>`, arm key) -> (class, probe, line)
    pub arms: BTreeMap<(String, String), (String, Option<String>, usize)>,
    /// `<file>::<fn>` -> (class, line)
    pub egress: BTreeMap<String, (String, usize)>,
    /// gRPC method -> (class, line)
    pub grpc: BTreeMap<String, (String, usize)>,
}

fn take_field(fields: &mut Vec<&str>, name: &str) -> Option<String> {
    let pos = fields.iter().position(|f| f.starts_with(name))?;
    Some(fields.remove(pos)[name.len()..].to_string())
}

fn take_probe(fields: &mut Vec<&str>) -> Option<String> {
    take_field(fields, "probe=")
}

/// Tags a route or arm may carry on top of its class.
const TAGS: [&str; 1] = ["cross-repo-copy"];

pub(crate) fn parse_inventory(text: &str) -> Result<Inventory, Vec<String>> {
    let mut inv = Inventory::default();
    let mut errors = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let n = idx + 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // An arm key is the text between the first and the last backtick.
        let (head, key) = match (line.find('`'), line.rfind('`')) {
            (Some(a), Some(b)) if b > a => (&line[..a], Some(line[a + 1..b].to_string())),
            _ => (line, None),
        };
        let mut f: Vec<&str> = head.split_whitespace().collect();
        let probe = take_probe(&mut f);
        if let Some(tag) = take_field(&mut f, "tag=") {
            if !TAGS.contains(&tag.as_str()) || !matches!(f.first(), Some(&"route" | &"arm")) {
                errors.push(format!(
                    "route_inventory.txt:{n}: unknown or misplaced tag `{tag}`"
                ));
            }
        }
        let dup = |what: &str| format!("route_inventory.txt:{n}: duplicate {what}");
        match (f.as_slice(), key) {
            (["route", method, path, class], None) => {
                let k = RouteKey {
                    method: method.to_string(),
                    path: path.to_string(),
                };
                if inv
                    .routes
                    .insert(k.clone(), (class.to_string(), probe, n))
                    .is_some()
                {
                    errors.push(dup(&format!("route {k}")));
                }
            }
            (["dispatch", method, path, funcs @ ..], None) if !funcs.is_empty() => {
                let k = RouteKey {
                    method: method.to_string(),
                    path: path.to_string(),
                };
                let funcs = if funcs == ["-"] {
                    Vec::new()
                } else {
                    funcs.iter().map(|s| s.to_string()).collect()
                };
                if inv.dispatch.insert(k.clone(), (funcs, n)).is_some() {
                    errors.push(dup(&format!("dispatch {k}")));
                }
            }
            (["arm", func, class], Some(key)) => {
                if inv
                    .arms
                    .insert(
                        (func.to_string(), key.clone()),
                        (class.to_string(), probe, n),
                    )
                    .is_some()
                {
                    errors.push(dup(&format!("arm {func} `{key}`")));
                }
            }
            (["egress", site, class], None) if probe.is_none() => {
                if inv
                    .egress
                    .insert(site.to_string(), (class.to_string(), n))
                    .is_some()
                {
                    errors.push(dup(&format!("egress {site}")));
                }
            }
            (["grpc", method, class], None) if probe.is_none() => {
                if inv
                    .grpc
                    .insert(method.to_string(), (class.to_string(), n))
                    .is_some()
                {
                    errors.push(dup(&format!("grpc {method}")));
                }
            }
            _ => errors.push(format!("route_inventory.txt:{n}: cannot parse `{line}`")),
        }
    }
    if errors.is_empty() {
        Ok(inv)
    } else {
        Err(errors)
    }
}

/// How well a route pattern matches a concrete path, segment by segment
/// (3 static, 2 parameter after a static prefix, 1 parameter, 0 wildcard),
/// or `None`. Comparing the vectors
/// orders candidates the way axum's router prefers them.
fn match_score(pattern: &str, path: &str) -> Option<Vec<u8>> {
    let path = path.split('?').next().unwrap_or(path);
    let pat: Vec<&str> = pattern.split('/').collect();
    let got: Vec<&str> = path.split('/').collect();
    let mut score = Vec::new();
    for (i, p) in pat.iter().enumerate() {
        if p.starts_with('*') {
            let rest = &got[i.min(got.len())..];
            return (!rest.is_empty() && rest.iter().any(|s| !s.is_empty())).then(|| {
                score.push(0);
                score
            });
        }
        let g = got.get(i)?;
        // A parameter may follow a static prefix in its segment (`@:scope`).
        if let Some((prefix, _)) = p.split_once(':') {
            if g.len() <= prefix.len() || !g.starts_with(prefix) {
                return None;
            }
            score.push(if prefix.is_empty() { 1 } else { 2 });
        } else if p == g {
            score.push(3);
        } else {
            return None;
        }
    }
    (pat.len() == got.len()).then_some(score)
}

/// The route path axum would pick for `probe`, among `paths`.
fn best_match<'a>(paths: impl Iterator<Item = &'a str>, probe: &str) -> Option<&'a str> {
    paths
        .filter_map(|p| match_score(p, probe).map(|s| (s, p)))
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, p)| p)
}

// ---------------------------------------------------------------------------
// The check
// ---------------------------------------------------------------------------

pub(crate) struct Surfaces {
    pub routes: BTreeSet<RouteKey>,
    /// Fallback entries that are axum's own not-found, not a handler.
    pub not_found: BTreeSet<RouteKey>,
    pub grpc: BTreeSet<String>,
    pub egress: BTreeMap<String, BTreeSet<String>>,
}

fn needs_dispatch(r: &RouteKey) -> bool {
    r.method == "FALLBACK" || r.path.contains('*')
}

/// How much a class exposes, for the rule that a route is at least as
/// sensitive as the arms it dispatches to.
fn rank(class: &str) -> u8 {
    match class {
        "serves-bytes" => 2,
        "metadata-leading-to-bytes" => 1,
        _ => 0,
    }
}

/// The valid classes of each kind of line, for the failure message.
const CLASS_HELP: &str = "valid classes: route and grpc: serves-bytes, \
    metadata-leading-to-bytes, metadata-only, write, admin, public-by-design; \
    arm: the route classes and guard; egress: egress-bytes, cross-repo-copy, \
    route-helper, internal-read, not-a-storage-read (see the header of \
    route_inventory.txt)";

/// Every problem with `inv` as a classification of `s`, as lines naming the
/// unclassified or stale item. Empty when the inventory is complete.
pub(crate) fn check(inv: &Inventory, s: &Surfaces) -> Vec<String> {
    let mut problems = Vec::new();
    let paths: BTreeSet<&str> = s
        .routes
        .iter()
        .filter(|r| r.method != "FALLBACK")
        .map(|r| r.path.as_str())
        .collect();
    let fallbacks: BTreeSet<&str> = s
        .routes
        .iter()
        .filter(|r| r.method == "FALLBACK")
        .map(|r| r.path.as_str())
        .collect();
    // The route a probe reaches: a matching path, else a matching fallback.
    let reach = |probe: &str| {
        best_match(paths.iter().copied(), probe)
            .or_else(|| best_match(fallbacks.iter().copied(), probe))
    };

    // Routes.
    for r in &s.routes {
        match inv.routes.get(r) {
            None => problems.push(format!(
                "unclassified route: {r}\n    add: route {} {} <class>",
                r.method, r.path
            )),
            Some((class, probe, n)) => {
                if !ROUTE_CLASSES.contains(&class.as_str()) {
                    problems.push(format!("route_inventory.txt:{n}: unknown class `{class}`"));
                }
                // A fallback whose own path is also a routed path can only be
                // reached through that path's handler, so it cannot be probed.
                let shadowed = r.method == "FALLBACK" && paths.contains(r.path.as_str());
                if class == "serves-bytes" && !shadowed {
                    match probe {
                        None => problems.push(format!(
                            "route_inventory.txt:{n}: serves-bytes route {r} has no probe=<uri>"
                        )),
                        Some(p) => {
                            let got = reach(p);
                            if got != Some(r.path.as_str()) {
                                problems.push(format!(
                                    "route_inventory.txt:{n}: probe {p} reaches {} instead of {}",
                                    got.unwrap_or("no route"),
                                    r.path
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    for (r, (_, _, n)) in &inv.routes {
        if !s.routes.contains(r) {
            problems.push(format!(
                "route_inventory.txt:{n}: stale route entry: {r} is not in the router"
            ));
        }
    }

    // Dispatch arms.
    let mut dispatched: BTreeMap<&str, Vec<&RouteKey>> = BTreeMap::new();
    for r in s.routes.iter().filter(|r| needs_dispatch(r)) {
        if !inv.dispatch.contains_key(r) {
            problems.push(format!(
                "wildcard or fallback route without a dispatch entry: {r}\n    add: dispatch {} {} <file>::<fn> (the handler(s) it calls; `-` only for axum's own not-found)",
                r.method, r.path
            ));
        }
    }
    // A dispatch entry is required on wildcard and fallback routes and
    // allowed on any other route whose handler branches on a path parameter.
    for (r, (funcs, n)) in &inv.dispatch {
        if !s.routes.contains(r) {
            problems.push(format!(
                "route_inventory.txt:{n}: stale dispatch entry: {r} is not in the router"
            ));
            continue;
        }
        if funcs.is_empty() && !s.not_found.contains(r) {
            problems.push(format!(
                "route_inventory.txt:{n}: `dispatch {r} -` but {r} has a handler; `-` is only for axum's own not-found"
            ));
        }
        for f in funcs {
            dispatched.entry(f.as_str()).or_default().push(r);
        }
    }
    let mut live_arms = BTreeSet::new();
    for (func, routes) in &dispatched {
        // Code outside this crate (a library's handler) has no arms here.
        if func.starts_with("external:") {
            continue;
        }
        let Some((file, name)) = func.rsplit_once("::") else {
            problems.push(format!("dispatch handler `{func}` is not <file>::<fn>"));
            continue;
        };
        let serving = routes
            .iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let route_paths: BTreeSet<&str> = routes.iter().map(|r| r.path.as_str()).collect();
        let mut unclassified = Vec::new();
        let mut top = 0u8;
        for key in dispatch_arms(file, name) {
            let id = (func.to_string(), key.clone());
            match inv.arms.get(&id) {
                None => unclassified.push(key.clone()),
                Some((class, probe, n)) => {
                    top = top.max(rank(class));
                    if !ROUTE_CLASSES.contains(&class.as_str())
                        && !ARM_EXTRA_CLASSES.contains(&class.as_str())
                    {
                        problems.push(format!(
                            "route_inventory.txt:{n}: unknown arm class `{class}`"
                        ));
                    }
                    if class == "serves-bytes" {
                        match probe {
                            None => problems.push(format!(
                                "route_inventory.txt:{n}: serves-bytes arm has no probe=<uri>"
                            )),
                            Some(p) => {
                                let got = reach(p);
                                if !got.is_some_and(|g| route_paths.contains(g)) {
                                    problems.push(format!(
                                        "route_inventory.txt:{n}: probe {p} reaches {} instead of a route dispatching to {func}",
                                        got.unwrap_or("no route")
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            live_arms.insert(id);
        }
        // An edited condition shows up as one stale and one new key in the
        // same function: pair them, in order, so the fix is one line. The
        // pairing is a guess by source order: when two arms share condition
        // text (`<key>` and `<key> #2`) and the first is edited, the second
        // takes over the unnumbered key and its class, so the message asks
        // for the class to be checked rather than stating it.
        let mut stale: Vec<(&String, &String, usize)> = inv
            .arms
            .iter()
            .filter(|((f, k), _)| f == func && !live_arms.contains(&(f.clone(), k.clone())))
            .map(|((_, k), (class, _, n))| (k, class, *n))
            .collect();
        stale.sort_by_key(|(_, _, n)| *n);
        let paired = unclassified.len().min(stale.len());
        for (key, (old_key, class, n)) in unclassified.iter().zip(&stale) {
            problems.push(format!(
                "probably edited arm in {func} (serving {serving}): `{old_key}` may now be `{key}` (paired by source order; numbered repeats can shift)\n    if so, re-add with class {class} from route_inventory.txt:{n}, after checking the class still fits: arm {func} {class} `{key}`"
            ));
        }
        for key in &unclassified[paired..] {
            problems.push(format!(
                "unclassified dispatch arm in {func} (serving {serving}):\n    add: arm {func} <class> `{key}`"
            ));
        }
        for (old_key, _, n) in &stale[paired..] {
            problems.push(format!(
                "route_inventory.txt:{n}: stale arm entry: {func} has no top-level branch `{old_key}`"
            ));
        }
        // The route is at least as sensitive as its most sensitive arm.
        for r in routes {
            if let Some((class, _, n)) = inv.routes.get(*r) {
                if rank(class) < top {
                    problems.push(format!(
                        "route_inventory.txt:{n}: {r} is {class}, but {func} has a more sensitive arm; classify the route at least as the arm"
                    ));
                }
            }
        }
    }
    for ((func, key), (_, _, n)) in &inv.arms {
        if !dispatched.contains_key(func.as_str()) {
            problems.push(format!(
                "route_inventory.txt:{n}: stale arm entry: {func} `{key}` belongs to no dispatch line"
            ));
        }
    }

    // gRPC.
    for m in &s.grpc {
        match inv.grpc.get(m) {
            None => problems.push(format!(
                "unclassified gRPC method: {m}\n    add: grpc {m} <class>"
            )),
            Some((class, n)) if !ROUTE_CLASSES.contains(&class.as_str()) => {
                problems.push(format!("route_inventory.txt:{n}: unknown class `{class}`"))
            }
            _ => {}
        }
    }
    for (m, (_, n)) in &inv.grpc {
        if !s.grpc.contains(m) {
            problems.push(format!("route_inventory.txt:{n}: stale gRPC entry: {m}"));
        }
    }

    // Storage reads outside the HTTP layer.
    for (site, calls) in &s.egress {
        match inv.egress.get(site) {
            None => problems.push(format!(
                "unclassified storage read outside the HTTP layer: {site} (calls {})\n    add: egress {site} <class>",
                calls.iter().cloned().collect::<Vec<_>>().join(", ")
            )),
            Some((class, n)) if !EGRESS_CLASSES.contains(&class.as_str()) => {
                problems.push(format!("route_inventory.txt:{n}: unknown egress class `{class}`"))
            }
            _ => {}
        }
    }
    for (site, (_, n)) in &inv.egress {
        if !s.egress.contains_key(site) {
            problems.push(format!(
                "route_inventory.txt:{n}: stale egress entry: {site} no longer reads storage"
            ));
        }
    }
    problems
}

fn live_surfaces() -> Surfaces {
    let (routes, not_found) = enumerate(&full_router());
    Surfaces {
        routes,
        not_found,
        grpc: grpc_methods(),
        egress: storage_read_sites(),
    }
}

#[tokio::test]
async fn every_route_arm_and_egress_path_is_classified() {
    let surfaces = live_surfaces();
    assert!(
        surfaces.routes.len() > 500
            && surfaces.routes.contains(&RouteKey {
                method: "GET".into(),
                path: "/health".into(),
            }),
        "route enumeration found only {} routes; has axum's Debug rendering changed?",
        surfaces.routes.len()
    );
    let inv = parse_inventory(INVENTORY).unwrap_or_else(|e| panic!("{}", e.join("\n")));
    if let Ok(dir) = std::env::var("ROUTE_INVENTORY_DUMP") {
        dump(&surfaces, &inv, Path::new(&dir));
    }
    let problems = check(&inv, &surfaces);
    assert!(
        problems.is_empty(),
        "{} problem(s) with backend/src/api/route_inventory.txt (#6823). Every route, \
         dispatch arm, gRPC method and storage read outside the HTTP layer needs a \
         classification there, and every entry must still exist.\n{CLASS_HELP}\n\n{}\n",
        problems.len(),
        problems.join("\n")
    );
}

/// Write the raw surfaces for bootstrapping or reviewing the inventory.
fn dump(s: &Surfaces, inv: &Inventory, dir: &Path) {
    let mut out = String::new();
    let funcs: BTreeSet<&String> = inv.dispatch.values().flat_map(|(f, _)| f).collect();
    for func in funcs {
        if let Some((file, name)) = func.rsplit_once("::") {
            for key in dispatch_arms(file, name) {
                out.push_str(&format!("arm {func}\t{key}\n"));
            }
        }
    }
    for r in &s.routes {
        out.push_str(&format!("route {} {}\n", r.method, r.path));
    }
    for m in &s.grpc {
        out.push_str(&format!("grpc {m}\n"));
    }
    for (site, calls) in &s.egress {
        out.push_str(&format!(
            "egress {site} {}\n",
            calls.iter().cloned().collect::<Vec<_>>().join(",")
        ));
    }
    std::fs::write(dir.join("surfaces.txt"), out).unwrap();
}

#[test]
fn scanner_reads_branches_and_skips_tests() {
    let src = r#"
fn dispatch(path: &str, m: &str) -> u8 {
    // if commented { }
    let s = "if in a string {";
    if path.ends_with(".zip") {
        if nested { return 9; }
        return 1;
    } else if path == "x" {
        return 2;
    }
    match (m, path) {
        ("GET", "a") => 3,
        ("PUT", _) => { 4 }
        _ => 5,
    }
}
#[cfg(test)]
mod tests { fn dispatch() { if fake {} } }
"#;
    let mut m = mask(src);
    strip_tests(&mut m);
    let (open, close) = fn_body(&m, "dispatch").unwrap();
    assert_eq!(&m[open..=open], b"{");
    assert_eq!(&m[close..=close], b"}");
    let keys = arms_of(src, "dispatch").unwrap();
    assert_eq!(
        keys,
        vec![
            "if path.ends_with(\".zip\")".to_string(),
            "if path == \"x\"".to_string(),
            "match (m, path) => (\"GET\", \"a\")".to_string(),
            "match (m, path) => (\"PUT\", _)".to_string(),
            "match (m, path) => _".to_string(),
        ]
    );
}

#[test]
fn scanner_numbers_repeats_and_ignores_ifs_inside_parens() {
    let src = r#"
fn dispatch(k: K, f: bool, v: &[u8]) -> u8 {
    let s = matches!(k, K::A if f);
    let n = v.iter().filter(|b| if **b > 0 { true } else { false }).count();
    if v.is_empty() {
        return 1;
    }
    if s && f {
        return 2;
    }
    if v.is_empty() {
        return 3;
    }
    if n > 1 { 4 } else { 5 }
}
"#;
    assert_eq!(
        arms_of(src, "dispatch").unwrap(),
        vec![
            "if v.is_empty()".to_string(),
            "if s && f".to_string(),
            "if v.is_empty() #2".to_string(),
            "if n > 1".to_string(),
        ]
    );
    // A guard inside a macro's parentheses is skipped as not a branch.
    let tail = "fn t(k: K, f: bool) -> bool { let s = matches!(k, K::A if f); s }";
    assert_eq!(arms_of(tail, "t").unwrap(), Vec::<String>::new());
    // A top-level `if` with no block or `;` before the function closes must
    // stop at the closing brace, not take the next function's block as its
    // own. Not valid Rust: the scanner reads text, and only the function-close
    // bound stops this case.
    let unbounded = "fn t(f: bool) { if f }\nfn u() -> u8 { 1 }";
    assert_eq!(arms_of(unbounded, "t").unwrap(), Vec::<String>::new());
}

#[test]
fn arm_keys_survive_a_rustfmt_reflow() {
    assert_eq!(
        norm("matches!( x ,\n  [ a, b, ] )\n    .is_some( )"),
        "matches!(x , [a, b]).is_some()"
    );
    assert_eq!(norm("f(a,\n b,\n)"), norm("f(a, b)"));
    // A struct pattern reflowed onto several lines gains a trailing comma
    // inside the braces.
    assert_eq!(
        norm("K::A {\n    name,\n    version,\n}"),
        norm("K::A { name, version }")
    );
    assert_eq!(norm("K::A { name, .. }"), "K::A { name,..}");
}

#[test]
fn not_found_is_only_axums_default_fallback() {
    let fb = |p: &str| RouteKey {
        method: "FALLBACK".to_string(),
        path: p.to_string(),
    };
    let (routes, not_found) = enumerate(&axum::Router::<()>::new());
    assert!(routes.contains(&fb("/")) && routes.contains(&fb("/*__fallback")));
    assert_eq!(not_found, BTreeSet::from([fb("/"), fb("/*__fallback")]));
    // `.fallback_service(..)` renders as a bare `Route` like axum's
    // not-found, but it is a handler.
    let svc = axum::Router::<()>::new().fallback_service(axum::routing::get(|| async { "x" }));
    let (routes, not_found) = enumerate(&svc);
    assert!(routes.contains(&fb("/")));
    assert!(not_found.is_empty());
}

#[test]
fn probes_pick_the_route_axum_prefers() {
    let paths = [
        "/r/:k/*p",
        "/r/:k/meta/:x",
        "/r/:k/meta/fixed",
        "/r/:k/@:scope/:n",
        "/r/:k/:a/:b",
    ];
    assert_eq!(
        best_match(paths.into_iter(), "/r/a/@acme/demo"),
        Some("/r/:k/@:scope/:n")
    );
    assert_eq!(
        best_match(paths.into_iter(), "/r/a/meta/fixed"),
        Some("/r/:k/meta/fixed")
    );
    assert_eq!(
        best_match(paths.into_iter(), "/r/a/meta/b"),
        Some("/r/:k/meta/:x")
    );
    assert_eq!(
        best_match(paths.into_iter(), "/r/a/b/c/d.jar"),
        Some("/r/:k/*p")
    );
    assert_eq!(best_match(paths.into_iter(), "/r/a"), None);
}
