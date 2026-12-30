//! Streaming-invariant enforcement gate — source-scan (Part of #1608, Phase 1).
//!
//! This is the belt-and-suspenders companion to the clippy `disallowed-methods`
//! gate configured in `.clippy.toml`. Clippy is the primary enforcement (it
//! resolves `reqwest::Response::bytes`, `axum::extract::multipart::Field::bytes`
//! and `axum::body::to_bytes` by type and fails the build on any un-annotated
//! call). This test adds a text-level ratchet that:
//!
//!   1. asserts the set of `STREAMING-EXEMPT`-annotated buffering sites in the
//!      production source tree exactly equals the known allowlist below, and
//!   2. fails if a new, un-annotated full-body-buffering call appears (including
//!      same-syntax calls on types clippy resolves differently, e.g. the
//!      `object_store::GetResult::bytes()` storage reads).
//!
//! The invariant: no artifact-path handler may read a full artifact body into
//! memory. Every entry below is a CURRENT legitimate buffer site carrying a
//! `#[allow(clippy::disallowed_methods)] // STREAMING-EXEMPT: <why>` annotation
//! (or, for calls clippy does not gate, a bare `// STREAMING-EXEMPT:` comment).
//! As later phases convert a site to streaming, delete its annotation AND shrink
//! its count here — the count is meant to trend to zero.
//!
//! Test code (buffering a response body in an assertion is not an artifact-path
//! handler) is intentionally excluded: `#[cfg(test)]` modules are stripped, and
//! whole-file test scaffolds carrying a file-level
//! `#![allow(clippy::disallowed_methods)]` are skipped.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Per-file count of legitimate, annotated full-body-buffering sites in the
/// production (non-test) source tree. Paths are relative to the crate root.
///
/// Phase 1 total: 38 exempt sites (36 clippy-gated + 2 `object_store` storage
/// reads). Shrink these as streaming conversions land in later phases of #1608.
///
/// Phase 2 (#1608) streamed the light-format multipart uploads to storage via
/// `put_artifact_stream`, removing all 5 exempt sites in ansible.rs (2),
/// chef.rs (2) and pub_registry.rs (1): 38 -> 33.
///
/// Phase 3 (#1608) streamed the helm chart upload — the metadata (Chart.yaml)
/// is now parsed from a single on-disk tar entry and the body is streamed to
/// storage via `put_artifact_stream`, removing the 1 exempt site in helm.rs:
/// 33 -> 32.
///
/// Phase 4b (#1608 / #2181) capped the last unbounded buffered upstream read.
/// `ProxyService::read_upstream_response` (the single proxy_service.rs exempt
/// site) is replaced by `read_upstream_response_capped`, which accumulates
/// `response.bytes_stream()` under a running byte ceiling instead of calling
/// `response.bytes()`. With no gated call left, the proxy_service.rs row is
/// removed: 32 -> 31.
///
/// Reconciliation (#2491): three post-Phase-4b merges drifted the source from
/// this allowlist. Reconciled to match the current, correct source:
///   * npm.rs 5 -> 6: the packument stale-while-revalidate cache (#2166) added a
///     bounded `axum::body::to_bytes` read of a computed packument JSON, capped
///     at `NPM_PACKUMENT_BUFFER_CAP`. A legitimate new metadata buffer site.
///   * npm.rs 6 -> 7: packument HTTP caching (#3052) needs the identity body in
///     hand to compute the ETag the client revalidates against, so the
///     per-request (uncached) path buffers it once, bounded by
///     `NPM_PACKUMENT_BUFFER_CAP`. Same shape as the #2166 row above.
///   * pypi.rs 1 -> removed: the shared content-addressed upload primitive
///     (#2199) streamed the pypi upload to storage, deleting the last `.bytes()`
///     multipart-field read. Phase progress — the row is gone.
///   * remote_instances.rs 1 -> removed: the remote-instance proxy (#2532) now
///     forwards `resp.bytes_stream()` instead of buffering `.bytes()`. Phase
///     progress — the row is gone.
///
/// Net: 31 -> 30 (+1 npm, -1 pypi, -1 remote_instances).
///
/// PF-005 (#2517) streamed the generic multipart upload extractors
/// (`stage_multipart_file` / `stage_multipart_file_and_path`) onto the shared
/// content-addressed staging primitive, deleting both `Field::bytes()` reads in
/// repositories.rs: the repositories.rs row is removed, 30 -> 28.
///
/// Reconciliation (independent of PF-005): the RPM curation-sync merges (#2567 /
/// #2599) added a third capped-metadata buffer site in scheduler_service.rs
/// (an upstream repo-index gz-decode, not an artifact blob) without updating
/// this allowlist. Reconciled here to match the current source: 2 -> 3, so the
/// total was 28 + 1 = 29; packument HTTP caching (#3052) then took npm.rs
/// 6 -> 7, making the total 30. Keep this sentence in step with the assertion
/// below -- stale arithmetic here is how the allowlist drifted before.
///
/// Reconciliation (#3494 / #3607): the npm virtual-merge rework in #3392
/// deleted one of the two proxy-path `axum::body::to_bytes` reads in npm.rs
/// (the merged-packument response is now built without buffering the upstream
/// body at that site). Phase progress: npm.rs 7 -> 6, total 30 -> 29. This
/// drift went unnoticed because this gate ran in NO CI job (#3494); it is now
/// wired into the Tier 1 integration-target step with `--no-tests=fail`.
///
/// Reconciliation (#4020): gating the /v2/token password grant on any HTTP
/// method added a second capped form-body peek in rate_limit.rs
/// (`TOKEN_FORM_PEEK_LIMIT`, 16 KiB) so the rate-limit decision can read
/// grant_type/username before the body is re-attached unchanged — the same
/// shape as the existing login-body peek (`LOGIN_BODY_PEEK_LIMIT`). A
/// legitimate new metadata buffer site, not an artifact path: rate_limit.rs
/// 1 -> 2, total 29 -> 30.
///
/// #4608: the virtual conda merge gate shares one merge between every request
/// for the same document, and replays the merge's own error response (a 502,
/// 503 or 404 line of text, read under a 1 MiB bound) to each of them. That
/// replay reads the error body once; it never touches an artifact or a
/// metadata document. New file conda/merge_gate.rs: 1, total 30 -> 31.
///
/// #4902: an OCI blob completion runs on its own task and a retry of the same
/// PUT waits for it and is answered with the completion's own response, read
/// once under a 64 KiB bound (an empty 201 or a small OCI error document,
/// never blob bytes). oci_v2.rs 1 -> 2, total 31 -> 32.
///
/// #5253: the MCP registry's package resolver fills a missing package of a
/// Remote backing repository by calling that repository's own handler in
/// process and, for the metadata documents it pins from (an npm packument, a
/// PyPI JSON index, ...), reads the answer once under `FILL_JSON_MAX` (8 MiB).
/// Artifact bodies on the same path are drained frame by frame, never
/// buffered. New file mcp_resolver.rs: 1, total 32 -> 33.
///
/// Reconciliation (#5820): #5778 (#5631) reads the upstream npm audit
/// advisories through `post_json_uncached_capped` instead of a hand-rolled
/// capped `axum::body::to_bytes`, so npm.rs drops one exempt site.
/// Phase progress: npm.rs 6 -> 5, total 33 -> 32.
///
/// #5005 (#6586): synthesised Remote conda shards replay a failed synthesis's
/// local error response (a one-line body, mostly from map_proxy_error, read
/// once under a 64 KiB bound) to each waiting request; it never touches an
/// upstream body, an artifact or a metadata document. New file conda/shard_synth.rs: 1,
/// total 32 -> 33.
const ALLOWLIST: &[(&str, usize)] = &[
    ("src/api/handlers/conda/merge_gate.rs", 1),
    ("src/api/handlers/conda/shard_synth.rs", 1),
    ("src/api/handlers/goproxy.rs", 1),
    ("src/api/handlers/npm.rs", 5),
    ("src/api/handlers/oci_v2.rs", 2),
    ("src/api/handlers/plugins.rs", 2),
    ("src/api/handlers/proxy_helpers.rs", 2),
    ("src/api/middleware/rate_limit.rs", 2),
    ("src/main.rs", 1),
    ("src/services/artifactory_client.rs", 1),
    ("src/services/mcp_resolver.rs", 1),
    ("src/services/nexus_client.rs", 1),
    ("src/services/scheduler_service.rs", 3),
    ("src/storage/azure.rs", 4),
    ("src/storage/gcs.rs", 4),
    ("src/storage/s3.rs", 2),
];

/// Marker that annotates an exempt buffer site.
const MARKER: &str = "STREAMING-EXEMPT";
/// Whole-file test-scaffold exemption (file-level inner attribute).
const FILE_EXEMPT: &str = "#![allow(clippy::disallowed_methods)]";

/// Replace every character that lives inside a string literal, char literal or
/// comment with a space (newlines preserved), so that later text scanning and
/// brace matching operate on *code* only. This is deliberately conservative: it
/// only needs to be correct enough that braces and the disallowed-call syntax
/// inside strings/comments are neutralised.
fn code_mask(src: &str) -> String {
    #[derive(PartialEq)]
    enum St {
        Normal,
        Line,
        Block(u32),
        Str,
        Raw(usize),
        Char,
    }
    let b = src.as_bytes();
    let n = b.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    let mut st = St::Normal;
    let push = |out: &mut Vec<u8>, c: u8| out.push(if c == b'\n' { b'\n' } else { b' ' });
    while i < n {
        let c = b[i];
        let nx = if i + 1 < n { b[i + 1] } else { 0 };
        match st {
            St::Normal => {
                if c == b'/' && nx == b'/' {
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                    st = St::Line;
                } else if c == b'/' && nx == b'*' {
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                    st = St::Block(1);
                } else if c == b'r' && (nx == b'"' || nx == b'#') {
                    // Raw string: r followed by zero+ '#' then '"'.
                    let mut j = i + 1;
                    let mut h = 0usize;
                    while j < n && b[j] == b'#' {
                        h += 1;
                        j += 1;
                    }
                    if j < n && b[j] == b'"' {
                        // The opener `r#*"` contains no newlines — blank it out.
                        out.resize(out.len() + (j - i + 1), b' ');
                        i = j + 1;
                        st = St::Raw(h);
                    } else {
                        out.push(c);
                        i += 1;
                    }
                } else if c == b'"' {
                    out.push(b' ');
                    i += 1;
                    st = St::Str;
                } else if c == b'\'' {
                    // Char literal vs lifetime. Char: '\?.'  ; lifetime: 'ident.
                    if nx == b'\\' || (i + 2 < n && b[i + 2] == b'\'') {
                        out.push(b' ');
                        i += 1;
                        st = St::Char;
                    } else {
                        // Lifetime — harmless as code (contains no braces).
                        out.push(c);
                        i += 1;
                    }
                } else {
                    out.push(c);
                    i += 1;
                }
            }
            St::Line => {
                if c == b'\n' {
                    out.push(b'\n');
                    st = St::Normal;
                } else {
                    out.push(b' ');
                }
                i += 1;
            }
            St::Block(depth) => {
                if c == b'/' && nx == b'*' {
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                    st = St::Block(depth + 1);
                } else if c == b'*' && nx == b'/' {
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                    st = if depth == 1 {
                        St::Normal
                    } else {
                        St::Block(depth - 1)
                    };
                } else {
                    push(&mut out, c);
                    i += 1;
                }
            }
            St::Str => {
                if c == b'\\' {
                    out.push(b' ');
                    push(&mut out, nx);
                    i += 2;
                } else if c == b'"' {
                    out.push(b' ');
                    i += 1;
                    st = St::Normal;
                } else {
                    push(&mut out, c);
                    i += 1;
                }
            }
            St::Raw(h) => {
                if c == b'"' && (0..h).all(|k| i + 1 + k < n && b[i + 1 + k] == b'#') {
                    out.resize(out.len() + h + 1, b' ');
                    i += 1 + h;
                    st = St::Normal;
                } else {
                    push(&mut out, c);
                    i += 1;
                }
            }
            St::Char => {
                if c == b'\\' {
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                } else if c == b'\'' {
                    out.push(b' ');
                    i += 1;
                    st = St::Normal;
                } else {
                    out.push(b' ');
                    i += 1;
                }
            }
        }
    }
    // Safe: we only ever pushed ASCII spaces/newlines or copied original ASCII
    // bytes at code positions; multi-byte UTF-8 only occurs inside strings (now
    // blanked) so the result is valid UTF-8.
    String::from_utf8(out).expect("masked code is valid UTF-8")
}

/// 1-based line numbers that live inside a `#[cfg(test)]` item (module, fn, ...),
/// found by brace-matching on the masked code so string/comment braces are
/// ignored.
fn test_lines(masked: &str) -> std::collections::HashSet<usize> {
    let bytes = masked.as_bytes();
    let mut out = std::collections::HashSet::new();
    let mut search_from = 0usize;
    while let Some(rel) = masked[search_from..].find("#[cfg(test)]") {
        let p = search_from + rel;
        // First '{' at/after the attribute opens the guarded item's body.
        let Some(open) = masked[p..].find('{').map(|o| p + o) else {
            break;
        };
        let mut depth = 0i32;
        let mut end = None;
        let mut j = open;
        while j < bytes.len() {
            match bytes[j] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(j);
                        break;
                    }
                }
                _ => {}
            }
            j += 1;
        }
        let Some(end) = end else { break };
        let start_line = masked[..p].bytes().filter(|&c| c == b'\n').count() + 1;
        let end_line = masked[..end].bytes().filter(|&c| c == b'\n').count() + 1;
        for l in start_line..=end_line {
            out.insert(l);
        }
        search_from = end + 1;
    }
    out
}

/// Count disallowed full-body-buffering call *candidates* on a production
/// (non-test) masked-code line. Handles `.bytes().await` chains that wrap across
/// lines (the `.await` may sit on the next non-blank line).
fn count_calls(codelines: &[&str], idx: usize, test: &std::collections::HashSet<usize>) -> usize {
    let line = codelines[idx];
    let mut calls = 0usize;

    // reqwest::Response::bytes / Field::bytes -> `.bytes()` immediately awaited.
    let mut from = 0usize;
    while let Some(rel) = line[from..].find(".bytes()") {
        let at = from + rel;
        from = at + ".bytes()".len();
        let tail = line[from..].trim_start();
        if tail.starts_with(".await") {
            calls += 1;
        } else if tail.is_empty() {
            // Look at the next non-blank code line for a leading `.await`.
            let mut k = idx + 1;
            while k < codelines.len() && codelines[k].trim().is_empty() {
                k += 1;
            }
            if k < codelines.len()
                && !test.contains(&(k + 1))
                && codelines[k].trim_start().starts_with(".await")
            {
                calls += 1;
            }
        }
    }

    // axum::body::to_bytes -> free function `to_bytes(` (not `.to_bytes()` and
    // not the tail of `into_bytes(`).
    let mut from = 0usize;
    let bytes = line.as_bytes();
    while let Some(rel) = line[from..].find("to_bytes") {
        let at = from + rel;
        from = at + "to_bytes".len();
        let before = if at == 0 { b' ' } else { bytes[at - 1] };
        let is_word = before == b'.' || before == b'_' || before.is_ascii_alphanumeric();
        // require an opening paren (allowing whitespace) after `to_bytes`
        let rest = line[from..].trim_start();
        if !is_word && rest.starts_with('(') {
            calls += 1;
        }
    }
    calls
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().map(|e| e == "rs").unwrap_or(false) {
            out.push(p);
        }
    }
}

#[test]
fn streaming_invariant_exempt_sites_match_allowlist() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src = root.join("src");
    let mut files = Vec::new();
    collect_rs_files(&src, &mut files);
    files.sort();

    let allow: BTreeMap<&str, usize> = ALLOWLIST.iter().copied().collect();

    let mut actual_marks: BTreeMap<String, usize> = BTreeMap::new();
    let mut unannotated: Vec<String> = Vec::new();

    for file in &files {
        let raw = std::fs::read_to_string(file).expect("read source file");
        let rel = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");

        // Whole-file test scaffold: skip entirely.
        if raw.lines().any(|l| l.trim_start().starts_with(FILE_EXEMPT)) {
            continue;
        }

        let masked = code_mask(&raw);
        let codelines: Vec<&str> = masked.lines().collect();
        let rawlines: Vec<&str> = raw.lines().collect();
        let test = test_lines(&masked);

        let mut calls = 0usize;
        for (i, _) in codelines.iter().enumerate() {
            if test.contains(&(i + 1)) {
                continue;
            }
            calls += count_calls(&codelines, i, &test);
        }

        let marks = rawlines
            .iter()
            .enumerate()
            .filter(|(i, l)| !test.contains(&(i + 1)) && l.contains(MARKER))
            .count();

        if marks > 0 {
            actual_marks.insert(rel.clone(), marks);
        }
        // Every disallowed-call candidate outside test code must be annotated.
        if calls > marks {
            unannotated.push(format!(
                "{rel}: {calls} disallowed-call candidate(s) but only {marks} `{MARKER}` \
                 annotation(s) — annotate the new full-body read (or convert it to streaming) \
                 and update ALLOWLIST in tests/streaming_invariant.rs"
            ));
        }
    }

    assert!(
        unannotated.is_empty(),
        "New un-annotated full-body-buffering call(s) detected (Core Invariant ①, #1608):\n  {}",
        unannotated.join("\n  ")
    );

    let expected: BTreeMap<String, usize> =
        allow.iter().map(|(k, v)| (k.to_string(), *v)).collect();

    if actual_marks != expected {
        let mut diff = String::new();
        for (k, v) in &expected {
            match actual_marks.get(k) {
                Some(a) if a == v => {}
                Some(a) => diff.push_str(&format!("  {k}: allowlist={v} actual={a}\n")),
                None => diff.push_str(&format!("  {k}: allowlist={v} actual=0 (site removed?)\n")),
            }
        }
        for (k, a) in &actual_marks {
            if !expected.contains_key(k) {
                diff.push_str(&format!(
                    "  {k}: allowlist=<absent> actual={a} (new exempt file)\n"
                ));
            }
        }
        panic!(
            "STREAMING-EXEMPT annotations no longer match the allowlist. If you removed a buffer \
             site (good — Phase progress!), shrink the count in ALLOWLIST. If you added one, it \
             must be justified and tracked under #1608.\n{diff}"
        );
    }

    let total: usize = actual_marks.values().sum();
    assert_eq!(
        total, 33,
        "expected 33 exempt sites after #1608 Phase 4b + #2491 reconciliation \
         + PF-005 (#2517) generic multipart streaming (repositories.rs -2) \
         + RPM curation-sync reconciliation (scheduler_service.rs +1) \
         + packument HTTP caching (#3052, npm.rs +1) \
         + the #3392 npm virtual-merge rework (npm.rs -1, reconciled by #3494) \
         + the /v2/token form peek (#4020, rate_limit.rs +1) \
         + the virtual conda merge error replay (#4608, merge_gate.rs +1) \
         + the OCI completion retry replay (#4902, oci_v2.rs +1) \
         + the MCP resolver's capped metadata read (#5253, mcp_resolver.rs +1) \
         + the npm audit read through the proxy's capped helper (#5778, npm.rs -1) \
         + the conda shard synthesis error replay (#5005, shard_synth.rs +1); \
         got {total}"
    );
}

// ---------------------------------------------------------------------------
// PF-005 (#2517): `body: Bytes` blob-upload extractor guard.
// ---------------------------------------------------------------------------

/// Per-file count of `body: Bytes` request-body extractors that ALSO perform a
/// blob storage write in the same function — i.e. artifact-upload routes that
/// buffer the whole body on the heap before writing it to storage.
///
/// The clippy `disallowed-methods` gate and the `.bytes()` / `to_bytes` scan
/// above cannot see a `body: Bytes` axum extractor: it is an ordinary typed
/// handler argument resolved by axum, with no gated method call. This ratchet
/// closes that gap — any handler that takes `body: Bytes` and, in the same fn,
/// calls a blob storage write (`storage.put(`, `put_stream(`,
/// `put_artifact_stream(`, `upload[_stream]_with_sync_options(`) must be listed
/// here with a justification, and the list must trend to zero as routes stream.
/// So must any function that calls one of [`BUFFERED_WRITE_TOKENS`], whatever
/// its parameters are called: those calls take the whole body from memory.
///
/// Control-plane / JSON routes that take `body: Bytes` for auth-before-parse
/// (post-#1438, e.g. `create_repository`) are NOT matched: they perform no blob
/// storage write in-fn, so they never appear here.
///
/// PF-005 (#2517) Phase 1 streamed the four "common" buffered blob routes
/// (`repositories::upload_artifact` generic PUT, `maven::upload`, and
/// `terraform::upload_module` + `upload_provider`), removing them from this
/// list. The remainder are the long-tail format handlers (tracked for later
/// PF-005 phases).
///
/// #6972: the handlers that publish through `publish_lock` write their body in
/// a shared helper, as the callers of `proxy_helpers::put_artifact_bytes`
/// always did, so the write is no longer in the function that takes the body.
/// `BUFFERED_WRITE_TOKENS` finds the calls instead, and every buffered writer
/// has a row of its own, also the ones that one `proxy_helpers.rs` row stood
/// for before.
///
/// #4568: `oci_v2::handle_put_manifest` now takes `body: Body` and reads the
/// (small, bounded) manifest only after authentication and authorization, so
/// an anonymous client can no longer make the server buffer it. The oci_v2.rs
/// row is removed.
///
/// Phase progress (#3595): the Swift publish route streamed. Fixing the SE-0292
/// multipart bug there required parsing the envelope anyway, so the handler was
/// converted from `body: Bytes` to `body: Body` at the same time: `multer` is
/// driven off the request-body stream and the `source-archive` part is spooled
/// through `stage_stream_content_addressed` + `put_artifact_stream`, so a Swift
/// publish no longer holds up to `MAX_UPLOAD_SIZE` on the heap. The swift.rs row
/// is removed.
///
/// Phase progress (#3848): the JetBrains plugin publish streamed, for the same
/// reason and in the same shape as the Swift one above. Fixing the corrupted-zip
/// bug there required replacing an offset-based, `from_utf8_lossy`-driven
/// multipart parser that had to have the whole body in hand; `multer` is now
/// driven off the request-body stream and the plugin part is spooled through
/// `stage_stream_content_addressed` + `put_artifact_stream`, so the handler
/// moved from `body: Bytes` to `body: Body` and holds no plugin on the heap on
/// either the multipart or the raw (`X-Plugin-Name`) path. The jetbrains.rs row
/// is removed.
///
/// GHSA-9f9r-c4w8-rjv9: Git LFS `upload_object` now streams through
/// `stage_stream_content_addressed` + `put_stream`, so the gitlfs.rs row is
/// removed.
///
/// #5364: the hosted Conan recipe and package file uploads stage their body
/// through `GenericStagedBody::stage_for_repo` + `put_staged_body` (only a
/// bounded `conanmanifest.txt` is read back for the revision admission), so
/// the conan.rs row is removed.
///
/// #5074 / #5117: the hosted protobuf (BSR) `upload` handler takes `body: Bytes`
/// because it serves both Connect unary codecs from one handler, and a unary
/// Connect request is ONE message: the binary codec (`application/proto`, what
/// the buf CLI sends) cannot be decoded from a partial body, and the JSON codec
/// was already buffered whole by axum's `Json` extractor on this route before
/// #5074 (it never appeared here only because the scan looks for `body: Bytes`).
/// The module's files are then built into one tar.gz bundle that is hashed for
/// the commit and b5 digests before `storage.put`, so there is no stream to
/// pass through. It is bounded and gated:
///   * a hard 256 MiB `DefaultBodyLimit` on the two Upload routes only (every
///     other BSR route is capped at 4 MiB), the same cap the route had before;
///   * every `/proto` POST passes the visibility middleware's write gate, and
///     the handler requires the `write:artifacts` scope
///     (`require_auth_basic_scope`) before a binary body is decoded and before
///     anything is stored; the storage quotas are admitted before the put;
///   * a stored bundle is only ever read back under the shared ingest
///     extraction permit and byte budget (`with_ingest_extraction`,
///     `bounded_archive`).
const RAW_BODY_BLOB_ALLOWLIST: &[(&str, usize)] = &[
    // `store_apk`: the package is parsed before it is stored.
    ("src/api/handlers/alpine.rs", 1),
    // `put_file`: one small file of a module's registry entry.
    ("src/api/handlers/bazel.rs", 1),
    // `store_crate_artifact`: the crate follows its JSON metadata in one body.
    ("src/api/handlers/cargo.rs", 1),
    // `push_pod`: the podspec is read out of the archive.
    ("src/api/handlers/cocoapods.rs", 1),
    // `upload`: `composer.json` is read out of the archive.
    ("src/api/handlers/composer.rs", 1),
    // `store_conda_package`: the package is parsed before it is stored.
    ("src/api/handlers/conda.rs", 1),
    // `upload_package`: not converted yet; it only needs the digest.
    ("src/api/handlers/cran.rs", 1),
    // `upload_zip` and `upload_mod`: not converted yet; they only need the digest.
    ("src/api/handlers/goproxy.rs", 2),
    // `publish_package`: the registry facts are read out of the tarball.
    ("src/api/handlers/hex.rs", 1),
    // `publish_plugin_prefix_metadata`: one small metadata document.
    ("src/api/handlers/maven.rs", 1),
    // `publish_server`: one `server.json` document.
    ("src/api/handlers/mcp.rs", 1),
    // `edit_impl`: one `server.json` document.
    ("src/api/handlers/mcp_write.rs", 1),
    // `store_npm_version`: the tarball is base64 inside the publish document.
    ("src/api/handlers/npm.rs", 1),
    // `store_package`: the package is parsed before it is stored.
    ("src/api/handlers/pacman.rs", 1),
    // `upload`: one Connect message (#5074, above).
    ("src/api/handlers/protobuf.rs", 1),
    // `put_artifact_bytes` and `publish_artifact`, which the others call.
    ("src/api/handlers/proxy_helpers.rs", 2),
    // `publish_module`: the multipart parser it uses returns the tarball whole.
    ("src/api/handlers/puppet.rs", 1),
    // `store_rpm`: the headers are parsed before the package is stored.
    ("src/api/handlers/rpm.rs", 1),
    // `push_gem`: the gemspec is read out of the gem.
    ("src/api/handlers/rubygems.rs", 1),
    // `upload_artifact`: not converted yet; it only needs the digest.
    ("src/api/handlers/sbt.rs", 1),
    // `publish_extension`: the manifest is read out of the archive.
    ("src/api/handlers/vscode.rs", 1),
    // `store_version_bytes`: one `server.json` document.
    ("src/services/mcp_remote.rs", 1),
];

/// Blob storage-write call fragments (matched after collapsing all whitespace,
/// so a `storage\n    .put(` method chain split across lines is still found).
const BLOB_WRITE_TOKENS: &[&str] = &[
    "storage.put(",
    ".put_stream(",
    "put_artifact_stream(",
    "upload_with_sync_options(",
    "upload_stream_with_sync_options(",
];

/// Calls that store a body held in memory: a publish under the publish lock
/// (one-shot, and by hand), and the shared helper of the writers that take
/// none.
const BUFFERED_WRITE_TOKENS: &[&str] =
    &["PublishBody::Bytes(", ".put_bytes(", "put_artifact_bytes("];

/// `{ .. }` span of the function whose signature contains byte offset
/// `sig_pos` (a `body: Bytes` match): the first `{` at/after `sig_pos` opens the
/// fn body; brace-match to its close. Returns `(open, close)` byte offsets into
/// `masked`, or `None` if unbalanced. Handler return types contain no `{`, so
/// the first brace after the signature is always the body opener.
fn fn_body_span(masked: &str, sig_pos: usize) -> Option<(usize, usize)> {
    let bytes = masked.as_bytes();
    let open = masked[sig_pos..].find('{').map(|o| sig_pos + o)?;
    let mut depth = 0i32;
    let mut j = open;
    while j < bytes.len() {
        match bytes[j] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((open, j));
                }
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// The function around byte offset `pos`, as the offset where its body opens.
fn enclosing_fn(masked: &str, pos: usize) -> Option<usize> {
    let mut before = pos;
    while let Some(at) = masked[..before].rfind("fn ") {
        match fn_body_span(masked, at) {
            Some((open, close)) if open < pos && pos < close => return Some(open),
            _ => before = at,
        }
    }
    None
}

/// Byte offsets of every standalone `body: Bytes` parameter in masked code (any
/// run of spaces between `body:` and `Bytes`, with both `body` and `Bytes` whole
/// words), and of every `UploadBody(body): UploadBody` extractor.
fn raw_body_bytes_positions(masked: &str) -> Vec<usize> {
    let b = masked.as_bytes();
    let mut out = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = masked[from..].find("body:") {
        let at = from + rel;
        from = at + "body:".len();
        // `body` must be a whole word (previous char not an identifier char).
        let prev_ok = at == 0 || !(b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_');
        if !prev_ok {
            continue;
        }
        let rest = masked[from..].trim_start();
        if let Some(after) = rest.strip_prefix("Bytes") {
            // `Bytes` must be a whole word too (next char not identifier char).
            let next_ok = after
                .chars()
                .next()
                .map(|c| !(c.is_alphanumeric() || c == '_'))
                .unwrap_or(true);
            if next_ok {
                out.push(at);
            }
        }
    }
    // `UploadBody(body): UploadBody` (#4609) is the same whole-body buffer
    // with a memory budget and a length check; it is tracked like `body:
    // Bytes`, so swapping the extractor is not mistaken for streaming.
    let mut from = 0usize;
    while let Some(rel) = masked[from..].find("UploadBody(body): UploadBody") {
        let at = from + rel;
        from = at + 1;
        let prev_ok = at == 0 || !(b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_');
        if prev_ok {
            out.push(at);
        }
    }
    out.sort_unstable();
    out
}

/// How many production functions of the source `raw` give blob storage a body
/// they hold in memory.
fn buffering_fns(raw: &str) -> usize {
    let masked = code_mask(raw);
    let test = test_lines(&masked);
    let in_test = |pos: usize| {
        let line = masked[..pos].bytes().filter(|&c| c == b'\n').count() + 1;
        test.contains(&line)
    };
    // Each function by the offset where its body opens, so that one with two
    // writes counts once.
    let mut found = BTreeSet::new();
    for pos in raw_body_bytes_positions(&masked) {
        if in_test(pos) {
            continue;
        }
        let Some((open, close)) = fn_body_span(&masked, pos) else {
            continue;
        };
        let body: String = masked[open..close].split_whitespace().collect();
        if BLOB_WRITE_TOKENS.iter().any(|t| body.contains(t)) {
            found.insert(open);
        }
    }
    for token in BUFFERED_WRITE_TOKENS {
        for (pos, _) in masked.match_indices(token) {
            if !in_test(pos) {
                found.extend(enclosing_fn(&masked, pos));
            }
        }
    }
    found.len()
}

#[test]
fn streaming_invariant_finds_buffered_writes() {
    let takes_the_body = "async fn f(body: Bytes) {\n    storage\n        .put(&key, body);\n}\n";
    let one_shot = "async fn f(content: Bytes) {\n    g(PublishBody::Bytes(content));\n}\n";
    let two_writes = "async fn f(tarball: Bytes) {\n    publish\n        .put_bytes(&a, x);\n    \
                      publish.put_bytes(&b, y);\n}\n";
    let streamed = "async fn f(body: Body) {\n    publish.put(&key, write);\n}\n";
    let stores_nothing = "async fn f(body: Bytes) {\n    parse(&body);\n}\n";
    let in_a_test = format!("#[cfg(test)]\nmod tests {{\n{two_writes}}}\n");
    for (src, count) in [
        (takes_the_body, 1),
        (one_shot, 1),
        (two_writes, 1),
        (streamed, 0),
        (stores_nothing, 0),
        (in_a_test.as_str(), 0),
        (&[takes_the_body, one_shot, two_writes].concat(), 3),
    ] {
        assert_eq!(buffering_fns(src), count, "{src}");
    }
}

#[test]
fn streaming_invariant_no_new_buffered_blob_upload_routes() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src = root.join("src");
    let mut files = Vec::new();
    collect_rs_files(&src, &mut files);
    files.sort();

    let allow: BTreeMap<&str, usize> = RAW_BODY_BLOB_ALLOWLIST.iter().copied().collect();
    let mut actual: BTreeMap<String, usize> = BTreeMap::new();

    for file in &files {
        let raw = std::fs::read_to_string(file).expect("read source file");
        let rel = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");

        // Whole-file test scaffold: skip entirely.
        if raw.lines().any(|l| l.trim_start().starts_with(FILE_EXEMPT)) {
            continue;
        }

        let count = buffering_fns(&raw);
        if count > 0 {
            actual.insert(rel, count);
        }
    }

    let expected: BTreeMap<String, usize> =
        allow.iter().map(|(k, v)| (k.to_string(), *v)).collect();

    if actual != expected {
        let mut diff = String::new();
        for (k, v) in &expected {
            match actual.get(k) {
                Some(a) if a == v => {}
                Some(a) => diff.push_str(&format!("  {k}: allowlist={v} actual={a}\n")),
                None => diff.push_str(&format!(
                    "  {k}: allowlist={v} actual=0 (route streamed — shrink RAW_BODY_BLOB_ALLOWLIST)\n"
                )),
            }
        }
        for (k, a) in &actual {
            if !expected.contains_key(k) {
                diff.push_str(&format!(
                    "  {k}: allowlist=<absent> actual={a} (new buffered blob-upload route)\n"
                ));
            }
        }
        panic!(
            "`body: Bytes` blob-upload routes no longer match the allowlist (PF-005, #2517).\n\
             A handler that takes `body: Bytes` AND writes that body to storage in the same fn, or \
             hands a body to one of BUFFERED_WRITE_TOKENS, buffers the whole artifact in memory. \
             Convert it to the streaming staging primitives \
             (`stage_stream_content_addressed` + `upload_stream_with_sync_options` / \
             `put_artifact_stream`) and shrink the list; or — if the body is genuinely small and \
             bounded — add it with a justification.\n{diff}"
        );
    }
}
