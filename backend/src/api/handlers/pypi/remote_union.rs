//! PyPI Virtual: one project page from every Remote member, opt-in per
//! Virtual (#6748).
//!
//! By default a PyPI Virtual answers `/simple/<project>/` from the first
//! Remote member that has the project and ignores the rest, so one index URL
//! cannot serve pypi.org and the PyTorch CUDA indexes together. With
//! `pypi_union_remotes` set on the Virtual (`repository_config`, through the
//! repository API) the page lists the files of every Remote member instead:
//!
//! * **deduplicated by filename**, the member with the higher priority
//!   winning, so a file two members list keeps the first one's URL, hashes
//!   and PEP 658/714 metadata, and the download walk (members in priority
//!   order) fetches it from that member;
//! * **in a fixed order**: members by priority, then each upstream's order;
//! * with `requires-python`, `yanked`, the hashes and the core-metadata flag
//!   of each file carried over, in the HTML and the PEP 691 JSON form alike.
//!
//! It is off by default because a union is what pip's `--extra-index-url` is
//! criticised for: a name one member serves can then also resolve to a
//! higher version on another member. The hosted-ownership guard (#1600,
//! #2311, #2937) still applies to each Remote member on its own, so a name a
//! local member owns is not widened by the union. A Remote that only
//! supplements another one (the PyTorch indexes) should be narrowed with its
//! upstream filter.
//!
//! A version a higher-priority member's age gate or Package Age Policy
//! withholds from its page is kept out of the lower members' contributions
//! too: the download walk asks that member first and is refused there, so
//! listing the version from another member would only lead to a `451` or a
//! substitute whose bytes do not match the listed hash.
//!
//! The union takes one buffered-metadata reservation, the size of one member
//! read, before it reads any member and holds it until the page is rendered.
//! It never waits on the budget again while holding it (#4129): the members
//! are read one at a time under that reservation, and what the page keeps
//! of each is covered by non-blocking reservations only.
//!
//! Each member read is bounded by the member deadline
//! ([`proxy_helpers::virtual_member_metadata_timeout`]). A member that cannot
//! answer is left out and the page is marked partial (`X-AK-Partial-Members`,
//! `Cache-Control: no-store`, no `ETag`), or `503` when no member had
//! anything to serve.

use std::collections::HashSet;

use axum::response::Response;
use bytes::Bytes;
use sqlx::PgPool;
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;

use super::{
    decode_html_entities_minimal, emit_simple_anchor, html_escape, pypi_index_cache_entry,
    simple_anchor_data_attrs, simple_anchor_target, sniff_simple_index, sorted_pep440_versions,
    version_from_pypi_filename, SimpleAnchorTarget, SniffedSimpleIndex, SIMPLE_ANCHOR_START_RE,
    SIMPLE_DATA_ATTR_RE,
};
use crate::api::handlers::proxy_helpers;

/// `repository_config` key opting a PyPI Virtual into the union.
pub const CONFIG_KEY: &str = "pypi_union_remotes";

/// Whether the stored `value` turns the union on.
pub fn opted_in(value: Option<&str>) -> bool {
    value.is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

/// Whether the setting applies to a repository of this type and format.
pub fn applies_to(repo_type: &str, format: &str) -> bool {
    repo_type.eq_ignore_ascii_case("virtual") && format.eq_ignore_ascii_case("pypi")
}

/// Whether `virtual_id` opted in. A failed read is off: the lookup failing
/// must not widen what a name resolves to.
pub async fn enabled(db: &PgPool, virtual_id: Uuid) -> bool {
    let value: Option<String> = sqlx::query_scalar(
        "SELECT value FROM repository_config WHERE repository_id = $1 AND key = $2",
    )
    .bind(virtual_id)
    .bind(CONFIG_KEY)
    .fetch_optional(db)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(error = %e, %virtual_id, "reading {CONFIG_KEY} failed; using first match");
        None
    });
    opted_in(value.as_deref())
}

/// A file name taken from an upstream listing, percent-decoded, or `None`
/// when it is not one: empty, a dot segment, or holding a path separator, a
/// URL delimiter, a quote, an angle bracket, whitespace or a control
/// character once decoded. Such an entry is dropped, never escaped and
/// re-emitted, since it would name another path on this server.
fn union_filename(raw: &str) -> Option<String> {
    let decoded = if raw.contains('%') {
        urlencoding::decode(raw).ok()?.into_owned()
    } else {
        raw.to_owned()
    };
    let bad = |c: char| {
        matches!(c, '/' | '\\' | '#' | '?' | '%' | '<' | '>' | '"' | '\'')
            || c.is_whitespace()
            || c.is_control()
    };
    (!decoded.is_empty() && decoded != "." && decoded != ".." && !decoded.chars().any(bad))
        .then_some(decoded)
}

/// `name=hex` of a simple-index hash, lowercased, when both halves are plain
/// tokens.
fn hash_pair(name: &str, digest: &str) -> Option<(String, String)> {
    let token = |s: &str, f: fn(char) -> bool| !s.is_empty() && s.len() <= 128 && s.chars().all(f);
    (token(name, |c| c.is_ascii_alphanumeric() || c == '_')
        && token(digest, |c| c.is_ascii_hexdigit()))
    .then(|| (name.to_ascii_lowercase(), digest.to_ascii_lowercase()))
}

/// The PEP 691 value of a PEP 658/714 HTML metadata attribute: `true` for a
/// bare attribute or `"true"`, `{name: hex}` for `name=hex`, nothing else.
fn metadata_json(value: Option<&str>) -> Option<serde_json::Value> {
    match value.map(str::trim) {
        None => Some(serde_json::Value::Bool(true)),
        Some(v) if v.eq_ignore_ascii_case("true") => Some(serde_json::Value::Bool(true)),
        Some(v) => {
            let (name, digest) = v.split_once('=')?;
            let (name, digest) = hash_pair(name, digest)?;
            let mut hashes = serde_json::Map::new();
            hashes.insert(name, serde_json::Value::String(digest));
            Some(serde_json::Value::Object(hashes))
        }
    }
}

/// The HTML value of a PEP 691 metadata field: `true` or `name=hex`.
fn metadata_attr(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::Bool(true) => Some("true".to_owned()),
        serde_json::Value::Object(hashes) => {
            let (name, digest) = preferred_hash(hashes)?;
            Some(format!("{name}={digest}"))
        }
        _ => None,
    }
}

/// `sha256` when the map has it, else its first valid entry by name.
fn preferred_hash(hashes: &serde_json::Map<String, serde_json::Value>) -> Option<(String, String)> {
    let pair = |(name, digest): (&String, &serde_json::Value)| hash_pair(name, digest.as_str()?);
    hashes
        .get_key_value("sha256")
        .and_then(pair)
        .or_else(|| hashes.iter().find_map(pair))
}

/// One upstream PEP 503 anchor as a PEP 691 `files[]` entry on this server's
/// path (#6748): PEP 691 maps the fragment to `hashes`,
/// `data-requires-python` to `requires-python`, `data-yanked` to `yanked`
/// (`true`, or the reason) and `data-core-metadata` / `data-dist-info-metadata`
/// to `core-metadata` / `dist-info-metadata`, `data-gpg-sig` to `gpg-sig`
/// and PEP 740 `data-provenance` to `provenance`. `data-upload-time` becomes
/// PEP 700 `upload-time`, as this server writes it for hosted files.
fn anchor_file_json(
    tag: &str,
    target: &SimpleAnchorTarget,
    filename: &str,
    virtual_key: &str,
    normalized: &str,
) -> serde_json::Value {
    let mut hashes = serde_json::Map::new();
    if let Some((name, digest)) = target
        .fragment
        .strip_prefix('#')
        .and_then(|f| f.split_once('='))
        .and_then(|(name, digest)| hash_pair(name, digest))
    {
        hashes.insert(name, serde_json::Value::String(digest));
    }
    let mut file = serde_json::json!({
        "filename": filename,
        "url": format!("/pypi/{virtual_key}/simple/{normalized}/{filename}"),
        "hashes": hashes,
    });
    for attr in SIMPLE_DATA_ATTR_RE.captures_iter(tag) {
        let value = attr
            .get(2)
            .or_else(|| attr.get(3))
            .or_else(|| attr.get(4))
            .map(|m| decode_html_entities_minimal(m.as_str()));
        let field = match attr[1].to_ascii_lowercase().as_str() {
            "data-requires-python" => {
                value.map(|v| ("requires-python", serde_json::Value::String(v)))
            }
            "data-upload-time" => value.map(|v| ("upload-time", serde_json::Value::String(v))),
            "data-gpg-sig" => match value.as_deref().map(str::trim) {
                Some(v) if v.eq_ignore_ascii_case("true") => {
                    Some(("gpg-sig", serde_json::Value::Bool(true)))
                }
                Some(v) if v.eq_ignore_ascii_case("false") => {
                    Some(("gpg-sig", serde_json::Value::Bool(false)))
                }
                _ => None,
            },
            "data-provenance" => value.map(|v| ("provenance", serde_json::Value::String(v))),
            "data-yanked" => Some((
                "yanked",
                match value {
                    Some(reason) if !reason.is_empty() => serde_json::Value::String(reason),
                    _ => serde_json::Value::Bool(true),
                },
            )),
            "data-core-metadata" => metadata_json(value.as_deref()).map(|v| ("core-metadata", v)),
            "data-dist-info-metadata" => {
                metadata_json(value.as_deref()).map(|v| ("dist-info-metadata", v))
            }
            _ => None,
        };
        if let Some((key, value)) = field {
            file[key] = value;
        }
    }
    // PEP 714: `core-metadata` is the key installers read first.
    if file.get("core-metadata").is_none() {
        if let Some(legacy) = file.get("dist-info-metadata").cloned() {
            file["core-metadata"] = legacy;
        }
    }
    file
}

/// One PEP 691 `files[]` entry as a PEP 503 anchor on this server's path,
/// the reverse of [`anchor_file_json`]. Every value is escaped by
/// [`emit_simple_anchor`] or here.
fn json_file_anchor(
    file: &serde_json::Map<String, serde_json::Value>,
    filename: &str,
    virtual_key: &str,
    normalized: &str,
) -> String {
    let fragment = file
        .get("hashes")
        .and_then(|h| h.as_object())
        .and_then(preferred_hash)
        .map(|(name, digest)| format!("#{name}={digest}"))
        .unwrap_or_default();
    let mut attrs = String::new();
    let mut push = |name: &str, value: &str| {
        attrs.push_str(&format!(" {name}=\"{}\"", html_escape(value)));
    };
    if let Some(rp) = file.get("requires-python").and_then(|v| v.as_str()) {
        push("data-requires-python", rp);
    }
    match file.get("yanked") {
        Some(serde_json::Value::Bool(true)) => push("data-yanked", ""),
        Some(serde_json::Value::String(reason)) => push("data-yanked", reason),
        _ => {}
    }
    let core = file.get("core-metadata").and_then(metadata_attr);
    let dist_info = file.get("dist-info-metadata").and_then(metadata_attr);
    if let Some(v) = core.as_deref().or(dist_info.as_deref()) {
        push("data-core-metadata", v);
    }
    if let Some(v) = dist_info.as_deref().or(core.as_deref()) {
        push("data-dist-info-metadata", v);
    }
    if let Some(ut) = file.get("upload-time").and_then(|v| v.as_str()) {
        push("data-upload-time", ut);
    }
    if let Some(sig) = file.get("gpg-sig").and_then(|v| v.as_bool()) {
        push("data-gpg-sig", if sig { "true" } else { "false" });
    }
    if let Some(url) = file.get("provenance").and_then(|v| v.as_str()) {
        push("data-provenance", url);
    }
    let target = SimpleAnchorTarget {
        filename: filename.to_owned(),
        fragment,
    };
    emit_simple_anchor(virtual_key, normalized, &target, &attrs)
}

/// The decoded file names a PEP 503 or PEP 691 page lists.
fn listed_filenames(body: &[u8]) -> HashSet<String> {
    match sniff_simple_index(body) {
        SniffedSimpleIndex::Json => serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|doc| {
                doc.get("files").and_then(|f| f.as_array()).map(|files| {
                    files
                        .iter()
                        .filter_map(|f| f.get("filename")?.as_str().and_then(union_filename))
                        .collect()
                })
            })
            .unwrap_or_default(),
        SniffedSimpleIndex::Html => {
            let html = String::from_utf8_lossy(body);
            SIMPLE_ANCHOR_START_RE
                .find_iter(&html)
                .filter_map(|tag| union_filename(&simple_anchor_target(tag.as_str())?.filename))
                .collect()
        }
        SniffedSimpleIndex::Binary => HashSet::new(),
    }
}

/// The union being built: every file once, in member priority order, in
/// the representation the client asked for.
pub(super) struct RemoteUnion {
    virtual_key: String,
    normalized: String,
    wants_json: bool,
    seen: HashSet<String>,
    /// Versions a higher-priority member's own filters withheld.
    withheld: HashSet<String>,
    json_files: Vec<serde_json::Value>,
    html_anchors: String,
    contributed: bool,
    /// Every file kept so far has a `size` (PEP 700).
    all_sized: bool,
    budget: &'static proxy_helpers::ProxyMetadataBudget,
    /// The one awaited reservation, taken before any member is read.
    _reserved: OwnedSemaphorePermit,
    /// Non-blocking reservations for what the union keeps of each member.
    /// A refused one is served over-committed, like a metadata body that
    /// outgrew its reservation.
    _held: Vec<OwnedSemaphorePermit>,
}

impl RemoteUnion {
    /// Reserve one member read's worth of `budget`, waiting for it while the
    /// request holds no other reservation, and start an empty union.
    pub(super) async fn new(
        budget: &'static proxy_helpers::ProxyMetadataBudget,
        virtual_key: &str,
        normalized: &str,
        wants_json: bool,
    ) -> Self {
        let reserved = budget
            .reserve(proxy_helpers::LARGE_METADATA_MAX_BYTES)
            .await;
        Self {
            virtual_key: virtual_key.to_owned(),
            normalized: normalized.to_owned(),
            wants_json,
            seen: HashSet::new(),
            withheld: HashSet::new(),
            json_files: Vec::new(),
            html_anchors: String::new(),
            contributed: false,
            all_sized: true,
            budget,
            _reserved: reserved,
            _held: Vec::new(),
        }
    }

    /// One Remote member's client-facing project index, as
    /// [`super::fetch_pypi_project_index`] reads it, with the upstream read
    /// bounded by the member deadline. It takes no reservation of its own:
    /// the union's covers it. `Err` carries the deadline the read missed.
    pub(super) async fn fetch_member(
        &self,
        proxy: &crate::services::proxy_service::ProxyService,
        member_id: Uuid,
        member_key: &str,
        effective_upstream: &str,
        upstream_path: &str,
    ) -> Result<Result<(Bytes, Option<String>), Response>, std::time::Duration> {
        let (cache_path, accept, format) = pypi_index_cache_entry(upstream_path, self.wants_json);
        let repo = proxy_helpers::build_remote_repo_with_format(
            member_id,
            member_key,
            effective_upstream,
            format,
        );
        let fetched =
            proxy_helpers::within_virtual_member_deadline(proxy.fetch_parsed_document_capped(
                &repo,
                upstream_path,
                &cache_path,
                accept,
                proxy_helpers::LARGE_METADATA_MAX_BYTES,
            ))
            .await?;
        Ok(fetched
            .map(|body| (body.content, body.content_type))
            .map_err(|e| proxy_helpers::map_proxy_error(member_key, upstream_path, e)))
    }

    /// Record the versions a member's age gate or Package Age Policy took
    /// out of its page (`unfiltered` before, `filtered` after), so no lower
    /// member lists them. Call after that member's own [`Self::add_member_body`].
    pub(super) fn withhold(&mut self, unfiltered: &[u8], filtered: &[u8]) {
        let kept = listed_filenames(filtered);
        self.withheld.extend(
            listed_filenames(unfiltered)
                .into_iter()
                .filter(|f| !kept.contains(f))
                .filter_map(|f| version_from_pypi_filename(&f)),
        );
    }

    /// Whether `filename` is a new entry: not listed by a higher member and
    /// not of a version a higher member withheld.
    fn admit(&mut self, filename: &str) -> bool {
        let withheld =
            version_from_pypi_filename(filename).is_some_and(|v| self.withheld.contains(&v));
        !withheld && self.seen.insert(filename.to_owned())
    }

    /// Whether any member answered with a project page, even an empty one.
    pub(super) fn contributed(&self) -> bool {
        self.contributed
    }

    /// Add one member's page, already age-gated and ownership-filtered.
    /// Files a higher member listed are skipped. `Err` when the body is not
    /// a PEP 503 or PEP 691 project page.
    pub(super) fn add_member_body(&mut self, body: &[u8]) -> Result<(), ()> {
        match sniff_simple_index(body) {
            SniffedSimpleIndex::Json => self.add_json(body)?,
            SniffedSimpleIndex::Html => self.add_html(&String::from_utf8_lossy(body)),
            SniffedSimpleIndex::Binary => return Err(()),
        }
        self.contributed = true;
        if let Some(permit) = self.budget.try_reserve(body.len()) {
            self._held.push(permit);
        }
        Ok(())
    }

    fn add_json(&mut self, body: &[u8]) -> Result<(), ()> {
        let doc: serde_json::Value = serde_json::from_slice(body).map_err(|_| ())?;
        let files = doc.get("files").and_then(|f| f.as_array()).ok_or(())?;
        for file in files {
            let Some(mut obj) = file.as_object().cloned() else {
                continue;
            };
            let Some(filename) = obj
                .get("filename")
                .and_then(|f| f.as_str())
                .and_then(union_filename)
            else {
                continue;
            };
            if !self.admit(&filename) {
                continue;
            }
            self.all_sized &= obj.get("size").is_some_and(|s| s.is_u64());
            if self.wants_json {
                obj.insert("filename".to_owned(), filename.clone().into());
                obj.insert(
                    "url".to_owned(),
                    format!(
                        "/pypi/{}/simple/{}/{filename}",
                        self.virtual_key, self.normalized
                    )
                    .into(),
                );
                self.json_files.push(serde_json::Value::Object(obj));
            } else {
                self.html_anchors.push_str(&json_file_anchor(
                    &obj,
                    &filename,
                    &self.virtual_key,
                    &self.normalized,
                ));
            }
        }
        Ok(())
    }

    fn add_html(&mut self, html: &str) {
        for tag in SIMPLE_ANCHOR_START_RE.find_iter(html) {
            let tag = tag.as_str();
            let Some(target) = simple_anchor_target(tag) else {
                continue;
            };
            let Some(filename) = union_filename(&target.filename) else {
                continue;
            };
            if !self.admit(&filename) {
                continue;
            }
            // An HTML anchor carries no size.
            self.all_sized = false;
            if self.wants_json {
                self.json_files.push(anchor_file_json(
                    tag,
                    &target,
                    &filename,
                    &self.virtual_key,
                    &self.normalized,
                ));
            } else {
                // The decoded name as the text, which is what the local
                // merge compares local filenames with.
                self.html_anchors.push_str(&format!(
                    "<a href=\"/pypi/{}/simple/{}/{}{}\"{}>{}</a><br/>\n",
                    self.virtual_key,
                    self.normalized,
                    html_escape(&target.filename),
                    html_escape(&target.fragment),
                    simple_anchor_data_attrs(tag),
                    html_escape(&filename),
                ));
            }
        }
    }

    /// The merged page: PEP 691 JSON for a JSON client, PEP 503 HTML
    /// otherwise, every URL on the Virtual. `versions` is derived from the
    /// files kept, so it never names a version no listed file backs. The
    /// JSON page declares PEP 700's `1.1` only when every file has a `size`,
    /// else `1.0`.
    pub(super) fn render(self) -> Bytes {
        if self.wants_json {
            let versions = sorted_pep440_versions(
                self.json_files
                    .iter()
                    .filter_map(|f| f.get("filename").and_then(|n| n.as_str()))
                    .filter_map(version_from_pypi_filename),
            );
            let doc = serde_json::json!({
                "meta": { "api-version": if self.all_sized { "1.1" } else { "1.0" } },
                "name": self.normalized,
                "versions": versions,
                "files": self.json_files,
            });
            return Bytes::from(doc.to_string());
        }
        Bytes::from(format!(
            "<!DOCTYPE html>\n<html>\n<head>\n<meta name=\"pypi:repository-version\" content=\"1.0\"/>\n</head>\n<body>\n{}</body>\n</html>\n",
            self.html_anchors
        ))
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;

    fn union(wants_json: bool) -> RemoteUnion {
        static BUDGET: std::sync::OnceLock<proxy_helpers::ProxyMetadataBudget> =
            std::sync::OnceLock::new();
        let budget = BUDGET.get_or_init(|| {
            proxy_helpers::ProxyMetadataBudget::new(64 * proxy_helpers::LARGE_METADATA_MAX_BYTES)
        });
        futures::executor::block_on(RemoteUnion::new(budget, "pv", "torch", wants_json))
    }

    fn rendered(u: RemoteUnion) -> String {
        String::from_utf8(u.render().to_vec()).expect("utf-8")
    }

    #[test]
    fn filenames_are_decoded_and_path_like_ones_dropped() {
        assert_eq!(
            union_filename("torch-2.6.0%2Bcu124-cp312-cp312-linux_x86_64.whl").as_deref(),
            Some("torch-2.6.0+cu124-cp312-cp312-linux_x86_64.whl")
        );
        for bad in [
            "",
            ".",
            "..",
            "a%2Fb.whl",
            "a%2fb.whl",
            "a%5Cb.whl",
            "a%23b.whl",
            "a%3Fb.whl",
            "a%20b.whl",
            "a%22b.whl",
            "a%3Cb.whl",
            "a%00b.whl",
            "a%25b.whl",
            "a%zzb.whl",
            "a/b.whl",
        ] {
            assert_eq!(union_filename(bad), None, "{bad}");
        }
    }

    #[test]
    fn html_anchor_becomes_a_pep691_file() {
        let mut u = union(true);
        u.add_member_body(
            br#"<html><body>
<a href="/whl/cu124/torch-2.6.0%2Bcu124-cp312-cp312-linux_x86_64.whl#sha256=ABCDEF" data-requires-python="&gt;=3.9" data-yanked="broken build" data-dist-info-metadata="sha256=0123">x</a>
<a href="https://h/torch-2.5.0-py3-none-any.whl" data-yanked data-core-metadata>y</a>
</body></html>"#,
        )
        .expect("html page");
        let doc: serde_json::Value = serde_json::from_str(&rendered(u)).unwrap();
        let files = doc["files"].as_array().unwrap();
        assert_eq!(files.len(), 2, "{doc}");
        let cu = &files[0];
        assert_eq!(
            cu["filename"],
            "torch-2.6.0+cu124-cp312-cp312-linux_x86_64.whl"
        );
        assert_eq!(
            cu["url"],
            "/pypi/pv/simple/torch/torch-2.6.0+cu124-cp312-cp312-linux_x86_64.whl"
        );
        assert_eq!(cu["hashes"], serde_json::json!({"sha256": "abcdef"}));
        assert_eq!(cu["requires-python"], ">=3.9");
        assert_eq!(cu["yanked"], "broken build");
        assert_eq!(
            cu["dist-info-metadata"],
            serde_json::json!({"sha256": "0123"})
        );
        assert_eq!(cu["core-metadata"], serde_json::json!({"sha256": "0123"}));
        let plain = &files[1];
        assert_eq!(plain["yanked"], true);
        assert_eq!(plain["core-metadata"], true);
        assert_eq!(plain["hashes"], serde_json::json!({}));
        assert_eq!(doc["versions"], serde_json::json!(["2.5.0", "2.6.0+cu124"]));
        assert_eq!(doc["name"], "torch");
        assert!(!doc.to_string().contains("/whl/cu124"), "{doc}");
    }

    #[test]
    fn json_file_becomes_an_escaped_anchor() {
        let mut u = union(false);
        u.add_member_body(
            serde_json::json!({
                "meta": {"api-version": "1.1"},
                "name": "torch",
                "files": [{
                    "filename": "torch-2.6.0-py3-none-any.whl",
                    "url": "https://files.example/torch-2.6.0-py3-none-any.whl",
                    "hashes": {"md5": "aa", "sha256": "BB"},
                    "requires-python": ">=3.9\"><script>",
                    "yanked": "bad <b>",
                    "core-metadata": {"sha256": "cc"},
                    "upload-time": "2025-01-01T00:00:00Z",
                }, {
                    "filename": "../../etc/passwd",
                    "url": "https://files.example/x",
                }],
            })
            .to_string()
            .as_bytes(),
        )
        .expect("json page");
        let html = rendered(u);
        assert!(
            html.contains(
                "<a href=\"/pypi/pv/simple/torch/torch-2.6.0-py3-none-any.whl#sha256=bb\" \
                 data-requires-python=\"&gt;=3.9&quot;&gt;&lt;script&gt;\" \
                 data-yanked=\"bad &lt;b&gt;\" data-core-metadata=\"sha256=cc\" \
                 data-dist-info-metadata=\"sha256=cc\" \
                 data-upload-time=\"2025-01-01T00:00:00Z\">torch-2.6.0-py3-none-any.whl</a>"
            ),
            "{html}"
        );
        assert!(!html.contains("passwd"), "{html}");
        assert!(!html.contains("files.example"), "{html}");
        assert!(!html.contains("<script>"), "{html}");
    }

    #[test]
    fn first_member_wins_a_filename_and_order_is_member_then_upstream() {
        let mut u = union(false);
        u.add_member_body(
            br#"<a href="https://a/b-1.0.tar.gz#sha256=aa">b</a><a href="https://a/a-1.0.tar.gz#sha256=aa">a</a>"#,
        )
        .unwrap();
        u.add_member_body(
            br#"<a href="https://c/c-1.0.tar.gz#sha256=cc">c</a><a href="https://c/b-1.0.tar.gz#sha256=cc">b</a>"#,
        )
        .unwrap();
        let html = rendered(u);
        let at = |needle: &str| {
            html.find(needle)
                .unwrap_or_else(|| panic!("{needle}: {html}"))
        };
        assert!(at("b-1.0.tar.gz#sha256=aa") < at("a-1.0.tar.gz#sha256=aa"));
        assert!(at("a-1.0.tar.gz#sha256=aa") < at("c-1.0.tar.gz#sha256=cc"));
        assert!(!html.contains("b-1.0.tar.gz#sha256=cc"), "{html}");
    }

    #[test]
    fn a_page_that_is_no_index_is_refused_and_an_empty_one_contributes() {
        let mut u = union(true);
        assert!(u.add_member_body(b"\x00\x01binary").is_err());
        assert!(u.add_member_body(br#"{"files": "nope"}"#).is_err());
        assert!(!u.contributed());
        u.add_member_body(br#"{"meta": {}, "name": "torch", "files": []}"#)
            .unwrap();
        assert!(u.contributed());
    }

    /// `gpg-sig` and PEP 740 `provenance` survive a change of form in both
    /// directions, as they do on the same-form paths.
    #[test]
    fn gpg_sig_and_provenance_cross_forms() {
        let mut u = union(true);
        u.add_member_body(
            br#"<a href="https://h/p-1.0.tar.gz#sha256=aa" data-gpg-sig="false" data-provenance="https://h/p-1.0.tar.gz.provenance">p</a>"#,
        )
        .unwrap();
        let doc: serde_json::Value = serde_json::from_str(&rendered(u)).unwrap();
        assert_eq!(doc["files"][0]["gpg-sig"], false, "{doc}");
        assert_eq!(
            doc["files"][0]["provenance"],
            "https://h/p-1.0.tar.gz.provenance"
        );

        let mut u = union(false);
        u.add_member_body(
            serde_json::json!({"meta": {}, "name": "p", "files": [{
                "filename": "p-1.0.tar.gz", "url": "https://h/p-1.0.tar.gz",
                "hashes": {}, "gpg-sig": true, "provenance": "https://h/prov",
            }]})
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        let html = rendered(u);
        assert!(html.contains(" data-gpg-sig=\"true\""), "{html}");
        assert!(
            html.contains(" data-provenance=\"https://h/prov\""),
            "{html}"
        );
    }

    /// PEP 700 makes `size` mandatory from `1.1`: a page with a file
    /// converted from HTML, which has none, declares `1.0`.
    #[test]
    fn api_version_is_1_1_only_when_every_file_has_a_size() {
        let sized = br#"{"meta": {}, "name": "p", "files": [{"filename": "p-1.0.tar.gz", "url": "u", "hashes": {}, "size": 3}]}"#;
        let mut u = union(true);
        u.add_member_body(sized).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&rendered(u)).unwrap();
        assert_eq!(doc["meta"]["api-version"], "1.1");

        let mut u = union(true);
        u.add_member_body(sized).unwrap();
        u.add_member_body(br#"<a href="https://h/p-2.0.tar.gz">p</a>"#)
            .unwrap();
        let doc: serde_json::Value = serde_json::from_str(&rendered(u)).unwrap();
        assert_eq!(doc["meta"]["api-version"], "1.0", "{doc}");
    }

    /// A version a member's own filters took out of its page is left out of
    /// every lower member's contribution, the member's other versions not.
    #[test]
    fn a_withheld_version_is_not_listed_from_a_lower_member() {
        let mut u = union(false);
        let unfiltered = br#"<a href="https://a/p-2.0-py3-none-any.whl">x</a><a href="https://a/p-1.0.tar.gz">y</a>"#;
        let filtered = br#"<a href="https://a/p-1.0.tar.gz">y</a>"#;
        u.add_member_body(filtered).unwrap();
        u.withhold(unfiltered, filtered);
        u.add_member_body(
            br#"<a href="https://b/p-2.0.tar.gz">z</a><a href="https://b/p-1.0-py3-none-any.whl">w</a>"#,
        )
        .unwrap();
        let html = rendered(u);
        assert!(!html.contains("p-2.0"), "{html}");
        assert!(html.contains(">p-1.0.tar.gz<"), "{html}");
        assert!(html.contains(">p-1.0-py3-none-any.whl<"), "{html}");
    }

    #[test]
    fn only_pypi_virtuals_and_true_opt_in() {
        assert!(applies_to("virtual", "pypi"));
        assert!(!applies_to("remote", "pypi"));
        assert!(!applies_to("virtual", "npm"));
        assert!(opted_in(Some(" TRUE ")));
        for off in [None, Some("false"), Some("1"), Some("")] {
            assert!(!opted_in(off), "{off:?}");
        }
    }
}

/// Router-level tests: a PyPI Virtual over wiremock Remote members (#6748).
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod router_tests {
    use axum::http::{header, HeaderMap, StatusCode};
    use axum::Router;
    use uuid::Uuid;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::api::handlers::proxy_helpers;
    use crate::api::handlers::test_db_helpers as tdh;

    const PEP691: &str = "application/vnd.pypi.simple.v1+json";

    struct Rig {
        fx: tdh::Fixture,
        app: Router,
        members: Vec<(Uuid, String, std::path::PathBuf)>,
    }

    impl Rig {
        /// A PyPI Virtual over one Remote member per upstream, in priority
        /// order, with the union on when `union` is set.
        async fn new(upstreams: &[&MockServer], union: bool) -> Option<Self> {
            Self::with_age_gate(upstreams, union, false).await
        }

        /// [`Self::new`], with the download age gate service on the state.
        async fn with_age_gate(
            upstreams: &[&MockServer],
            union: bool,
            age_gate: bool,
        ) -> Option<Self> {
            let fx = tdh::Fixture::setup("virtual", "pypi").await?;
            let mut members = Vec::new();
            for (i, upstream) in upstreams.iter().enumerate() {
                let member = tdh::create_repo(&fx.pool, "remote", "pypi").await;
                sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
                    .bind(upstream.uri())
                    .bind(member.0)
                    .execute(&fx.pool)
                    .await
                    .expect("point the member at wiremock");
                tdh::link_virtual_member(&fx.pool, fx.repo_id, member.0, i as i32 + 2).await;
                tdh::grant_repo_access(&fx.pool, member.0, fx.user_id).await;
                members.push(member);
            }
            if union {
                set_config(&fx.pool, fx.repo_id, super::CONFIG_KEY, "true").await;
            }
            let storage_path = fx.storage_dir.to_str().unwrap().to_string();
            let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
            let state = if age_gate {
                tdh::build_state_with_proxy_and_age_gate(fx.pool.clone(), &storage_path, proxy)
            } else {
                tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy)
            };
            let auth = tdh::make_auth(fx.user_id, &fx.username);
            let app = tdh::router_with_auth(super::super::router(), state, auth);
            Some(Self { fx, app, members })
        }

        async fn get(
            &self,
            project: &str,
            accept: Option<&str>,
        ) -> (StatusCode, String, HeaderMap) {
            let mut req = tdh::get(format!("/{}/simple/{project}/", self.fx.repo_key));
            if let Some(accept) = accept {
                req.headers_mut()
                    .insert(header::ACCEPT, accept.parse().unwrap());
            }
            let (status, body, headers) = tdh::send_with_headers(self.app.clone(), req).await;
            (status, String::from_utf8_lossy(&body).into_owned(), headers)
        }

        /// GET a path under the Virtual: `(status, body)`.
        async fn fetch(&self, rest: &str) -> (StatusCode, String) {
            let req = tdh::get(format!("/{}{rest}", self.fx.repo_key));
            let (status, body, _) = tdh::send_with_headers(self.app.clone(), req).await;
            (status, String::from_utf8_lossy(&body).into_owned())
        }

        async fn teardown(self) {
            for (id, _, dir) in &self.members {
                let _ = sqlx::query("DELETE FROM repository_config WHERE repository_id = $1")
                    .bind(id)
                    .execute(&self.fx.pool)
                    .await;
                tdh::cleanup_member_repo(&self.fx.pool, *id, dir).await;
            }
            let _ = sqlx::query("DELETE FROM repository_config WHERE repository_id = $1")
                .bind(self.fx.repo_id)
                .execute(&self.fx.pool)
                .await;
            self.fx.teardown().await;
        }
    }

    async fn set_config(pool: &sqlx::PgPool, repo_id: Uuid, key: &str, value: &str) {
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) VALUES ($1, $2, $3) \
             ON CONFLICT (repository_id, key) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(repo_id)
        .bind(key)
        .bind(value)
        .execute(pool)
        .await
        .expect("set repository_config");
    }

    /// Serve `html` for `project`, and `json` instead when the proxy asks
    /// for PEP 691.
    async fn page(server: &MockServer, project: &str, html: &str, json: Option<serde_json::Value>) {
        let route = format!("/simple/{project}/");
        if let Some(json) = json {
            Mock::given(method("GET"))
                .and(path(route.clone()))
                .and(|req: &wiremock::Request| {
                    req.headers
                        .get("accept")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|v| v.contains("json"))
                })
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", PEP691)
                        .set_body_string(json.to_string()),
                )
                .mount(server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/html")
                    .set_body_string(html.to_owned()),
            )
            .mount(server)
            .await;
    }

    fn anchors(files: &[(&str, &str, &str)]) -> String {
        let mut html = String::from("<!DOCTYPE html><html><body>\n");
        for (href, sha, attrs) in files {
            html.push_str(&format!(
                "<a href=\"{href}#sha256={sha}\"{attrs}>{}</a><br/>\n",
                href.rsplit('/').next().unwrap()
            ));
        }
        html.push_str("</body></html>\n");
        html
    }

    fn sha(c: char) -> String {
        c.to_string().repeat(64)
    }

    const PYPI_WHEEL: &str = "torch-2.6.0-cp312-cp312-manylinux_2_28_x86_64.whl";
    const CU124_WHEEL: &str = "torch-2.6.0+cu124-cp312-cp312-linux_x86_64.whl";

    /// The issue's setup: pypi.org first, a PyTorch CUDA index second. Both
    /// members' wheels are listed, each with its own hashes, requires-python,
    /// yanked and core-metadata, on the Virtual's paths, in HTML and JSON.
    #[tokio::test]
    async fn union_lists_every_remote_members_files_6748() {
        let pypi = MockServer::start().await;
        let cu124 = MockServer::start().await;
        let pypi_href = format!("https://files.example/packages/aa/{PYPI_WHEEL}");
        let cu124_href = "/whl/cu124/torch-2.6.0%2Bcu124-cp312-cp312-linux_x86_64.whl";
        page(
            &pypi,
            "torch",
            &anchors(&[(
                &pypi_href,
                &sha('a'),
                &format!(
                    " data-requires-python=\"&gt;=3.9\" data-core-metadata=\"sha256={}\"",
                    sha('b')
                ),
            )]),
            Some(serde_json::json!({
                "meta": {"api-version": "1.4", "_last-serial": 1},
                "name": "torch",
                "versions": ["2.6.0"],
                "files": [{
                    "filename": PYPI_WHEEL,
                    "url": pypi_href,
                    "hashes": {"sha256": sha('a')},
                    "requires-python": ">=3.9",
                    "core-metadata": {"sha256": sha('b')},
                    "upload-time": "2025-01-29T17:00:00.000000Z",
                    "size": 10,
                }],
            })),
        )
        .await;
        page(
            &cu124,
            "torch",
            &anchors(&[(
                cu124_href,
                &sha('c'),
                &format!(
                    " data-requires-python=\"&gt;=3.9\" data-yanked=\"broken build\" \
                     data-core-metadata=\"sha256={}\"",
                    sha('d')
                ),
            )]),
            None,
        )
        .await;
        let Some(rig) = Rig::new(&[&pypi, &cu124], true).await else {
            return;
        };
        let key = rig.fx.repo_key.clone();
        let (html_status, html, _) = rig.get("torch", None).await;
        let (json_status, json, json_headers) = rig.get("torch", Some(PEP691)).await;
        rig.teardown().await;

        // The download walk resolves the listed name in the member's own
        // index: the wheel and its PEP 658 metadata by the `%2B` href.
        let cu124_index = anchors(&[(
            cu124_href,
            &sha('c'),
            &format!(" data-core-metadata=\"sha256={}\"", sha('d')),
        )]);
        let base = format!("{}/simple/torch/", cu124.uri());
        for name in [CU124_WHEEL.to_owned(), format!("{CU124_WHEEL}.metadata")] {
            let (url, _) =
                super::super::locate_in_simple_index(cu124_index.as_bytes(), &name, Some(&base));
            let suffix = name.strip_prefix(CU124_WHEEL).unwrap();
            assert_eq!(
                url,
                Some(format!("{}{cu124_href}{suffix}", cu124.uri())),
                "{name}"
            );
        }

        assert_eq!(html_status, StatusCode::OK, "{html}");
        let pypi_at = html
            .find(&format!(
                "href=\"/pypi/{key}/simple/torch/{PYPI_WHEEL}#sha256={}\"",
                sha('a')
            ))
            .unwrap_or_else(|| panic!("the pypi.org wheel: {html}"));
        let cu_at = html
            .find(&format!(
                "href=\"/pypi/{key}/simple/torch/torch-2.6.0%2Bcu124-cp312-cp312-linux_x86_64.whl#sha256={}\"",
                sha('c')
            ))
            .unwrap_or_else(|| panic!("#6748: the CUDA index's wheel is listed too: {html}"));
        assert!(pypi_at < cu_at, "member priority order: {html}");
        assert!(html.contains("data-yanked=\"broken build\""), "{html}");
        assert!(
            html.contains(&format!("data-core-metadata=\"sha256={}\"", sha('b'))),
            "{html}"
        );
        assert!(
            html.contains(&format!(
                "data-core-metadata=\"sha256={}\">{CU124_WHEEL}</a>",
                sha('d')
            )),
            "the decoded name is the anchor text: {html}"
        );
        assert!(html.contains("data-requires-python=\"&gt;=3.9\""), "{html}");
        assert!(
            !html.contains("files.example") && !html.contains("/whl/cu124"),
            "{html}"
        );

        assert_eq!(json_status, StatusCode::OK, "{json}");
        assert!(
            json_headers
                .get(header::CONTENT_TYPE)
                .is_some_and(|v| v.as_bytes().starts_with(PEP691.as_bytes())),
            "{json_headers:?}"
        );
        let doc: serde_json::Value = serde_json::from_str(&json).expect("PEP 691 JSON");
        let files = doc["files"].as_array().expect("files");
        let names: Vec<&str> = files
            .iter()
            .filter_map(|f| f["filename"].as_str())
            .collect();
        assert_eq!(names, vec![PYPI_WHEEL, CU124_WHEEL], "{doc}");
        assert_eq!(
            files[0]["url"],
            format!("/pypi/{key}/simple/torch/{PYPI_WHEEL}")
        );
        assert_eq!(files[0]["hashes"]["sha256"], sha('a'));
        assert_eq!(files[0]["core-metadata"]["sha256"], sha('b'));
        assert_eq!(files[0]["upload-time"], "2025-01-29T17:00:00.000000Z");
        assert_eq!(
            files[1]["url"],
            format!("/pypi/{key}/simple/torch/{CU124_WHEEL}")
        );
        assert_eq!(files[1]["hashes"]["sha256"], sha('c'));
        assert_eq!(files[1]["requires-python"], ">=3.9");
        assert_eq!(files[1]["yanked"], "broken build");
        assert_eq!(doc["versions"], serde_json::json!(["2.6.0", "2.6.0+cu124"]));
    }

    /// A filename two members list appears once, with the higher-priority
    /// member's entry, and the page follows the member order. Swapping the
    /// priorities swaps the winner, in HTML and in JSON.
    #[tokio::test]
    async fn union_dedupes_by_filename_member_priority_wins_6748() {
        let first = MockServer::start().await;
        let second = MockServer::start().await;
        let shared = "dup-1.0-py3-none-any.whl";
        let only_first = "dup-0.9-py3-none-any.whl";
        let only_second = "dup-1.1-py3-none-any.whl";
        let json_of = |files: &[(&str, char)]| {
            serde_json::json!({
                "meta": {"api-version": "1.1"},
                "name": "dup",
                "files": files.iter().map(|(f, c)| serde_json::json!({
                    "filename": f, "url": format!("https://up.example/{f}"),
                    "hashes": {"sha256": sha(*c)},
                })).collect::<Vec<_>>(),
            })
        };
        for (server, files) in [
            (&first, [(shared, 'a'), (only_first, 'a')]),
            (&second, [(only_second, 'b'), (shared, 'b')]),
        ] {
            let hrefs: Vec<(String, String)> = files
                .iter()
                .map(|(f, c)| (format!("https://up.example/{f}"), sha(*c)))
                .collect();
            let html = anchors(
                &hrefs
                    .iter()
                    .map(|(h, s)| (h.as_str(), s.as_str(), ""))
                    .collect::<Vec<_>>(),
            );
            page(server, "dup", &html, Some(json_of(&files))).await;
        }
        let Some(rig) = Rig::new(&[&first, &second], true).await else {
            return;
        };
        let (status, html, _) = rig.get("dup", None).await;
        // Second member first now.
        sqlx::query(
            "UPDATE virtual_repo_members SET priority = 1 \
             WHERE virtual_repo_id = $1 AND member_repo_id = $2",
        )
        .bind(rig.fx.repo_id)
        .bind(rig.members[1].0)
        .execute(&rig.fx.pool)
        .await
        .expect("re-rank");
        let (swapped_status, swapped, _) = rig.get("dup", Some(PEP691)).await;
        rig.teardown().await;

        assert_eq!(status, StatusCode::OK, "{html}");
        assert_eq!(html.matches(&format!(">{shared}</a>")).count(), 1, "{html}");
        let at = |needle: String| {
            html.find(&needle)
                .unwrap_or_else(|| panic!("{needle}: {html}"))
        };
        let shared_at = at(format!("{shared}#sha256={}", sha('a')));
        let first_only_at = at(format!("{only_first}#sha256={}", sha('a')));
        let second_only_at = at(format!("{only_second}#sha256={}", sha('b')));
        assert!(
            shared_at < first_only_at && first_only_at < second_only_at,
            "{html}"
        );
        assert!(
            !html.contains(&format!("{shared}#sha256={}", sha('b'))),
            "{html}"
        );

        assert_eq!(swapped_status, StatusCode::OK, "{swapped}");
        let doc: serde_json::Value = serde_json::from_str(&swapped).expect("json");
        let files: Vec<(String, String)> = doc["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                (
                    f["filename"].as_str().unwrap().to_owned(),
                    f["hashes"]["sha256"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            files,
            vec![
                (only_second.to_owned(), sha('b')),
                (shared.to_owned(), sha('b')),
                (only_first.to_owned(), sha('a')),
            ],
            "{doc}"
        );
        assert_eq!(doc["versions"], serde_json::json!(["0.9", "1.0", "1.1"]));
    }

    /// A member that errors or misses the member deadline is left out: the
    /// others are served, marked partial and uncacheable. With no member able
    /// to answer, the page is a retryable 503.
    #[tokio::test]
    async fn union_serves_the_other_members_when_one_is_down_6748() {
        let down = MockServer::start().await;
        let slow = MockServer::start().await;
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&down)
            .await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/html")
                    .set_body_string(anchors(&[("https://s/ok-1.0.tar.gz", &sha('s'), "")]))
                    .set_delay(std::time::Duration::from_secs(5)),
            )
            .mount(&slow)
            .await;
        page(
            &up,
            "ok",
            &anchors(&[("https://u/ok-2.0.tar.gz", &sha('u'), "")]),
            None,
        )
        .await;
        let Some(rig) = Rig::new(&[&down, &slow, &up], true).await else {
            return;
        };
        let (status, html, headers) =
            crate::api::handlers::proxy_helpers::with_virtual_member_deadline(
                std::time::Duration::from_millis(500),
                rig.get("ok", None),
            )
            .await;
        // Only the failing members left.
        sqlx::query("DELETE FROM virtual_repo_members WHERE member_repo_id = $1")
            .bind(rig.members[2].0)
            .execute(&rig.fx.pool)
            .await
            .expect("drop the healthy member");
        let (none_status, none_body, none_headers) =
            crate::api::handlers::proxy_helpers::with_virtual_member_deadline(
                std::time::Duration::from_millis(500),
                rig.get("ok", None),
            )
            .await;
        let down_key = rig.members[0].1.clone();
        let slow_key = rig.members[1].1.clone();
        rig.teardown().await;

        assert_eq!(status, StatusCode::OK, "{html}");
        assert!(
            html.contains(&format!("ok-2.0.tar.gz#sha256={}", sha('u'))),
            "{html}"
        );
        let partial = headers
            .get(crate::api::handlers::proxy_helpers::PARTIAL_MEMBERS_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert_eq!(partial, format!("{down_key},{slow_key}"), "{headers:?}");
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "a partial page is never cached as the complete one"
        );
        assert!(headers.get(header::ETAG).is_none(), "{headers:?}");

        assert_eq!(none_status, StatusCode::SERVICE_UNAVAILABLE, "{none_body}");
        assert!(
            none_headers.contains_key(header::RETRY_AFTER),
            "{none_headers:?}"
        );
    }

    /// The hosted-ownership guard (#1600, #2311, #2937) applies to every
    /// Remote member of the union: for a name a higher-priority local member
    /// owns, each Remote adds only platform wheels of versions the local
    /// ships, never a version of its own.
    #[tokio::test]
    async fn union_keeps_the_hosted_ownership_guard_6748() {
        let a = MockServer::start().await;
        let b = MockServer::start().await;
        page(
            &a,
            "ownedpkg",
            &anchors(&[
                ("https://a/ownedpkg-9.9-py3-none-any.whl", &sha('a'), ""),
                (
                    "https://a/ownedpkg-1.0-cp312-cp312-win_amd64.whl",
                    &sha('a'),
                    "",
                ),
            ]),
            None,
        )
        .await;
        page(
            &b,
            "ownedpkg",
            &anchors(&[
                ("https://b/ownedpkg-99.0-py3-none-any.whl", &sha('b'), ""),
                (
                    "https://b/ownedpkg-1.0-cp312-cp312-macosx_11_0_arm64.whl",
                    &sha('b'),
                    "",
                ),
            ]),
            None,
        )
        .await;
        let Some(rig) = Rig::new(&[&a, &b], true).await else {
            return;
        };
        let local = tdh::create_repo(&rig.fx.pool, "local", "pypi").await;
        tdh::link_virtual_member(&rig.fx.pool, rig.fx.repo_id, local.0, 1).await;
        tdh::grant_repo_access(&rig.fx.pool, local.0, rig.fx.user_id).await;
        let owned = "ownedpkg-1.0-cp312-cp312-manylinux_2_28_x86_64.whl";
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key, uploaded_by) \
             VALUES ($1, $2, 'ownedpkg', '1.0', 1, $3, 'application/zip', $2, $4)",
        )
        .bind(local.0)
        .bind(owned)
        .bind(sha('l'))
        .bind(rig.fx.user_id)
        .execute(&rig.fx.pool)
        .await
        .expect("seed the local owner");
        let (status, html, _) = rig.get("ownedpkg", None).await;
        let (json_status, json, _) = rig.get("ownedpkg", Some(PEP691)).await;
        tdh::cleanup_member_repo(&rig.fx.pool, local.0, &local.2).await;
        rig.teardown().await;

        assert_eq!(status, StatusCode::OK, "{html}");
        for listed in [
            owned,
            "ownedpkg-1.0-cp312-cp312-win_amd64.whl",
            "ownedpkg-1.0-cp312-cp312-macosx_11_0_arm64.whl",
        ] {
            assert!(html.contains(listed), "{listed}: {html}");
        }
        for withheld in ["ownedpkg-9.9", "ownedpkg-99.0"] {
            assert!(!html.contains(withheld), "{withheld}: {html}");
        }
        assert_eq!(json_status, StatusCode::OK, "{json}");
        let doc: serde_json::Value = serde_json::from_str(&json).expect("json");
        let mut names: Vec<&str> = doc["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f["filename"].as_str())
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            vec![
                "ownedpkg-1.0-cp312-cp312-macosx_11_0_arm64.whl",
                owned,
                "ownedpkg-1.0-cp312-cp312-win_amd64.whl",
            ],
            "{doc}"
        );
    }

    /// Without the opt-in the Virtual keeps today's first match.
    #[tokio::test]
    async fn without_the_opt_in_the_first_remote_still_answers_6748() {
        let first = MockServer::start().await;
        let second = MockServer::start().await;
        page(
            &first,
            "solo",
            &anchors(&[("https://f/solo-1.0.tar.gz", &sha('f'), "")]),
            None,
        )
        .await;
        page(
            &second,
            "solo",
            &anchors(&[("https://s/solo-2.0.tar.gz", &sha('s'), "")]),
            None,
        )
        .await;
        let Some(rig) = Rig::new(&[&first, &second], false).await else {
            return;
        };
        let (status, html, headers) = rig.get("solo", None).await;
        rig.teardown().await;

        assert_eq!(status, StatusCode::OK, "{html}");
        assert!(html.contains("solo-1.0.tar.gz"), "{html}");
        assert!(!html.contains("solo-2.0.tar.gz"), "{html}");
        assert!(headers.get(header::ETAG).is_some(), "{headers:?}");
    }

    /// A member page that is no simple index fails the union with `502`
    /// naming the member, or, with `virtual_metadata_partial`, leaves the
    /// member out of a partial page (#6748).
    #[tokio::test]
    async fn union_member_with_an_unreadable_page_502s_or_goes_partial_6748() {
        let broken = MockServer::start().await;
        let good = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/html")
                    .set_body_bytes(&b"\x00\x01\x02 not an index"[..]),
            )
            .mount(&broken)
            .await;
        page(
            &good,
            "mixed",
            &anchors(&[("https://g/mixed-1.0.tar.gz", &sha('g'), "")]),
            None,
        )
        .await;
        let Some(rig) = Rig::new(&[&broken, &good], true).await else {
            return;
        };
        let (strict_status, strict_body, _) = rig.get("mixed", None).await;
        set_config(
            &rig.fx.pool,
            rig.fx.repo_id,
            proxy_helpers::VIRTUAL_METADATA_PARTIAL_CONFIG_KEY,
            "true",
        )
        .await;
        let (status, html, headers) = rig.get("mixed", None).await;
        let broken_key = rig.members[0].1.clone();
        rig.teardown().await;

        assert_eq!(strict_status, StatusCode::BAD_GATEWAY, "{strict_body}");
        assert!(strict_body.contains(&broken_key), "{strict_body}");
        assert_eq!(status, StatusCode::OK, "{html}");
        assert!(html.contains("mixed-1.0.tar.gz"), "{html}");
        assert_eq!(
            headers
                .get(proxy_helpers::PARTIAL_MEMBERS_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some(broken_key.as_str()),
            "{headers:?}"
        );
        assert!(headers.get(header::ETAG).is_none(), "{headers:?}");
    }

    /// A member under the hosted-ownership guard whose page is unreadable
    /// fails the union too, instead of counting as an empty listing that
    /// makes the page complete and cacheable (#6748).
    #[tokio::test]
    async fn unreadable_page_under_the_ownership_guard_is_a_failure_6748() {
        let broken = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/html")
                    .set_body_bytes(&b"\x00\x01\x02 not an index"[..]),
            )
            .mount(&broken)
            .await;
        let Some(rig) = Rig::new(&[&broken], true).await else {
            return;
        };
        let local = tdh::create_repo(&rig.fx.pool, "local", "pypi").await;
        tdh::link_virtual_member(&rig.fx.pool, rig.fx.repo_id, local.0, 1).await;
        tdh::grant_repo_access(&rig.fx.pool, local.0, rig.fx.user_id).await;
        let owned = "guarded-1.0-py3-none-any.whl";
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key, uploaded_by) \
             VALUES ($1, $2, 'guarded', '1.0', 1, $3, 'application/zip', $2, $4)",
        )
        .bind(local.0)
        .bind(owned)
        .bind(sha('l'))
        .bind(rig.fx.user_id)
        .execute(&rig.fx.pool)
        .await
        .expect("seed the local owner");
        let (status, body, headers) = rig.get("guarded", None).await;
        let broken_key = rig.members[0].1.clone();
        tdh::cleanup_member_repo(&rig.fx.pool, local.0, &local.2).await;
        rig.teardown().await;

        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body} {headers:?}");
        assert!(body.contains(&broken_key), "{body}");
    }

    /// The union waits on the buffered-metadata budget once, before it reads
    /// any member, and never again while it holds that reservation (#4129).
    /// A large reservation queued while the union is between members must
    /// neither block the next member nor be blocked for good.
    #[tokio::test]
    async fn union_never_waits_on_the_budget_between_members_6748() {
        let first = MockServer::start().await;
        let second = MockServer::start().await;
        for (server, file) in [(&first, "b-1.0.tar.gz"), (&second, "b-2.0.tar.gz")] {
            page(
                server,
                "b",
                &anchors(&[(&format!("https://u/{file}"), &sha('b'), "")]),
                None,
            )
            .await;
        }
        let Some(rig) = Rig::new(&[&first, &second], true).await else {
            return;
        };
        let max = proxy_helpers::LARGE_METADATA_MAX_BYTES;
        let budget: &'static proxy_helpers::ProxyMetadataBudget =
            Box::leak(Box::new(proxy_helpers::ProxyMetadataBudget::new(2 * max)));
        let storage_path = rig.fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(rig.fx.pool.clone(), &storage_path);
        let wait = std::time::Duration::from_secs(10);

        let mut union = super::RemoteUnion::new(budget, &rig.fx.repo_key, "b", false).await;
        let mut read = Vec::new();
        for (i, (id, key, _)) in rig.members.iter().enumerate() {
            if i == 1 {
                // Between members: a reservation of the whole budget queues
                // behind what the union holds.
                let queued = tokio::spawn(async move { drop(budget.reserve(2 * max).await) });
                tokio::task::yield_now().await;
                read.push(Some(queued));
            }
            let upstream = if i == 0 { first.uri() } else { second.uri() };
            let fetched = tokio::time::timeout(
                wait,
                union.fetch_member(&proxy, *id, key, &upstream, "simple/b/"),
            )
            .await
            .expect("the next member is read without waiting on the budget")
            .expect("within the member deadline")
            .unwrap_or_else(|_| panic!("member {key} answers"));
            union.add_member_body(&fetched.0).expect("a simple page");
        }
        let html = String::from_utf8(union.render().to_vec()).expect("utf-8");
        let queued = read.pop().flatten().expect("queued reservation");
        let released = tokio::time::timeout(wait, queued).await;
        rig.teardown().await;

        assert!(
            html.contains("b-1.0.tar.gz") && html.contains("b-2.0.tar.gz"),
            "{html}"
        );
        assert!(
            matches!(released, Ok(Ok(()))),
            "the queued reservation runs once the union is rendered"
        );
        assert_eq!(budget.available_bytes(), 2 * max, "all budget returned");
    }

    /// A version a higher-priority member's age gate withholds is not listed
    /// from a lower member either: the download walk asks the gated member
    /// first and answers 451 there. Each listed file must get past the gate.
    /// The upstreams are loopback, so a file the walk reaches on the ungated
    /// member stops at the SSRF check on its download URL, never at a 451.
    #[tokio::test]
    async fn union_lists_no_version_a_higher_members_gate_withholds_6748() {
        let gated = MockServer::start().await;
        let plain = MockServer::start().await;
        let young = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let wheel = "agegated-1.0.0-py3-none-any.whl";
        let older = "agegated-0.9.0-py3-none-any.whl";
        page(
            &gated,
            "agegated",
            &anchors(&[(
                &format!("https://g.example/{wheel}"),
                &sha('g'),
                &format!(" data-upload-time=\"{young}\""),
            )]),
            None,
        )
        .await;
        page(
            &plain,
            "agegated",
            &anchors(&[
                (&format!("https://p.example/{wheel}"), &sha('p'), ""),
                (&format!("https://p.example/{older}"), &sha('p'), ""),
            ]),
            None,
        )
        .await;
        let Some(rig) = Rig::with_age_gate(&[&gated, &plain], true, true).await else {
            return;
        };
        sqlx::query(
            "UPDATE repositories SET age_gate_enabled = true, age_gate_min_age_days = 7 \
             WHERE id = $1",
        )
        .bind(rig.members[0].0)
        .execute(&rig.fx.pool)
        .await
        .expect("gate the first member");
        let (status, html, _) = rig.get("agegated", None).await;
        let (json_status, json, _) = rig.get("agegated", Some(PEP691)).await;
        let mut downloads = Vec::new();
        for file in [wheel, older] {
            if html.contains(file) || json.contains(file) {
                downloads.push((file, rig.fetch(&format!("/simple/agegated/{file}")).await));
            }
        }
        let direct = rig.fetch(&format!("/simple/agegated/{wheel}")).await;
        rig.teardown().await;

        assert_eq!(status, StatusCode::OK, "{html}");
        assert_eq!(json_status, StatusCode::OK, "{json}");
        for page in [&html, &json] {
            assert!(page.contains(older), "{page}");
            assert!(
                !page.contains(wheel),
                "withheld by the gated member: {page}"
            );
        }
        assert_eq!(direct.0.as_u16(), 451, "the walk refuses it: {}", direct.1);
        for (file, (status, body)) in downloads {
            assert_ne!(status.as_u16(), 451, "{file} is listed but gated: {body}");
        }
    }
}
