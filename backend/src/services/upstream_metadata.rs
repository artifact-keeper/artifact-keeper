//! Upstream publish-time metadata for age-gate decisions.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use chrono::{DateTime, NaiveDateTime, Utc};
use reqwest::Client;
use uuid::Uuid;

use crate::error::{AppError, Result};
use crate::formats::pypi::{Pep440Key, PypiHandler};
use crate::services::http_client;
use crate::services::upstream_tracing::send_upstream;

const PYPI_CACHE_TTL: Duration = Duration::from_secs(60);

/// Hard ceiling on distinct `(repository, project)` publish-time entries held
/// in process. Each entry is small (one version->timestamp map), but the key
/// space is attacker-influenced — any project name requested through an
/// age-gated repo creates one — so growth must be bounded (#1607 lesson).
/// At the cap, expired entries are dropped first; if everything is somehow
/// still fresh, the map is cleared: a rare burst of cache misses is cheaper
/// than unbounded memory.
const PYPI_CACHE_MAX_ENTRIES: usize = 4096;

type PublishTimeMap = HashMap<String, DateTime<Utc>>;

/// How long a failed Warehouse JSON fetch is remembered.
const PYPI_FAILURE_TTL: Duration = Duration::from_secs(15);

/// Upload times from a PyPI Warehouse JSON document: per version (its earliest
/// file) and per filename.
#[derive(Clone, Default, Debug)]
pub struct PypiUploadTimes {
    pub versions: HashMap<String, DateTime<Utc>>,
    pub files: HashMap<String, DateTime<Utc>>,
}

/// What a project's Warehouse JSON document says about when things were
/// published.
#[derive(Clone, Debug, Default)]
pub struct PypiReleaseTimes {
    /// Release (as Warehouse spells it) -> its earliest file.
    pub versions: PublishTimeMap,
    /// Filename -> its own upload time.
    pub files: PublishTimeMap,
    /// Releases whose entries name their files, so that a file missing from
    /// [`Self::files`] is really not dated by this document.
    pub releases_naming_files: HashSet<String>,
    /// Those releases and their times by PEP 440 version, from [`Self::indexed`], so
    /// that a lookup parses one version however many releases there are. A listing
    /// looks up every file, and an upstream with no times misses on all of them.
    pub(crate) release_keys_naming_files: BTreeSet<Pep440Identity>,
    pub(crate) version_times_by_key: BTreeMap<Pep440Identity, DateTime<Utc>>,
}

/// What groups a version's spellings: its PEP 440 key, or the spelling itself when
/// it does not parse. Epoch, pre, post, dev and local segments all count, so this
/// never joins two different versions.
pub(crate) type Pep440Identity = std::result::Result<Pep440Key, String>;

pub(crate) fn pep440_identity(version: &str) -> Pep440Identity {
    PypiHandler::pep440_sort_key(version).ok_or_else(|| version.to_string())
}

impl PypiReleaseTimes {
    /// Build the by-version indexes. A version's time under several spellings is the
    /// youngest, so that no spelling is more permissive than another.
    pub(crate) fn indexed(mut self) -> Self {
        self.release_keys_naming_files = self
            .releases_naming_files
            .iter()
            .map(|release| pep440_identity(release))
            .collect();
        for (version, time) in &self.versions {
            let entry = self
                .version_times_by_key
                .entry(pep440_identity(version))
                .or_insert(*time);
            *entry = (*entry).max(*time);
        }
        self
    }

    /// Whether the release of `identity` names its files.
    pub(crate) fn release_names_files(&self, identity: &Pep440Identity) -> bool {
        self.release_keys_naming_files.contains(identity)
    }

    /// The time of a version: its exact spelling, or else any equal one.
    pub(crate) fn version_time(
        &self,
        version: &str,
        identity: &Pep440Identity,
    ) -> Option<DateTime<Utc>> {
        self.versions
            .get(version)
            .or_else(|| self.version_times_by_key.get(identity))
            .copied()
    }
}

impl From<&PublishTimeMap> for PypiReleaseTimes {
    /// Version-level times only, as from a document that names no files.
    fn from(versions: &PublishTimeMap) -> Self {
        Self {
            versions: versions.clone(),
            ..Self::default()
        }
        .indexed()
    }
}

#[derive(Clone)]
struct CacheEntry {
    /// `None` remembers a failed fetch.
    times: Option<PypiReleaseTimes>,
    fetched_at: Instant,
}

impl CacheEntry {
    fn is_fresh(&self) -> bool {
        let ttl = if self.times.is_some() {
            PYPI_CACHE_TTL
        } else {
            PYPI_FAILURE_TTL
        };
        is_pypi_cache_fresh(self.fetched_at.elapsed(), ttl)
    }
}

/// In-process cache for PyPI Warehouse JSON publish times.
#[derive(Default)]
pub struct UpstreamMetadataCache {
    pypi: RwLock<HashMap<(Uuid, String), CacheEntry>>,
}

impl UpstreamMetadataCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse npm packument JSON `time` map into version -> published_at.
    pub fn parse_npm_publish_times(packument: &serde_json::Value) -> PublishTimeMap {
        let mut map = PublishTimeMap::new();
        let Some(time_obj) = packument.get("time").and_then(|t| t.as_object()) else {
            return map;
        };
        for (version, ts) in time_obj {
            if version == "created" || version == "modified" {
                continue;
            }
            if let Some(parsed) = parse_iso_timestamp(ts) {
                map.insert(version.clone(), parsed);
            }
        }
        map
    }

    /// Fetch PyPI Warehouse JSON and extract upload times per version.
    pub async fn fetch_pypi_publish_times(
        &self,
        client: &Client,
        repo_id: Uuid,
        upstream_url: &str,
        project: &str,
    ) -> Result<PublishTimeMap> {
        self.fetch_pypi_release_times(client, repo_id, upstream_url, project)
            .await
            .map(|times| times.versions)
    }

    /// The upload times a listing's Package Age Policy reads, from the same
    /// cached document as [`Self::fetch_pypi_release_times`].
    pub async fn fetch_pypi_upload_times(
        &self,
        client: &Client,
        repo_id: Uuid,
        upstream_url: &str,
        project: &str,
    ) -> Result<PypiUploadTimes> {
        self.fetch_pypi_release_times(client, repo_id, upstream_url, project)
            .await
            .map(|times| PypiUploadTimes {
                versions: times.versions,
                files: times.files,
            })
    }

    /// Fetch PyPI Warehouse JSON and extract upload times per version and per
    /// file. The body is read up to the 128 MiB metadata cap, and a failed
    /// fetch is remembered for [`PYPI_FAILURE_TTL`] so a listing does not ask
    /// a broken upstream again on every request.
    pub async fn fetch_pypi_release_times(
        &self,
        client: &Client,
        repo_id: Uuid,
        upstream_url: &str,
        project: &str,
    ) -> Result<PypiReleaseTimes> {
        let cache_key = pypi_cache_key(repo_id, project);
        match self.get_pypi_cached(&cache_key) {
            Some(Some(cached)) => return Ok(cached),
            Some(None) => {
                return Err(AppError::BadGateway(
                    "PyPI metadata fetch failed recently".to_string(),
                ))
            }
            None => {}
        }
        let fetched = fetch_pypi_release_times_uncached(client, upstream_url, project).await;
        self.set_pypi_cached(cache_key, fetched.as_ref().ok().cloned());
        fetched
    }

    fn get_pypi_cached(&self, key: &(Uuid, String)) -> Option<Option<PypiReleaseTimes>> {
        let guard = self.pypi.read().ok()?;
        let entry = guard.get(key)?;
        entry.is_fresh().then(|| entry.times.clone())
    }

    fn set_pypi_cached(&self, key: (Uuid, String), times: Option<PypiReleaseTimes>) {
        if let Ok(mut guard) = self.pypi.write() {
            if guard.len() >= PYPI_CACHE_MAX_ENTRIES {
                guard.retain(|_, entry| entry.is_fresh());
                if guard.len() >= PYPI_CACHE_MAX_ENTRIES {
                    guard.clear();
                }
            }
            guard.insert(
                key,
                CacheEntry {
                    times,
                    fetched_at: Instant::now(),
                },
            );
        }
    }
}

async fn fetch_pypi_release_times_uncached(
    client: &Client,
    upstream_url: &str,
    project: &str,
) -> Result<PypiReleaseTimes> {
    let url = pypi_json_url(upstream_url, project);
    let response = send_upstream(client.get(&url).header("Accept", "application/json"))
        .await
        .map_err(|e| AppError::BadGateway(format!("PyPI metadata fetch failed: {e}")))?;

    if !response.status().is_success() {
        return Err(AppError::BadGateway(format!(
            "PyPI metadata fetch returned {}",
            response.status()
        )));
    }

    let body: serde_json::Value = http_client::read_json_capped(
        response,
        crate::services::proxy_service::LARGE_METADATA_MAX_BYTES,
    )
    .await
    .map_err(|e| AppError::BadGateway(format!("PyPI metadata parse failed: {e}")))?;

    Ok(parse_pypi_release_times(&body))
}

/// Shared HTTP client for upstream metadata fetches.
pub fn metadata_http_client() -> Result<Client> {
    http_client::base_client_builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| AppError::Internal(format!("HTTP client build failed: {e}")))
}

fn pypi_cache_key(repo_id: Uuid, project: &str) -> (Uuid, String) {
    (repo_id, project.to_ascii_lowercase())
}

fn is_pypi_cache_fresh(elapsed: Duration, ttl: Duration) -> bool {
    elapsed <= ttl
}

/// Build the PyPI Warehouse JSON URL from a simple-index upstream base.
pub fn pypi_json_url(upstream_url: &str, project: &str) -> String {
    let mut base = upstream_url.trim_end_matches('/');
    if let Some(stripped) = base.strip_suffix("/simple") {
        base = stripped;
    }
    format!("{base}/pypi/{project}/json")
}

/// Parse PyPI Warehouse `releases` JSON into times per release and per file.
pub fn parse_pypi_release_times(body: &serde_json::Value) -> PypiReleaseTimes {
    let mut times = PypiReleaseTimes {
        versions: parse_pypi_releases_json(body),
        ..PypiReleaseTimes::default()
    };
    let mut undated = HashSet::new();
    let releases = body.get("releases").and_then(|r| r.as_object());
    for (version, files) in releases.into_iter().flatten() {
        for file in files.as_array().into_iter().flatten() {
            let Some(name) = file.get("filename").and_then(|n| n.as_str()) else {
                continue;
            };
            times.releases_naming_files.insert(version.clone());
            let uploaded = file
                .get("upload_time_iso_8601")
                .or_else(|| file.get("upload_time"))
                .and_then(parse_iso_timestamp);
            // A filename listed twice is as young as its youngest entry, and
            // undated if any entry is.
            match uploaded {
                Some(uploaded) => {
                    let entry = times.files.entry(name.to_string()).or_insert(uploaded);
                    *entry = (*entry).max(uploaded);
                }
                None => {
                    undated.insert(name.to_string());
                }
            }
        }
    }
    times.files.retain(|name, _| !undated.contains(name));
    times.indexed()
}

/// Parse PyPI Warehouse `releases` JSON into version -> earliest upload time.
pub fn parse_pypi_releases_json(body: &serde_json::Value) -> PublishTimeMap {
    let mut map = PublishTimeMap::new();
    let Some(releases) = body.get("releases").and_then(|r| r.as_object()) else {
        return map;
    };
    for (version, files) in releases {
        let Some(arr) = files.as_array() else {
            continue;
        };
        let mut earliest: Option<DateTime<Utc>> = None;
        for file in arr {
            let ts = file
                .get("upload_time_iso_8601")
                .or_else(|| file.get("upload_time"))
                .and_then(parse_iso_timestamp);
            if let Some(parsed) = ts {
                earliest = Some(match earliest {
                    Some(existing) if existing <= parsed => existing,
                    _ => parsed,
                });
            }
        }
        if let Some(ts) = earliest {
            map.insert(version.clone(), ts);
        }
    }
    map
}

pub(crate) fn parse_iso_timestamp(value: &serde_json::Value) -> Option<DateTime<Utc>> {
    let s = value.as_str()?;
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    // Fallback for offset-less ISO 8601 timestamps such as PyPI's `upload_time`
    // ("2024-07-01T12:00:00"): parse as naive and assume UTC. Parsing into a
    // fixed-offset `DateTime` can never succeed without a zone in the format string,
    // so a naive parse is required to avoid failing closed on these values.
    NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f")
        .ok()
        .map(|naive| naive.and_utc())
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use uuid::Uuid;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn parse_npm_publish_times_skips_meta_keys() {
        let packument = json!({
            "time": {
                "created": "2020-01-01T00:00:00.000Z",
                "modified": "2024-01-01T00:00:00.000Z",
                "1.0.0": "2024-06-01T12:00:00.000Z",
                "2.0.0": "2024-07-01T12:00:00.000Z"
            }
        });
        let times = UpstreamMetadataCache::parse_npm_publish_times(&packument);
        assert_eq!(times.len(), 2);
        assert!(times.contains_key("1.0.0"));
        assert!(times.contains_key("2.0.0"));
    }

    #[test]
    fn parse_pypi_releases_json_extracts_upload_time() {
        let body = json!({
            "releases": {
                "1.0.0": [{
                    "upload_time_iso_8601": "2024-06-01T12:00:00.000Z"
                }],
                "2.0.0": [{
                    "upload_time": "2024-07-01T12:00:00.000Z"
                }]
            }
        });
        let times = parse_pypi_releases_json(&body);
        assert_eq!(times.len(), 2);
    }

    #[test]
    fn parse_pypi_release_times_keeps_each_files_own_time() {
        let times = parse_pypi_release_times(&json!({
            "releases": {
                "1.0.0": [
                    { "filename": "a-1.0.0.tar.gz", "upload_time_iso_8601": "2015-06-01T00:00:00Z" },
                    { "filename": "a-1.0.0-py3-none-any.whl", "upload_time": "2024-06-01T00:00:00" },
                    { "filename": "a-1.0.0.zip" }
                ],
                "2.0.0": [{ "upload_time_iso_8601": "2020-01-01T00:00:00Z" }]
            }
        }));
        assert_eq!(times.versions.len(), 2);
        assert_eq!(times.files.len(), 2);
        assert!(times.files.contains_key("a-1.0.0-py3-none-any.whl"));
        assert!(!times.files.contains_key("a-1.0.0.zip"));
        assert!(times.releases_naming_files.contains("1.0.0"));
        assert!(!times.releases_naming_files.contains("2.0.0"));
    }

    #[test]
    fn pypi_json_url_strips_simple_suffix() {
        assert_eq!(
            pypi_json_url("https://pypi.org/simple", "requests"),
            "https://pypi.org/pypi/requests/json"
        );
        assert_eq!(
            pypi_json_url("https://pypi.org/simple/", "requests"),
            "https://pypi.org/pypi/requests/json"
        );
    }

    #[test]
    fn parse_iso_timestamp_handles_rfc3339_and_offsetless() {
        // RFC3339 with explicit zone.
        assert!(parse_iso_timestamp(&json!("2024-07-01T12:00:00.000Z")).is_some());
        // Offset-less ISO 8601 (PyPI `upload_time`) must parse as UTC, not fail closed.
        let parsed = parse_iso_timestamp(&json!("2024-07-01T12:00:00"))
            .expect("offset-less timestamp should parse");
        assert_eq!(parsed.to_rfc3339(), "2024-07-01T12:00:00+00:00");
        // Non-timestamps stay None.
        assert!(parse_iso_timestamp(&json!("not-a-date")).is_none());
        assert!(parse_iso_timestamp(&json!(12345)).is_none());
    }

    #[test]
    fn parse_npm_publish_times_missing_time_is_empty() {
        assert!(UpstreamMetadataCache::parse_npm_publish_times(&json!({})).is_empty());
    }

    #[test]
    fn parse_pypi_releases_json_earliest_wins() {
        let body = json!({
            "releases": {
                "1.0.0": [
                    { "upload_time_iso_8601": "2024-07-02T12:00:00.000Z" },
                    { "upload_time_iso_8601": "2024-06-01T12:00:00.000Z" }
                ]
            }
        });
        let times = parse_pypi_releases_json(&body);
        let ts = times.get("1.0.0").unwrap();
        // Earliest of the two files wins; `to_rfc3339` renders zero-fraction UTC
        // as `+00:00` (see `parse_iso_timestamp_handles_rfc3339_and_offsetless`).
        assert_eq!(ts.to_rfc3339(), "2024-06-01T12:00:00+00:00");
    }

    #[test]
    fn parse_pypi_releases_json_handles_missing_and_malformed() {
        // Body without a `releases` object yields no publish times.
        assert!(parse_pypi_releases_json(&json!({})).is_empty());
        // A release whose file list is not an array is skipped, not panicked on.
        let body = json!({ "releases": { "1.0.0": "not-an-array" } });
        assert!(parse_pypi_releases_json(&body).is_empty());
    }

    #[test]
    fn pypi_cache_key_lowercases_project() {
        let id = Uuid::new_v4();
        assert_eq!(pypi_cache_key(id, "Requests"), (id, "requests".to_string()));
    }

    #[test]
    fn is_pypi_cache_fresh_boundary() {
        assert!(is_pypi_cache_fresh(
            Duration::from_secs(30),
            Duration::from_secs(60)
        ));
        assert!(!is_pypi_cache_fresh(
            Duration::from_secs(61),
            Duration::from_secs(60)
        ));
    }

    #[tokio::test]
    async fn fetch_pypi_publish_times_fetches_and_reuses_cache() {
        // The PyPI JSON fetch goes through `send_upstream` (#4455).
        let _otel = crate::testing::otel::trace_upstream_sends();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pypi/demo/json"))
            .and(header("Accept", "application/json"))
            .and(wiremock::matchers::header_exists("traceparent"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "releases": {
                    "1.0.0": [
                        { "upload_time_iso_8601": "2024-01-02T00:00:00.000Z" },
                        { "upload_time_iso_8601": "2024-01-01T00:00:00.000Z" }
                    ]
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let cache = UpstreamMetadataCache::new();
        let client = reqwest::Client::new();
        let repo_id = Uuid::new_v4();
        let first = cache
            .fetch_pypi_publish_times(&client, repo_id, &server.uri(), "demo")
            .await
            .expect("fetch pypi metadata");
        assert_eq!(first.len(), 1);
        assert_eq!(
            first.get("1.0.0").unwrap().to_rfc3339(),
            "2024-01-01T00:00:00+00:00"
        );

        let second = cache
            .fetch_pypi_publish_times(&client, repo_id, &server.uri(), "Demo")
            .await
            .expect("cache hit");
        assert_eq!(second, first);
    }

    #[tokio::test]
    async fn fetch_pypi_publish_times_reports_status_and_json_errors() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pypi/missing/json"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/pypi/bad-json/json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("not json")
                    .insert_header("Content-Type", "application/json"),
            )
            .mount(&server)
            .await;

        let cache = UpstreamMetadataCache::new();
        let client = metadata_http_client().expect("metadata client");
        assert!(cache
            .fetch_pypi_publish_times(&client, Uuid::new_v4(), &server.uri(), "missing")
            .await
            .is_err());
        assert!(cache
            .fetch_pypi_publish_times(&client, Uuid::new_v4(), &server.uri(), "bad-json")
            .await
            .is_err());
    }

    /// #7177: a failed fetch is remembered briefly, so a listing does not ask
    /// a broken upstream again on every request, and an oversized body is
    /// refused rather than buffered.
    #[tokio::test]
    async fn fetch_pypi_upload_times_remembers_a_failure_and_caps_the_body() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pypi/broken/json"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/pypi/huge/json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "Content-Length",
                        (crate::services::proxy_service::LARGE_METADATA_MAX_BYTES + 1)
                            .to_string()
                            .as_str(),
                    )
                    .set_body_string("{}"),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/pypi/files/json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "releases": {"1.0": [
                    {"filename": "files-1.0.tar.gz", "upload_time_iso_8601": "2024-01-01T00:00:00Z"},
                    {"filename": "files-1.0-py3-none-any.whl", "upload_time_iso_8601": "2024-03-01T00:00:00Z"}
                ]}
            })))
            .mount(&server)
            .await;

        let cache = UpstreamMetadataCache::new();
        let client = metadata_http_client().expect("metadata client");
        let repo = Uuid::new_v4();
        for _ in 0..2 {
            assert!(cache
                .fetch_pypi_upload_times(&client, repo, &server.uri(), "broken")
                .await
                .is_err());
        }
        server.verify().await;
        assert!(UpstreamMetadataCache::new()
            .fetch_pypi_upload_times(&client, repo, &server.uri(), "huge")
            .await
            .is_err());
        let times = cache
            .fetch_pypi_upload_times(&client, repo, &server.uri(), "files")
            .await
            .expect("fetch");
        assert_eq!(
            times.versions["1.0"].to_rfc3339(),
            "2024-01-01T00:00:00+00:00"
        );
        assert_eq!(
            times.files["files-1.0-py3-none-any.whl"].to_rfc3339(),
            "2024-03-01T00:00:00+00:00"
        );
    }

    #[test]
    fn pypi_cache_growth_is_bounded() {
        let cache = UpstreamMetadataCache::new();
        let repo = Uuid::new_v4();
        for i in 0..PYPI_CACHE_MAX_ENTRIES {
            cache.set_pypi_cached(
                (repo, format!("pkg-{i}")),
                Some(PypiReleaseTimes::default()),
            );
        }
        assert_eq!(
            cache.pypi.read().unwrap().len(),
            PYPI_CACHE_MAX_ENTRIES,
            "cache fills to the cap"
        );

        // Every entry is still fresh, so the next insert must clear the map
        // rather than grow past the cap.
        cache.set_pypi_cached(
            (repo, "overflow".to_string()),
            Some(PypiReleaseTimes::default()),
        );
        let guard = cache.pypi.read().unwrap();
        assert_eq!(guard.len(), 1, "cap enforced even when nothing is stale");
        assert!(guard.contains_key(&(repo, "overflow".to_string())));
    }
}
