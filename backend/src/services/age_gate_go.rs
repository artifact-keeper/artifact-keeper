//! Public Go module age evidence (#5158). Only the proxy's index assigns
//! timestamps independently of the publisher. Never send module names to it.
use std::collections::HashMap;
use std::time::Duration;

use anyhow::ensure;
use chrono::{DateTime, TimeDelta, Utc};
use serde::Deserialize;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::cluster_work::{try_acquire_scheduler_lease, SchedulerLease, WorkerIdentity};
use super::upstream_mode::{instance_forces_cache_only, UpstreamMode};

type Time = DateTime<Utc>;
type Window = (Time, Time);
const PROXY: &str = "https://proxy.golang.org";
const PAGE: usize = 2000;
const POLL_JOB: &str = "go_module_index";
const IDLE_SECS: u64 = 60;
const BACKFILL_SECS: u64 = 1;
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);

pub fn supports_upstream(url: Option<&str>) -> bool {
    url.is_some_and(|s| s.strip_suffix('/').unwrap_or(s) == PROXY)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Entry {
    path: String,
    version: String,
    timestamp: Time,
}

fn parse_page(bytes: &[u8], since: Time, now: Time) -> anyhow::Result<Vec<Entry>> {
    let mut previous = since;
    let mut entries = Vec::new();
    for line in std::str::from_utf8(bytes)?.lines() {
        let row: Entry = serde_json::from_str(line)?;
        ensure!(
            !row.path.is_empty() && !row.version.is_empty(),
            "empty Go coordinate"
        );
        ensure!(
            row.timestamp >= previous && row.timestamp <= now,
            "invalid Go index order"
        );
        previous = row.timestamp;
        entries.push(row);
        ensure!(entries.len() <= PAGE, "oversized Go index page");
    }
    Ok(entries)
}

// The feed's since parameter excludes the cursor. A full page can split
// equal timestamps, so replay the entire trailing bucket on the next poll.
fn checkpoint(entries: &[Entry]) -> Option<Time> {
    let last = entries.last()?.timestamp;
    if entries.len() < PAGE {
        return Some(last);
    }
    entries
        .iter()
        .rev()
        .map(|e| e.timestamp)
        .find(|t| *t < last)
}

enum PollPolicy {
    Inactive,
    CacheOnly,
    Online(i32),
}

async fn poll_policy(
    conn: &mut PgConnection,
    instance_cache_only: bool,
) -> sqlx::Result<PollPolicy> {
    let policies: Vec<(i32, Option<String>)> = sqlx::query_as(
        "SELECT r.age_gate_min_age_days, c.value FROM repositories r
         LEFT JOIN repository_config c ON c.repository_id = r.id AND c.key = $2
         WHERE r.repo_type = 'remote' AND r.format = 'go' AND r.age_gate_enabled
           AND r.age_gate_mode = 'upstream_publish_time' AND r.age_gate_min_age_days > 0
           AND r.upstream_url IN ($1, $1 || '/')",
    )
    .bind(PROXY)
    .bind(UpstreamMode::CONFIG_KEY)
    .fetch_all(conn)
    .await?;
    if policies.is_empty() {
        return Ok(PollPolicy::Inactive);
    }
    if instance_cache_only {
        return Ok(PollPolicy::CacheOnly);
    }
    let days = policies
        .iter()
        .filter(|(_, mode)| !UpstreamMode::parse(mode.as_deref()).is_cache_only())
        .map(|(days, _)| *days)
        .max();
    Ok(days.map_or(PollPolicy::CacheOnly, PollPolicy::Online))
}

async fn lock_window(conn: &mut PgConnection) -> sqlx::Result<()> {
    sqlx::query("LOCK TABLE go_module_index_window IN SHARE ROW EXCLUSIVE MODE")
        .execute(conn)
        .await?;
    Ok(())
}

async fn read_window(conn: &mut PgConnection) -> sqlx::Result<Option<Window>> {
    sqlx::query_as("SELECT covered_from, through_at FROM go_module_index_window")
        .fetch_optional(conn)
        .await
}

async fn prepare_poll(
    db: &PgPool,
    instance_cache_only: bool,
) -> sqlx::Result<Option<(i32, Option<Window>)>> {
    let mut tx = db.begin().await?;
    lock_window(&mut tx).await?;
    let poll = match poll_policy(&mut tx, instance_cache_only).await? {
        PollPolicy::Inactive => {
            // Index rows and their window are always written together.
            if read_window(&mut tx).await?.is_some() {
                sqlx::query("DELETE FROM go_module_index_window")
                    .execute(&mut *tx)
                    .await?;
                sqlx::query("DELETE FROM go_module_index")
                    .execute(&mut *tx)
                    .await?;
            }
            None
        }
        PollPolicy::CacheOnly => None,
        PollPolicy::Online(days) => Some((days, read_window(&mut tx).await?)),
    };
    tx.commit().await?;
    Ok(poll)
}

// A lease covers the whole poll interval, including empty responses, errors
// and cancellation. Its TTL exceeds the HTTP timeout. Use a distinct owner per
// attempt so even a second local poll cannot self-renew past the interval.
async fn claim_poll(db: &PgPool) -> anyhow::Result<Option<SchedulerLease>> {
    let owner = format!(
        "{}:{}",
        WorkerIdentity::for_process().as_str(),
        Uuid::new_v4()
    );
    Ok(try_acquire_scheduler_lease(db, POLL_JOB, &owner, IDLE_SECS as f64).await?)
}

/// Poll only when explicitly configured. A short page does not prove coverage
/// through wall time. Advance only to a timestamp actually seen on the feed.
async fn poll<F>(db: &PgPool, fetch: impl FnOnce(Time) -> F) -> anyhow::Result<bool>
where
    F: std::future::Future<Output = anyhow::Result<Vec<Entry>>>,
{
    // Keep inactive and cache-only deployments out of the lease table.
    let cache_only = instance_forces_cache_only();
    if prepare_poll(db, cache_only).await?.is_none() {
        return Ok(false);
    }
    let started = std::time::Instant::now();
    let Some(lease) = claim_poll(db).await? else {
        return Ok(false);
    };
    // A previous holder could have advanced the cursor before we claimed,
    // or a policy could have changed. Only use the post-claim snapshot.
    let Some((days, window)) = prepare_poll(db, cache_only).await? else {
        lease.release(db).await;
        return Ok(false);
    };
    // A long wait for a connection or the window lock can consume the lease.
    // Leave room for the entire request, counting from before the claim.
    if started.elapsed() + HTTP_TIMEOUT >= Duration::from_secs(IDLE_SECS) {
        return Ok(false);
    }
    let floor = Utc::now() - TimeDelta::days(i64::from(days) + 1);
    // Rebuild coverage on a larger policy. Never stretch an existing window
    // backwards without replaying the intervening pages.
    let since = window
        .filter(|(start, _)| *start <= floor)
        .map_or(floor, |(_, end)| end.max(floor));
    let entries = fetch(since).await?;
    let Some(end) = checkpoint(&entries) else {
        if let Some(first) = entries.first() {
            // Skipping this timestamp could turn an unseen entry into false
            // evidence of age. Keep the cursor and retry at the idle interval.
            tracing::warn!(
                event = "go_index_cursor_stalled",
                %since,
                timestamp = %first.timestamp,
                page_size = entries.len(),
                "Go index page shares one timestamp; retaining cursor"
            );
        }
        return Ok(false);
    };
    store_page(db, &lease, window, floor, since, end, &entries).await
}

async fn fetch_page(client: &reqwest::Client, since: Time) -> anyhow::Result<Vec<Entry>> {
    let mut url = reqwest::Url::parse("https://index.golang.org/index?include=all&limit=2000")?;
    url.query_pairs_mut()
        .append_pair("since", &since.to_rfc3339());
    let mut response = client.get(url).send().await?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "Go index HTTP {}",
        response.status()
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len() + chunk.len() <= 8 * 1024 * 1024,
            "Go index page too large"
        );
        bytes.extend_from_slice(&chunk);
    }
    parse_page(&bytes, since, Utc::now())
}

async fn store_page(
    db: &PgPool,
    lease: &SchedulerLease,
    window: Option<Window>,
    floor: Time,
    since: Time,
    end: Time,
    entries: &[Entry],
) -> anyhow::Result<bool> {
    if end <= since {
        return Ok(false);
    }

    let mut tx = db.begin().await?;
    // A concurrent poll may have moved or cleared the checkpoint. Recheck
    // policy as well, including when both the old and current window are empty.
    lock_window(&mut tx).await?;
    if read_window(&mut tx).await? != window
        || !matches!(
            poll_policy(&mut tx, instance_forces_cache_only()).await?,
            PollPolicy::Online(_)
        )
    {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO go_module_index (module_path, version, indexed_at)
         SELECT p, v, max(t) FROM unnest($1::text[], $2::text[], $3::timestamptz[]) AS x(p,v,t)
         GROUP BY p,v ON CONFLICT (module_path, version) DO UPDATE
         SET indexed_at = greatest(go_module_index.indexed_at, EXCLUDED.indexed_at)",
    )
    .bind(entries.iter().map(|e| e.path.as_str()).collect::<Vec<_>>())
    .bind(
        entries
            .iter()
            .map(|e| e.version.as_str())
            .collect::<Vec<_>>(),
    )
    .bind(entries.iter().map(|e| e.timestamp).collect::<Vec<_>>())
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM go_module_index WHERE indexed_at < $1")
        .bind(floor)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO go_module_index_window (covered_from, through_at) VALUES ($1,$2)
        ON CONFLICT (singleton) DO UPDATE SET covered_from = $1, through_at = $2",
    )
    .bind(floor)
    .bind(end)
    .execute(&mut *tx)
    .await?;
    // Fence a slow response after takeover, even if the new worker saw an
    // empty page and the window did not move. Only a committed full page
    // shortens the cluster's wait to the backfill interval.
    let backfill = entries.len() == PAGE;
    let delay = if backfill { BACKFILL_SECS } else { IDLE_SECS };
    let updated = sqlx::query(
        "UPDATE scheduler_leases
         SET lease_expires_at = statement_timestamp() + make_interval(secs => $3),
             updated_at = statement_timestamp()
         WHERE job_name = $1 AND claim_token = $2 AND lease_expires_at > clock_timestamp()",
    )
    .bind(POLL_JOB)
    .bind(lease.lease_claim_token())
    .bind(delay as f64)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Ok(false);
    }
    tx.commit().await?;
    Ok(backfill)
}

pub async fn run(db: PgPool) {
    let client = match super::http_client::base_client_builder()
        .timeout(HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            tracing::warn!(%error, "Go index client unavailable");
            return;
        }
    };
    loop {
        let seconds = match poll(&db, |since| fetch_page(&client, since)).await {
            Ok(true) => BACKFILL_SECS,
            Ok(false) => IDLE_SECS,
            Err(error) => {
                tracing::warn!(%error, "Go index refresh failed");
                IDLE_SECS
            }
        };
        tokio::time::sleep(Duration::from_secs(seconds)).await;
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod poll_tests;

// Share the HEAD and its database write within this process. A failed HEAD
// for a never-seen name has no observation on which to store its cooldown.
// Cache only completion here. Age evidence always comes from PostgreSQL.
type ProbeKey = (Uuid, String, String, String);
fn recent_probes() -> &'static moka::future::Cache<ProbeKey, ()> {
    static CACHE: std::sync::OnceLock<moka::future::Cache<ProbeKey, ()>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        moka::future::Cache::builder()
            .max_capacity(4096)
            .time_to_live(Duration::from_secs(60))
            .build()
    })
}

/// One remote's local and upstream listings share this request budget.
/// A pass with no candidate leaves the budget available for the next pass.
#[derive(Default)]
pub(crate) struct ZipProbeBudget {
    spent: bool,
}

impl ZipProbeBudget {
    pub(crate) async fn confirm<F, Fut>(
        &mut self,
        db: &PgPool,
        repo_id: Uuid,
        fingerprint: &str,
        module: &str,
        versions: &[&str],
        head: F,
    ) -> anyhow::Result<()>
    where
        F: FnOnce(String) -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        if self.spent {
            return Ok(());
        }
        let Some(version) = probe_candidate(db, repo_id, fingerprint, module, versions).await?
        else {
            return Ok(());
        };
        self.spent = true;
        confirm_selected(db, repo_id, fingerprint, module, &version, async {
            head(version.clone()).await
        })
        .await
    }
}

// Concurrent callers must wait until the evidence is visible. An error
// or a cancelled initializer leaves the key open for retry.
async fn confirm_selected(
    db: &PgPool,
    repo_id: Uuid,
    fingerprint: &str,
    module: &str,
    version: &str,
    head: impl std::future::Future<Output = bool>,
) -> anyhow::Result<()> {
    let key = (
        repo_id,
        fingerprint.to_owned(),
        module.to_owned(),
        version.to_owned(),
    );
    recent_probes()
        .try_get_with(key, async {
            record_probe(db, repo_id, fingerprint, module, version, head.await).await
        })
        .await?;
    Ok(())
}

/// Try unseen candidates before retrying failed probes. A newest tag which
/// isn't cached must not starve older releases on every list request.
async fn probe_candidate(
    db: &PgPool,
    repo_id: Uuid,
    fingerprint: &str,
    module: &str,
    versions: &[&str],
) -> sqlx::Result<Option<String>> {
    let candidates: Vec<_> = versions
        .iter()
        .copied()
        .filter(|v| {
            !recent_probes().contains_key(&(
                repo_id,
                fingerprint.to_owned(),
                module.to_owned(),
                (*v).to_owned(),
            ))
        })
        .collect();
    if candidates.is_empty() {
        return Ok(None);
    }
    sqlx::query_scalar(
        "SELECT v FROM unnest($4::text[]) WITH ORDINALITY AS versions(v, pos)
         LEFT JOIN age_gate_version_observations o ON o.repository_id = $1
             AND o.upstream_fingerprint = $2 AND o.package_name = $3 AND o.package_version = v
         WHERE o.go_zip_cached_at IS NULL AND o.go_indexed_at IS NULL
           AND (o.go_zip_probe_failed_at IS NULL OR o.go_zip_probe_failed_at <= now() - interval '1 minute')
           AND NOT EXISTS (SELECT 1 FROM go_module_index WHERE module_path = $3 AND version = v)
         ORDER BY o.go_zip_probe_failed_at NULLS FIRST, pos LIMIT 1",
    )
    .bind(repo_id)
    .bind(fingerprint)
    .bind(module)
    .bind(candidates)
    .fetch_optional(db)
    .await
}

async fn record_probe(
    db: &PgPool,
    repo_id: Uuid,
    fingerprint: &str,
    module: &str,
    version: &str,
    cached: bool,
) -> sqlx::Result<()> {
    if cached {
        sqlx::query(
            "INSERT INTO age_gate_version_observations
            (repository_id, upstream_fingerprint, package_name, package_version, go_zip_cached_at)
            VALUES ($1, $2, $3, $4, now())
            ON CONFLICT (repository_id, upstream_fingerprint, package_name, package_version)
            DO UPDATE SET go_zip_cached_at = EXCLUDED.go_zip_cached_at
            WHERE age_gate_version_observations.go_zip_cached_at IS NULL",
        )
        .bind(repo_id)
        .bind(fingerprint)
        .bind(module)
        .bind(version)
        .execute(db)
        .await?;
    } else {
        // A failed probe never creates an observation for a requested name.
        sqlx::query("UPDATE age_gate_version_observations SET go_zip_probe_failed_at = now()
            WHERE repository_id = $1 AND upstream_fingerprint = $2 AND package_name = $3
              AND package_version = $4 AND go_zip_cached_at IS NULL
              AND (go_zip_probe_failed_at IS NULL OR go_zip_probe_failed_at < now() - interval '1 minute')")
            .bind(repo_id).bind(fingerprint).bind(module).bind(version).execute(db).await?;
    }
    Ok(())
}

fn basis(
    seen: Time,
    cached: Option<Time>,
    indexed: Option<Time>,
    start: Time,
    end: Time,
    now: Time,
    days: i32,
) -> Time {
    if end < now - TimeDelta::minutes(10) || end > now {
        // Staleness cannot make a version younger than the local observation
        // eligible before its already known index timestamp permits it.
        return indexed.map_or(seen, |at| at.max(seen));
    }
    // A tag can appear in @v/list before the mirror fetches its contents.
    // Only a cached ZIP and a feed past that proof bound the age of a miss.
    indexed.unwrap_or_else(|| {
        if cached.is_some_and(|at| end > at)
            && end > seen
            && start <= now - TimeDelta::days(i64::from(days))
        {
            start.min(seen)
        } else {
            seen
        }
    })
}

/// Read the index and its coverage in one snapshot. Start with requested
/// coordinates (or pending reviews on a sweep) so an exact public index hit
/// is usable before the first local request, even if .info is unavailable.
pub(super) async fn resolve(
    db: &PgPool,
    repo_id: Uuid,
    fingerprint: &str,
    days: i32,
    requested: Option<(&str, &[String])>,
) -> sqlx::Result<(HashMap<String, Time>, Vec<Uuid>)> {
    let (module, names) = requested.unzip();
    #[derive(sqlx::FromRow)]
    struct Evidence {
        package_name: String,
        version: String,
        first_seen_at: Option<Time>,
        go_zip_cached_at: Option<Time>,
        go_indexed_at: Option<Time>,
        indexed_at: Option<Time>,
        covered_from: Option<Time>,
        through_at: Option<Time>,
        evaluated: Time,
        review_id: Option<Uuid>,
        recorded: Option<Time>,
    }
    let rows: Vec<Evidence> = sqlx::query_as(
        "WITH candidates AS (
           SELECT $3::text AS package_name, v AS version FROM unnest($4::text[]) AS versions(v)
           UNION ALL
           SELECT package_name, package_version FROM age_gate_reviews
           WHERE $3 IS NULL AND repository_id = $1 AND status = 'pending'
             AND ((basis_mode = 'upstream_publish_time' AND basis_upstream_fingerprint = $2)
                  OR (basis_mode IS NULL AND basis_upstream_fingerprint IS NULL))
         )
         SELECT c.package_name, c.version, o.first_seen_at, o.go_zip_cached_at, o.go_indexed_at,
                i.indexed_at, w.covered_from, w.through_at, now() AS evaluated,
                r.id AS review_id, r.upstream_published_at AS recorded
         FROM candidates c
         LEFT JOIN age_gate_version_observations o ON o.repository_id = $1
            AND o.upstream_fingerprint = $2 AND o.package_name = c.package_name
            AND o.package_version = c.version
         LEFT JOIN go_module_index_window w ON true
         LEFT JOIN go_module_index i ON i.module_path = c.package_name AND i.version = c.version
         LEFT JOIN age_gate_reviews r ON r.repository_id = $1
            AND r.package_name = c.package_name AND r.package_version = c.version
            AND ((r.basis_mode = 'upstream_publish_time' AND r.basis_upstream_fingerprint = $2)
                 OR (r.basis_mode IS NULL AND r.basis_upstream_fingerprint IS NULL))
            AND r.status = 'pending'
         WHERE o.first_seen_at IS NOT NULL OR i.indexed_at IS NOT NULL",
    )
    .bind(repo_id)
    .bind(fingerprint)
    .bind(module)
    .bind(names)
    .fetch_all(db)
    .await?;
    let mut resolved = HashMap::new();
    let mut modules = Vec::new();
    let mut versions = Vec::new();
    let mut indexed_times = Vec::new();
    let mut ids = Vec::new();
    let mut times = Vec::new();
    for row in rows {
        let indexed = row.indexed_at.max(row.go_indexed_at);
        if indexed > row.go_indexed_at {
            modules.push(row.package_name);
            versions.push(row.version.clone());
            indexed_times.push(indexed);
        }
        let seen = row.first_seen_at.unwrap_or(row.evaluated);
        let at = match (row.covered_from, row.through_at) {
            (Some(start), Some(end)) => basis(
                seen,
                row.go_zip_cached_at,
                indexed,
                start,
                end,
                row.evaluated,
                days,
            ),
            _ => indexed.map_or(seen, |t| t.max(seen)),
        };
        if requested.is_some() {
            resolved.insert(row.version, at);
        }
        if let Some(id) = row.review_id {
            if row.recorded != Some(at) || row.evaluated - at >= TimeDelta::days(i64::from(days)) {
                ids.push(id);
                times.push(at);
            }
        }
    }
    if !modules.is_empty() {
        // Only exact feed hits establish new observations here. A missing
        // coordinate without prior evidence never starts a local clock.
        sqlx::query(
            "INSERT INTO age_gate_version_observations
                (repository_id, upstream_fingerprint, package_name, package_version, go_indexed_at)
             SELECT $1, $2, m, v, max(t)
             FROM unnest($3::text[], $4::text[], $5::timestamptz[]) AS x(m,v,t)
             GROUP BY m,v ORDER BY m,v
             ON CONFLICT (repository_id, upstream_fingerprint, package_name, package_version)
             DO UPDATE SET go_indexed_at = greatest(age_gate_version_observations.go_indexed_at,
                                                    EXCLUDED.go_indexed_at)",
        )
        .bind(repo_id)
        .bind(fingerprint)
        .bind(modules)
        .bind(versions)
        .bind(indexed_times)
        .execute(db)
        .await?;
    }
    if ids.is_empty() {
        return Ok((resolved, Vec::new()));
    }
    // The local fallback and the index have the same policy identity. An
    // earlier verified time must replace the fallback even inside debounce.
    // Lock the policy before touching pending rows, in the same order as
    // policy updates. A stale sweep must not restore a cleared identity.
    let approved = sqlx::query_scalar(
        "WITH policy AS (
           SELECT id FROM repositories
           WHERE id = $1 AND age_gate_enabled AND age_gate_mode = 'upstream_publish_time'
             AND age_gate_min_age_days = $3 AND upstream_url IN ($7::text, $7 || '/')
             AND format = 'go' AND repo_type = 'remote'
           FOR SHARE
         ), changed AS (
           UPDATE age_gate_reviews r SET upstream_published_at = b.at,
             status = CASE WHEN b.eligible THEN 'approved' ELSE 'pending' END,
             reviewed_by = CASE WHEN b.eligible THEN NULL ELSE r.reviewed_by END,
             reviewed_at = CASE WHEN b.eligible THEN now() ELSE r.reviewed_at END,
             review_reason = CASE WHEN b.eligible THEN $6 ELSE r.review_reason END,
             approved_through = NULL, basis_mode = 'upstream_publish_time',
             basis_upstream_fingerprint = $2
           FROM (SELECT id, at, now() - at >= $3::int * interval '24 hours' AS eligible
                 FROM unnest($4::uuid[], $5::timestamptz[]) AS x(id, at)) b, policy p
           WHERE r.repository_id = p.id AND r.id = b.id AND r.status = 'pending'
             AND ((r.basis_mode = 'upstream_publish_time' AND r.basis_upstream_fingerprint = $2)
                  OR (r.basis_mode IS NULL AND r.basis_upstream_fingerprint IS NULL))
           RETURNING r.id, r.status
         ) SELECT id FROM changed WHERE status = 'approved'",
    )
    .bind(repo_id)
    .bind(fingerprint)
    .bind(days)
    .bind(ids)
    .bind(times)
    .bind(super::age_gate_service::AUTO_APPROVE_REASON)
    .bind(PROXY)
    .fetch_all(db)
    .await?;
    Ok((resolved, approved))
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    async fn probe_pool() -> Option<PgPool> {
        let db = crate::testing::try_pool_with(1).await?;
        sqlx::query(
            "CREATE TEMP TABLE go_module_index (LIKE public.go_module_index INCLUDING ALL)",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("CREATE TEMP TABLE age_gate_version_observations (LIKE public.age_gate_version_observations INCLUDING ALL)")
            .execute(&db).await.unwrap();
        Some(db)
    }

    async fn mirror_head(server: &wiremock::MockServer, version: String) -> bool {
        crate::services::http_client::base_client_builder_without_env_proxy()
            .build()
            .unwrap()
            .head(format!(
                "{}/cached-only/example.org/m/@v/{version}.zip",
                server.uri()
            ))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    }

    #[tokio::test]
    async fn local_and_upstream_lists_share_one_zip_probe() {
        use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};
        let Some(db) = probe_pool().await else { return };
        let repo = Uuid::new_v4();
        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        let head = |version| mirror_head(&server, version);
        let mut budget = ZipProbeBudget::default();
        // An empty pass consumes nothing. A miss for the hydrated version
        // spends the budget even when the upstream lists a different tag.
        for versions in [&[][..], &["v1.0.0"], &["v2.0.0", "v1.0.0"]] {
            budget
                .confirm(&db, repo, "fp", "example.org/m", versions, head)
                .await
                .unwrap();
        }
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].url.path().ends_with("/v1.0.0.zip"));
        assert_eq!(
            probe_candidate(&db, repo, "fp", "example.org/m", &["v2.0.0"])
                .await
                .unwrap()
                .as_deref(),
            Some("v2.0.0")
        );
    }

    #[tokio::test]
    async fn concurrent_zip_requests_share_the_head_and_wait_for_its_evidence() {
        use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};
        let Some(db) = probe_pool().await else { return };
        let repo = Uuid::new_v4();
        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let (resume, paused) = tokio::sync::oneshot::channel();
        let (entered, waiting) = tokio::sync::oneshot::channel();
        let mut leader = Box::pin(confirm_selected(
            &db,
            repo,
            "fp",
            "example.org/m",
            "v1.0.0",
            async {
                entered.send(()).unwrap();
                paused.await.unwrap();
                mirror_head(&server, "v1.0.0".into()).await
            },
        ));
        tokio::select! {
            result = &mut leader => panic!("unexpected completion: {result:?}"),
            result = waiting => result.unwrap(),
        }
        // Both requests already selected the same version. Force the second
        // into the shared operation before allowing the first HEAD to run.
        let mut waiter = Box::pin(confirm_selected(
            &db,
            repo,
            "fp",
            "example.org/m",
            "v1.0.0",
            mirror_head(&server, "v1.0.0".into()),
        ));
        assert!(futures::poll!(&mut waiter).is_pending());
        resume.send(()).unwrap();
        let read_after_wait = async {
            waiter.await.unwrap();
            let confirmed: bool = sqlx::query_scalar("SELECT go_zip_cached_at IS NOT NULL FROM age_gate_version_observations WHERE repository_id = $1")
                .bind(repo).fetch_one(&db).await.unwrap();
            assert!(confirmed);
        };
        let (result, ()) = tokio::join!(leader, read_after_wait);
        result.unwrap();
        server.verify().await;
    }

    #[tokio::test]
    async fn cancelled_probe_allows_a_waiter_to_retry() {
        let Some(db) = probe_pool().await else { return };
        let repo = Uuid::new_v4();
        let (entered, waiting) = tokio::sync::oneshot::channel();
        let mut leader = Box::pin(confirm_selected(
            &db,
            repo,
            "fp",
            "example.org/m",
            "v1.0.0",
            async {
                entered.send(()).unwrap();
                std::future::pending::<bool>().await
            },
        ));
        tokio::select! {
            result = &mut leader => panic!("unexpected completion: {result:?}"),
            result = waiting => result.unwrap(),
        }
        let mut waiter = Box::pin(confirm_selected(
            &db,
            repo,
            "fp",
            "example.org/m",
            "v1.0.0",
            async { true },
        ));
        assert!(futures::poll!(&mut waiter).is_pending());
        drop(leader);
        tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .unwrap()
            .unwrap();
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM age_gate_version_observations WHERE go_zip_cached_at IS NOT NULL",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn only_the_public_proxy_can_use_index_evidence() {
        assert!(supports_upstream(Some(PROXY)));
        assert!(supports_upstream(Some("https://proxy.golang.org/")));
        for url in [
            None,
            Some("http://proxy.golang.org"),
            Some("https://proxy.golang.org.example"),
            Some("https://proxy.golang.org@other.example"),
            Some("https://proxy.golang.org/path"),
        ] {
            assert!(!supports_upstream(url));
        }
    }

    #[test]
    fn coverage_must_pass_the_observation_and_span_the_policy() {
        let now = Utc::now();
        let seen = now - TimeDelta::minutes(2);
        let start = now - TimeDelta::days(2);
        let fresh = now - TimeDelta::seconds(30);
        assert_eq!(basis(seen, None, None, start, fresh, now, 1), seen);
        assert_eq!(basis(seen, Some(fresh), None, start, fresh, now, 1), seen);
        assert_eq!(basis(seen, Some(seen), None, start, fresh, now, 1), start);
        assert_eq!(basis(seen, Some(seen), None, start, seen, now, 1), seen);
        assert_eq!(basis(seen, Some(seen), None, start, fresh, now, 3), seen);
        assert_eq!(
            basis(seen, Some(seen), Some(fresh), start, fresh, now, 1),
            fresh
        );
        assert_eq!(
            basis(seen, Some(seen), Some(start), start, fresh, now, 1),
            start
        );
        assert_eq!(
            basis(
                seen,
                Some(seen),
                Some(start),
                start,
                now - TimeDelta::hours(1),
                now,
                1
            ),
            seen
        );
    }

    #[test]
    fn stale_index_cannot_shorten_a_known_wait() {
        let now = Utc::now();
        let listed = now - TimeDelta::days(2);
        let indexed = now - TimeDelta::hours(2);
        assert_eq!(
            basis(
                listed,
                None,
                Some(indexed),
                listed,
                now - TimeDelta::hours(1),
                now,
                1
            ),
            indexed
        );
    }

    #[test]
    fn incomplete_or_unordered_pages_cannot_advance_coverage() {
        let now = Utc::now();
        let start = now - TimeDelta::days(1);
        let row = |t| format!(r#"{{"Path":"example.org/M","Version":"v1.0.0","Timestamp":"{t}"}}"#);
        let valid = row(now.to_rfc3339());
        assert_eq!(
            parse_page(valid.as_bytes(), start, now).unwrap()[0].path,
            "example.org/M"
        );
        assert!(parse_page(format!("{valid}\n{{").as_bytes(), start, now).is_err());
        assert!(parse_page(
            format!("{valid}\n{}", row(start.to_rfc3339())).as_bytes(),
            start,
            now
        )
        .is_err());
        let mut page: Vec<_> = (0..PAGE)
            .map(|_| Entry {
                path: "p".into(),
                version: "v".into(),
                timestamp: now,
            })
            .collect();
        assert_eq!(checkpoint(&page), None);
        page[0].timestamp = start;
        assert_eq!(checkpoint(&page), Some(start));
        assert_eq!(checkpoint(&page[1..]), Some(now));
    }

    #[tokio::test]
    async fn index_page_and_cursor_are_read_together_db() {
        let Some(db) = crate::testing::try_pool_with(1).await else {
            return;
        };
        // Isolate the shared window even when other shards use this database.
        sqlx::query("CREATE TEMP TABLE go_module_index_window (LIKE public.go_module_index_window INCLUDING ALL)").execute(&db).await.unwrap();
        sqlx::query(
            "CREATE TEMP TABLE go_module_index (LIKE public.go_module_index INCLUDING ALL)",
        )
        .execute(&db)
        .await
        .unwrap();
        let now: Time = sqlx::query_scalar("SELECT now()")
            .fetch_one(&db)
            .await
            .unwrap();
        let floor = now - TimeDelta::days(2);
        let seen = now - TimeDelta::minutes(1);
        let entry = Entry {
            path: "example.org/M".into(),
            version: "v2.0.0".into(),
            timestamp: now,
        };
        super::poll_tests::enable_test_policy(&db).await;
        let lease = claim_poll(&db).await.unwrap().unwrap();
        store_page(&db, &lease, None, floor, floor, now, &[entry])
            .await
            .unwrap();
        sqlx::query("CREATE TEMP TABLE age_gate_version_observations (LIKE public.age_gate_version_observations INCLUDING ALL)").execute(&db).await.unwrap();
        sqlx::query(
            "CREATE TEMP TABLE age_gate_reviews (LIKE public.age_gate_reviews INCLUDING ALL)",
        )
        .execute(&db)
        .await
        .unwrap();
        let repo: Uuid =
            sqlx::query_scalar("UPDATE repositories SET age_gate_min_age_days = 1 RETURNING id")
                .fetch_one(&db)
                .await
                .unwrap();
        sqlx::query("INSERT INTO age_gate_version_observations
            (repository_id, upstream_fingerprint, package_name, package_version, first_seen_at, go_zip_cached_at)
            SELECT $1, 'fp', 'example.org/M', v, $2, CASE WHEN v = 'v1.0.0' THEN $2::timestamptz END
            FROM unnest(ARRAY['v1.0.0','v2.0.0','v3.0.0']) AS x(v)")
            .bind(repo).bind(seen).execute(&db).await.unwrap();
        sqlx::query("INSERT INTO age_gate_reviews
            (repository_id, package_name, package_version, status, upstream_published_at, basis_mode, basis_upstream_fingerprint)
            SELECT repository_id, package_name, package_version, 'pending', first_seen_at, 'upstream_publish_time', 'fp'
            FROM age_gate_version_observations").execute(&db).await.unwrap();
        // A reopened pending review still carries the reopening user's ID.
        // Automatic approval must not turn it into a manual exception.
        sqlx::query(
            "UPDATE age_gate_reviews SET reviewed_by = $1 WHERE package_version = 'v1.0.0'",
        )
        .bind(Uuid::new_v4())
        .execute(&db)
        .await
        .unwrap();
        let module = "example.org/M";
        let candidates = ["v4.0.0", "v3.0.0", "v2.0.0", "v1.0.0"];
        ZipProbeBudget::default()
            .confirm(&db, repo, "fp", module, &["v0.0.1"], |_| async { false })
            .await
            .unwrap();
        assert_eq!(
            probe_candidate(&db, repo, "fp", module, &["v0.0.1"])
                .await
                .unwrap(),
            None
        );
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM age_gate_version_observations")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(count, 3, "a failed ZIP probe cannot start the clock");
        sqlx::query("INSERT INTO age_gate_version_observations (repository_id, upstream_fingerprint, package_name, package_version)
            VALUES ($1, 'fp', 'example.org/M', 'v4.0.0')").bind(repo).execute(&db).await.unwrap();
        assert_eq!(
            probe_candidate(&db, repo, "fp", module, &candidates)
                .await
                .unwrap()
                .as_deref(),
            Some("v4.0.0")
        );
        record_probe(&db, repo, "fp", module, "v4.0.0", false)
            .await
            .unwrap();
        assert_eq!(
            probe_candidate(&db, repo, "fp", module, &candidates)
                .await
                .unwrap()
                .as_deref(),
            Some("v3.0.0")
        );
        assert_eq!(
            probe_candidate(&db, repo, "fp", module, &["v4.0.0"])
                .await
                .unwrap(),
            None
        );
        sqlx::query("UPDATE age_gate_version_observations SET go_zip_probe_failed_at = now() - interval '61 seconds' WHERE package_version = 'v4.0.0'").execute(&db).await.unwrap();
        assert!(probe_candidate(&db, repo, "fp", module, &["v4.0.0"])
            .await
            .unwrap()
            .is_some());
        record_probe(&db, repo, "fp", module, "v4.0.0", true)
            .await
            .unwrap();
        let requested = ["v2.0.0".into(), "v3.0.0".into()];
        let (times, ids) = resolve(&db, repo, "fp", 1, Some((module, &requested)))
            .await
            .unwrap();
        assert!(ids.is_empty());
        assert_eq!(times["v2.0.0"], now);
        assert_eq!(
            times["v3.0.0"], seen,
            "a listing alone cannot age an index miss"
        );
        assert_eq!(resolve(&db, repo, "fp", 1, None).await.unwrap().1.len(), 1);
        let approved: (String, Time, Option<Uuid>) = sqlx::query_as(
            "SELECT package_version, upstream_published_at, reviewed_by
             FROM age_gate_reviews WHERE status = 'approved'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(approved, ("v1.0.0".into(), floor, None));
        // A later backfill supplies an older exact timestamp. Reconcile
        // the listing immediately, leaving an explicit rejection intact.
        let old = now - TimeDelta::hours(47);
        sqlx::query(
            "UPDATE age_gate_reviews SET status = 'rejected' WHERE package_version = 'v3.0.0'",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("INSERT INTO go_module_index VALUES ('example.org/M', 'v5.0.0', $1)")
            .bind(old)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO age_gate_reviews
            (repository_id, package_name, package_version, status)
            VALUES ($1, 'example.org/M', 'v5.0.0', 'pending')",
        )
        .bind(repo)
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("INSERT INTO go_module_index VALUES ('example.org/M', 'v3.0.0', $1)")
            .bind(old)
            .execute(&db)
            .await
            .unwrap();
        let (resolved, ids) = resolve(
            &db,
            repo,
            "fp",
            1,
            Some((module, &["v3.0.0".into(), "v5.0.0".into()])),
        )
        .await
        .unwrap();
        assert_eq!(ids.len(), 1);
        let reconciled: (String, Time) = sqlx::query_as(
            "SELECT package_version, upstream_published_at FROM age_gate_reviews WHERE id = $1 AND status = 'approved'"
        ).bind(ids[0]).fetch_one(&db).await.unwrap();
        assert_eq!(reconciled, ("v5.0.0".into(), old));
        assert_eq!(resolved["v5.0.0"], old);
        // The window moves past an exact hit while first_seen is still
        // young. Dropping the feed row must not restart the local wait.
        sqlx::query("DELETE FROM go_module_index WHERE version = 'v5.0.0'")
            .execute(&db)
            .await
            .unwrap();
        let names = ["v5.0.0".to_owned(), "v6.0.0".to_owned()];
        let (after, _) = resolve(&db, repo, "fp", 1, Some((module, &names)))
            .await
            .unwrap();
        assert_eq!(after["v5.0.0"], old);
        assert!(
            !after.contains_key("v6.0.0"),
            "an unknown download has no basis"
        );
        assert_eq!(
            probe_candidate(&db, repo, "fp", module, &["v5.0.0"])
                .await
                .unwrap(),
            None
        );
        let local: Time = sqlx::query_scalar("SELECT first_seen_at FROM age_gate_version_observations WHERE package_version = 'v5.0.0'").fetch_one(&db).await.unwrap();
        assert!(local > old, "an exact index hit cannot backdate first_seen");
        // A mode change clears the pending identity. The next sweep must
        // bind the review to current evidence, even without another request.
        sqlx::query(
            "UPDATE age_gate_reviews SET status = 'pending', basis_mode = NULL,
            basis_upstream_fingerprint = NULL, upstream_published_at = NULL WHERE id = $1",
        )
        .bind(ids[0])
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("UPDATE repositories SET age_gate_mode = 'first_seen'")
            .execute(&db)
            .await
            .unwrap();
        assert!(resolve(&db, repo, "fp", 1, None)
            .await
            .unwrap()
            .1
            .is_empty());
        let cleared: bool = sqlx::query_scalar("SELECT basis_mode IS NULL AND basis_upstream_fingerprint IS NULL AND status = 'pending' FROM age_gate_reviews WHERE id = $1").bind(ids[0]).fetch_one(&db).await.unwrap();
        assert!(cleared, "a stale sweep must respect the current policy");
        sqlx::query("UPDATE repositories SET age_gate_mode = 'upstream_publish_time'")
            .execute(&db)
            .await
            .unwrap();
        let (_, swept) = resolve(&db, repo, "fp", 1, None).await.unwrap();
        assert_eq!(swept, ids);
        let stamped: (String, String) = sqlx::query_as(
            "SELECT basis_mode, basis_upstream_fingerprint FROM age_gate_reviews WHERE id = $1",
        )
        .bind(ids[0])
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(
            stamped,
            ("upstream_publish_time".to_owned(), "fp".to_owned())
        );

        let status: String = sqlx::query_scalar(
            "SELECT status FROM age_gate_reviews WHERE package_version = 'v3.0.0'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(status, "rejected");
        assert!(resolve(&db, repo, "fp", 1, None)
            .await
            .unwrap()
            .1
            .is_empty());
    }
}
