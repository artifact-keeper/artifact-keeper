//! Public Go module age evidence (#5158). Only the proxy's index assigns
//! timestamps independently of the publisher. Never send module names to it.
use std::collections::HashMap;
use std::time::Duration;

use anyhow::ensure;
use chrono::{DateTime, TimeDelta, Utc};
use serde::Deserialize;
use sqlx::PgPool;
use uuid::Uuid;

type Time = DateTime<Utc>;
const PROXY: &str = "https://proxy.golang.org";
const PAGE: usize = 2000;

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

/// Poll only when explicitly configured. A short page does not prove coverage
/// through wall time. Advance only to a timestamp actually seen on the feed.
async fn poll(db: &PgPool, client: &reqwest::Client) -> anyhow::Result<bool> {
    let days: Option<i32> = sqlx::query_scalar(
        "SELECT max(age_gate_min_age_days) FROM repositories
         WHERE repo_type = 'remote' AND format = 'go' AND age_gate_enabled
           AND age_gate_mode = 'upstream_publish_time' AND age_gate_min_age_days > 0
           AND upstream_url IN ($1, $1 || '/')",
    )
    .bind(PROXY)
    .fetch_one(db)
    .await?;
    let Some(days) = days else { return Ok(false) };
    let floor = Utc::now() - TimeDelta::days(i64::from(days) + 1);
    let window: Option<(Time, Time)> =
        sqlx::query_as("SELECT covered_from, through_at FROM go_module_index_window")
            .fetch_optional(db)
            .await?;
    // Rebuild coverage on a larger policy. Never stretch an existing window
    // backwards without replaying the intervening pages.
    let since = window
        .filter(|(start, _)| *start <= floor)
        .map_or(floor, |(_, end)| end.max(floor));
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
    let entries = parse_page(&bytes, since, Utc::now())?;
    let Some(end) = checkpoint(&entries) else {
        ensure!(entries.is_empty(), "Go index page cannot advance safely");
        return Ok(false);
    };
    store_page(db, window, floor, since, end, &entries).await
}

async fn store_page(
    db: &PgPool,
    window: Option<(Time, Time)>,
    floor: Time,
    since: Time,
    end: Time,
    entries: &[Entry],
) -> anyhow::Result<bool> {
    if end <= since {
        return Ok(false);
    }

    let mut tx = db.begin().await?;
    // Multiple replicas may fetch the same page. Serialize just the writes
    // and discard a page if another replica moved the checkpoint.
    sqlx::query("LOCK TABLE go_module_index_window IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    let current: Option<(Time, Time)> =
        sqlx::query_as("SELECT covered_from, through_at FROM go_module_index_window")
            .fetch_optional(&mut *tx)
            .await?;
    if current != window {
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
    tx.commit().await?;
    Ok(entries.len() == PAGE)
}

pub async fn run(db: PgPool) {
    let client = match super::http_client::base_client_builder()
        .timeout(Duration::from_secs(20))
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
        let seconds = match poll(&db, &client).await {
            Ok(true) => 1,
            Ok(false) => 60,
            Err(error) => {
                tracing::warn!(%error, "Go index refresh failed");
                60
            }
        };
        tokio::time::sleep(Duration::from_secs(seconds)).await;
    }
}

/// Try unseen candidates before retrying failed probes. A newest tag which
/// isn't cached must not starve older releases on every list request.
pub(crate) async fn probe_candidate(
    db: &PgPool,
    repo_id: Uuid,
    fingerprint: &str,
    module: &str,
    versions: &[&str],
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        "SELECT v FROM unnest($4::text[]) WITH ORDINALITY AS versions(v, pos)
         LEFT JOIN age_gate_version_observations o ON o.repository_id = $1
             AND o.upstream_fingerprint = $2 AND o.package_name = $3 AND o.package_version = v
         WHERE o.go_zip_cached_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM go_module_index WHERE module_path = $3 AND version = v)
         ORDER BY o.go_zip_probe_failed_at NULLS FIRST, pos LIMIT 1",
    )
    .bind(repo_id)
    .bind(fingerprint)
    .bind(module)
    .bind(versions)
    .fetch_optional(db)
    .await
}

pub(crate) async fn record_probe(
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

/// Use one snapshot for the index and its coverage. A request resolves the
/// supplied versions. The scheduler resolves only pending reviews, including
/// versions which have not been requested again since the index caught up.
pub(super) async fn resolve(
    db: &PgPool,
    repo_id: Uuid,
    fingerprint: &str,
    days: i32,
    mut requested: Option<(&str, &mut HashMap<String, Time>)>,
) -> sqlx::Result<Vec<Uuid>> {
    let (module, names) = requested
        .as_ref()
        .map(|(module, times)| {
            (
                *module,
                times.keys().map(String::as_str).collect::<Vec<_>>(),
            )
        })
        .unzip();
    #[derive(sqlx::FromRow)]
    struct Evidence {
        version: String,
        first_seen_at: Time,
        go_zip_cached_at: Option<Time>,
        indexed_at: Option<Time>,
        covered_from: Option<Time>,
        through_at: Option<Time>,
        evaluated: Time,
        review_id: Option<Uuid>,
        recorded: Option<Time>,
    }
    let rows: Vec<Evidence> = sqlx::query_as(
        "SELECT o.package_version AS version, o.first_seen_at, o.go_zip_cached_at,
                i.indexed_at, w.covered_from, w.through_at, now() AS evaluated,
                r.id AS review_id, r.upstream_published_at AS recorded
         FROM age_gate_version_observations o
         LEFT JOIN go_module_index_window w ON true
         LEFT JOIN go_module_index i ON i.module_path = o.package_name AND i.version = o.package_version
         LEFT JOIN age_gate_reviews r ON r.repository_id = o.repository_id
            AND r.package_name = o.package_name AND r.package_version = o.package_version
            AND r.basis_mode = 'upstream_publish_time' AND r.basis_upstream_fingerprint = $2
            AND r.status = 'pending'
         WHERE o.repository_id = $1 AND o.upstream_fingerprint = $2
           AND CASE WHEN $3::text IS NULL THEN r.id IS NOT NULL
                    ELSE o.package_name = $3 AND o.package_version = ANY($4::text[]) END",
    ).bind(repo_id).bind(fingerprint).bind(module).bind(names).fetch_all(db).await?;
    let mut ids = Vec::new();
    let mut times = Vec::new();
    for row in rows {
        let at = match (row.covered_from, row.through_at) {
            (Some(start), Some(end)) => basis(
                row.first_seen_at,
                row.go_zip_cached_at,
                row.indexed_at,
                start,
                end,
                row.evaluated,
                days,
            ),
            _ => row.first_seen_at,
        };
        if let Some((_, requested)) = requested.as_mut() {
            requested.insert(row.version, at);
        }
        if let Some(id) = row.review_id {
            if row.recorded != Some(at) || row.evaluated - at >= TimeDelta::days(i64::from(days)) {
                ids.push(id);
                times.push(at);
            }
        }
    }
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    // The local fallback and the index have the same policy identity. An
    // earlier verified time must replace the fallback even inside debounce.
    // Check status again so concurrent manual decisions always win.
    sqlx::query_scalar(
        "WITH changed AS (
           UPDATE age_gate_reviews r SET upstream_published_at = b.at,
             status = CASE WHEN b.eligible THEN 'approved' ELSE 'pending' END,
             reviewed_by = CASE WHEN b.eligible THEN NULL ELSE r.reviewed_by END,
             reviewed_at = CASE WHEN b.eligible THEN now() ELSE r.reviewed_at END,
             review_reason = CASE WHEN b.eligible THEN $6 ELSE r.review_reason END,
             approved_through = NULL
           FROM (SELECT id, at, now() - at >= $3::int * interval '24 hours' AS eligible
                 FROM unnest($4::uuid[], $5::timestamptz[]) AS x(id, at)) b
           WHERE r.repository_id = $1 AND r.id = b.id AND r.status = 'pending'
             AND r.basis_mode = 'upstream_publish_time' AND r.basis_upstream_fingerprint = $2
           RETURNING r.id, r.status
         ) SELECT id FROM changed WHERE status = 'approved'",
    )
    .bind(repo_id)
    .bind(fingerprint)
    .bind(days)
    .bind(ids)
    .bind(times)
    .bind(super::age_gate_service::AUTO_APPROVE_REASON)
    .fetch_all(db)
    .await
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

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
        store_page(&db, None, floor, floor, now, &[entry])
            .await
            .unwrap();
        sqlx::query("CREATE TEMP TABLE age_gate_version_observations (LIKE public.age_gate_version_observations INCLUDING ALL)").execute(&db).await.unwrap();
        sqlx::query(
            "CREATE TEMP TABLE age_gate_reviews (LIKE public.age_gate_reviews INCLUDING ALL)",
        )
        .execute(&db)
        .await
        .unwrap();
        let repo = Uuid::new_v4();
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
        record_probe(&db, repo, "fp", module, "v4.0.0", false)
            .await
            .unwrap();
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
        record_probe(&db, repo, "fp", module, "v4.0.0", true)
            .await
            .unwrap();
        let mut times = HashMap::from([("v2.0.0".into(), seen), ("v3.0.0".into(), seen)]);
        assert!(
            resolve(&db, repo, "fp", 1, Some(("example.org/M", &mut times)))
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(times["v2.0.0"], now);
        assert_eq!(
            times["v3.0.0"], seen,
            "a listing alone cannot age an index miss"
        );
        assert_eq!(resolve(&db, repo, "fp", 1, None).await.unwrap().len(), 1);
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
        let old = now - TimeDelta::hours(25);
        sqlx::query(
            "UPDATE age_gate_reviews SET status = 'rejected' WHERE package_version = 'v3.0.0'",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("UPDATE go_module_index SET indexed_at = $1 WHERE version = 'v2.0.0'")
            .bind(old)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO go_module_index VALUES ('example.org/M', 'v3.0.0', $1)")
            .bind(old)
            .execute(&db)
            .await
            .unwrap();
        let ids = resolve(&db, repo, "fp", 1, Some((module, &mut times)))
            .await
            .unwrap();
        assert_eq!(ids.len(), 1);
        let reconciled: (String, Time) = sqlx::query_as(
            "SELECT package_version, upstream_published_at FROM age_gate_reviews WHERE id = $1 AND status = 'approved'"
        ).bind(ids[0]).fetch_one(&db).await.unwrap();
        assert_eq!(reconciled, ("v2.0.0".into(), old));
        let status: String = sqlx::query_scalar(
            "SELECT status FROM age_gate_reviews WHERE package_version = 'v3.0.0'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(status, "rejected");
        assert!(resolve(&db, repo, "fp", 1, None).await.unwrap().is_empty());
    }
}
