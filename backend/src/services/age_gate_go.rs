//! Public Go module age evidence (#5158). Only the proxy's index assigns
//! timestamps independently of the publisher. Never send module names to it.
use std::collections::HashMap;
use std::time::Duration;

use anyhow::ensure;
use chrono::{DateTime, TimeDelta, Utc};
use serde::Deserialize;
use sqlx::PgPool;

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
    let client = match reqwest::Client::builder()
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

fn basis(seen: Time, indexed: Option<Time>, start: Time, end: Time, now: Time, days: i32) -> Time {
    if end < now - TimeDelta::minutes(10) || end > now {
        return seen;
    }
    // A hit is positive evidence even during a backfill. Absence only
    // establishes a lower bound once the feed passed our observation.
    indexed.unwrap_or_else(|| {
        if end > seen && start <= now - TimeDelta::days(i64::from(days)) {
            start.min(seen)
        } else {
            seen
        }
    })
}

/// Read both the window and the matching rows in a single MVCC snapshot.
pub(super) async fn resolve(
    db: &PgPool,
    module: &str,
    days: i32,
    seen: &mut HashMap<String, Time>,
) -> sqlx::Result<()> {
    let names = seen.keys().map(String::as_str).collect::<Vec<_>>();
    let rows: Vec<(String, Option<Time>, Time, Time, Time)> = sqlx::query_as(
        "SELECT v, i.indexed_at, w.covered_from, w.through_at, now()
         FROM go_module_index_window w CROSS JOIN unnest($2::text[]) AS versions(v)
         LEFT JOIN go_module_index i ON i.module_path = $1 AND i.version = v",
    )
    .bind(module)
    .bind(names)
    .fetch_all(db)
    .await?;
    for (version, indexed, start, end, now) in rows {
        if let Some(time) = seen.get_mut(&version) {
            *time = basis(*time, indexed, start, end, now, days);
        }
    }
    Ok(())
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
        assert_eq!(basis(seen, None, start, fresh, now, 1), start);
        assert_eq!(basis(seen, None, start, seen, now, 1), seen);
        assert_eq!(basis(seen, None, start, fresh, now, 3), seen);
        assert_eq!(basis(seen, Some(fresh), start, fresh, now, 1), fresh);
        assert_eq!(basis(seen, Some(start), start, fresh, now, 1), start);
        assert_eq!(
            basis(seen, Some(start), start, now - TimeDelta::hours(1), now, 1),
            seen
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
        let mut times = HashMap::from([("v1.0.0".into(), seen), ("v2.0.0".into(), seen)]);
        resolve(&db, "example.org/M", 1, &mut times).await.unwrap();
        assert_eq!(times["v1.0.0"], floor);
        assert_eq!(times["v2.0.0"], now);
    }
}
