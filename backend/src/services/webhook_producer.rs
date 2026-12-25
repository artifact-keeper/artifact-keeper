//! Webhook producer service.
//!
//! Subscribes to the EventBus and writes a row into `webhook_deliveries` for
//! every webhook whose `events` array contains the mapped event type and whose
//! `repository_id` matches (or is NULL, meaning "global"). The row is enqueued
//! with `next_retry_at = NOW()`, `attempts = 0`, `success = false`. The retry
//! delivery worker in `crate::api::handlers::webhooks::run_webhook_delivery_worker`
//! (spawned from `scheduler_service`) is woken once the rows are committed and
//! performs the actual HTTP POST (#5195).
//!
//! This module is the missing producer in v1.1.9. Before it existed, the
//! retry scheduler had nothing to retry: no code path inserted into
//! `webhook_deliveries`. The result was that webhook delivery was dead code.
//!
//! Companion ticket E2 (HMAC signing) and E4 (richer payload schema) are
//! independent and can land before or after this PR. This module emits a
//! minimal v1 payload. HMAC signing happens at delivery time, not enqueue
//! time, so it is the retry scheduler's responsibility, not this producer's.

use std::sync::Arc;

use sqlx::{PgPool, Row};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

use crate::services::event_bus::{DomainEvent, EventBus};

/// Every EventBus event type that produces a webhook delivery, paired with
/// the underscore-form string used in the `webhooks.events` text array
/// (e.g. `"artifact.uploaded"` -> `"artifact_uploaded"`).
///
/// The webhook system uses snake_case underscore identifiers to match
/// `WebhookEvent::Display` in `crate::api::handlers::webhooks`. The EventBus
/// uses dotted, lower-case identifiers. This table bridges the two and is
/// the single source of truth for which webhook events can fire: webhook
/// create validates subscriptions against `WebhookEvent::ALL`, and a test
/// there pins that set to exactly the right-hand column here (#4419).
pub const BUS_TO_WEBHOOK_EVENT: &[(&str, &str)] = &[
    // Artifact uploads: both ".created" (legacy) and ".uploaded" (new) emit
    // the artifact_uploaded webhook. Same alias as email_dispatcher.
    //
    // #3411 settled which of the two is the event: `artifact.uploaded` is
    // what `ArtifactService::finalize_upload` publishes, and
    // `artifact.created` stays an accepted ALIAS on this side only — it is
    // emitted by nothing, deliberately, because both names collapse onto
    // one subscription and emitting both would double-deliver.
    ("artifact.created", "artifact_uploaded"),
    ("artifact.uploaded", "artifact_uploaded"),
    ("artifact.deleted", "artifact_deleted"),
    ("repository.created", "repository_created"),
    ("repository.deleted", "repository_deleted"),
    ("user.created", "user_created"),
    ("user.deleted", "user_deleted"),
    ("build.started", "build_started"),
    ("build.completed", "build_completed"),
    ("build.failed", "build_failed"),
    ("age_gate.queued", "age_gate_queued"),
    ("age_gate.approved", "age_gate_approved"),
    ("age_gate.rejected", "age_gate_rejected"),
    // A decided review voided back to pending (#2968): without this entry
    // subscribers that saw the approval/rejection never learn it was
    // reopened — the gap #2264's review-identity work rides along with.
    ("age_gate.reopened", "age_gate_reopened"),
    // #5160: a scan-on-proxy verdict that is new for a (digest, repository)
    // pair or escalates in max severity on a rescan. Emitted from the
    // verdict-write path and from cached pulls that first notify a repo.
    ("proxy_scan.vulnerable", "proxy_scan_vulnerable"),
];

/// Map an EventBus event type (e.g. "artifact.created", "repository.deleted")
/// to the underscore-form string used in the `webhooks.events` text array
/// (e.g. "artifact_uploaded", "repository_deleted"), per
/// [`BUS_TO_WEBHOOK_EVENT`].
///
/// Returns `None` for events that do not have a corresponding `WebhookEvent`
/// variant. Such events are silently skipped (no rows are enqueued).
pub fn map_event_type(event_type: &str) -> Option<&'static str> {
    BUS_TO_WEBHOOK_EVENT
        .iter()
        .find(|(bus, _)| *bus == event_type)
        .map(|(_, webhook)| *webhook)
}

/// Build the JSON payload that gets stored in `webhook_deliveries.payload`.
///
/// The envelope (`event`, `entity_id`, `actor`, `timestamp`) is common to every
/// event. Events that publish structured detail through [`DomainEvent::data`]
/// (#5160) have that object flattened into the envelope; the reserved envelope
/// keys are written last so a producer cannot shadow them. Events with no
/// detail keep the exact v1 shape: there is no `data` or `payload` key at all.
pub fn build_event_payload(event: &DomainEvent, mapped_event: &str) -> serde_json::Value {
    let mut map = match &event.data {
        Some(serde_json::Value::Object(data)) => data.clone(),
        _ => serde_json::Map::new(),
    };
    map.insert(
        "event".into(),
        serde_json::Value::String(mapped_event.into()),
    );
    map.insert(
        "entity_id".into(),
        serde_json::Value::String(event.entity_id.clone()),
    );
    map.insert(
        "actor".into(),
        match &event.actor {
            Some(a) => serde_json::Value::String(a.clone()),
            None => serde_json::Value::Null,
        },
    );
    map.insert(
        "timestamp".into(),
        serde_json::Value::String(event.timestamp.clone()),
    );
    serde_json::Value::Object(map)
}

/// Whether a webhook's configured `min_severity` accepts the highest severity
/// recorded on the event (#5160).
///
/// Mirrors the proxy-blocked listing's `meets_min_severity`: no configured
/// filter accepts everything, and a verdict with no recorded severity is
/// delivered under every filter (the serve gate blocks it under every
/// policy). Severities are compared through [`Severity`]'s ordering, never as
/// strings, so `high` admits `critical` as well.
fn webhook_accepts_severity(min_severity: Option<&str>, max_severity: Option<&str>) -> bool {
    use crate::models::security::Severity;

    let Some(min) = min_severity.and_then(Severity::from_str_loose) else {
        return true;
    };
    let Some(max) = max_severity.and_then(Severity::from_str_loose) else {
        return true;
    };
    max.meets_threshold(min)
}

/// Row type for the webhook lookup query.
#[derive(Debug)]
struct MatchingWebhookRow {
    id: uuid::Uuid,
    min_severity: Option<String>,
}

/// SQL used to batch-insert webhook delivery rows.
///
/// Extracted into a constant so the unit test in this module can verify the
/// UNNEST-over-uuid[] pattern stays intact, and so the integration test in
/// issue #952 can re-execute the exact same string against a real Postgres.
/// Keep the trailing newline and indentation: equality compared in tests.
const BATCH_INSERT_DELIVERIES_SQL: &str = r#"
        INSERT INTO webhook_deliveries
            (webhook_id, event, payload, attempts, next_retry_at, success)
        SELECT id, $2, $3, 0, NOW(), false
        FROM UNNEST($1::uuid[]) AS t(id)
        "#;

/// Collect the uuids from a slice of matching webhook rows.
///
/// Pulled out so we can unit-test the trivial "owned `Vec<Uuid>` for SQLx
/// bind" step without needing a Postgres pool. Order is preserved so the
/// per-row metric loop counts the same number of rows that were bound.
fn collect_webhook_ids(webhooks: &[MatchingWebhookRow]) -> Vec<uuid::Uuid> {
    webhooks.iter().map(|w| w.id).collect()
}

/// The event's highest severity, when the producer published one (#5160).
fn event_max_severity(event: &DomainEvent) -> Option<&str> {
    event.data.as_ref()?.get("max_severity")?.as_str()
}

/// Emit per-row enqueue metrics for a completed batch insert.
///
/// `success = true` records `record_webhook_delivery_enqueued` once per row
/// in the batch; `success = false` records `record_webhook_delivery_enqueue_failed`
/// with reason `"db_error"`. Splitting this out keeps `enqueue_for_event`
/// readable and gives unit tests a deterministic surface to assert on (the
/// metrics layer is an in-process counter, so it is safe to drive from tests).
fn record_batch_enqueue_outcome(mapped_event: &str, batch_size: usize, success: bool) {
    if success {
        for _ in 0..batch_size {
            crate::services::metrics_service::record_webhook_delivery_enqueued(mapped_event);
        }
    } else {
        for _ in 0..batch_size {
            crate::services::metrics_service::record_webhook_delivery_enqueue_failed(
                mapped_event,
                "db_error",
            );
        }
    }
}

/// Start the webhook producer background task.
///
/// Spawns a tokio task that subscribes to the EventBus and, for each received
/// event, looks up all enabled matching webhooks and enqueues a row into
/// `webhook_deliveries`. The task runs until either the broadcast channel is
/// closed (the EventBus was dropped) or `shutdown_token` is cancelled by the
/// HTTP/gRPC server lifecycle.
///
/// # Delivery semantics: at-most-once with explicit lag drops
///
/// Tokio broadcast channels DO NOT duplicate events. On subscriber lag they
/// surface `RecvError::Lagged(n)` which means the n oldest events were
/// silently DROPPED from this subscriber's view. The producer logs lag at
/// warn-level but cannot recover the dropped events: at-most-once is the
/// best the in-process bus can offer. Customers requiring at-least-once for
/// missed deliveries must fall back to the polling/manual-replay UI on
/// `/api/v1/webhooks/{id}/deliveries` (or the GET-then-redeliver flow).
/// This is acceptable for v1.1.9; v1.2.0 will introduce a durable event log
/// if reviewers determine in-process broadcast is insufficient.
pub fn start_webhook_producer(
    event_bus: Arc<EventBus>,
    db: PgPool,
    shutdown_token: CancellationToken,
) {
    let mut rx = event_bus.subscribe();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_token.cancelled() => {
                    tracing::info!(
                        "Shutdown signalled, webhook producer draining and exiting"
                    );
                    break;
                }
                recv = rx.recv() => {
                    match recv {
                        Ok(event) => {
                            if let Err(e) = enqueue_for_event(&db, &event).await {
                                tracing::warn!(
                                    event_type = %event.event_type,
                                    entity_id = %event.entity_id,
                                    error = %e,
                                    "Failed to enqueue webhook deliveries for event"
                                );
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            tracing::warn!(
                                skipped = n,
                                "Webhook producer lagged; events were dropped (at-most-once)"
                            );
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            tracing::info!(
                                "EventBus closed, webhook producer shutting down"
                            );
                            break;
                        }
                    }
                }
            }
        }
    });
}

/// Enqueue webhook_deliveries rows for a single domain event.
///
/// Looks up enabled webhooks whose `events` array contains the mapped event
/// type and whose `repository_id` is either NULL (global) or matches the
/// event's `repository_id` field. A webhook's optional `min_severity` also
/// gates events that carry a `max_severity` (#5160). For each match, INSERTs a
/// row into `webhook_deliveries` with `attempts = 0`, `next_retry_at = NOW()`,
/// `success = false`, then wakes the delivery worker on this replica.
///
/// # Repository scoping (#948)
///
/// Repo scoping uses the publisher-set `event.repository_id` field, not a
/// parse of `entity_id`. For repo-scoped events (`repository.*`) the
/// publisher calls `EventBus::emit_for_repo` which threads the repo UUID
/// through. For non-repo events (`user.*`, `group.*`, etc.) the field is
/// `None`, so only global webhooks (`repository_id IS NULL`) match. The
/// pre-#948 implementation parsed `entity_id` as a UUID, which was a
/// category error for non-repo events whose `entity_id` is the user/group
/// UUID rather than the owning repo's UUID.
///
/// Uses `sqlx::query()` (not the macro) to avoid contention on the offline
/// SQLx query cache while parallel webhook PRs are in flight (E1, E2, E4).
async fn enqueue_for_event(db: &PgPool, event: &DomainEvent) -> std::result::Result<(), String> {
    let mapped_event = match map_event_type(&event.event_type) {
        Some(m) => m,
        None => {
            // No webhook subscribers for this event type. Silently skip.
            return Ok(());
        }
    };

    let repo_id: Option<uuid::Uuid> = event.repository_id;

    let raw_rows = sqlx::query(
        r#"
        SELECT id, min_severity
        FROM webhooks
        WHERE is_enabled = true
          AND $1 = ANY(events)
          AND (repository_id IS NULL OR repository_id = $2)
        "#,
    )
    .bind(mapped_event)
    .bind(repo_id)
    .fetch_all(db)
    .await
    .map_err(|e| format!("Failed to query webhooks: {}", e))?;

    // Severity ordering is not lexical (`critical` < `high` in the enum), so
    // the filter is applied here rather than in SQL. See
    // `webhook_accepts_severity`.
    let max_severity = event_max_severity(event);
    let webhooks: Vec<MatchingWebhookRow> = raw_rows
        .into_iter()
        .map(|row| MatchingWebhookRow {
            id: row.get("id"),
            min_severity: row.get("min_severity"),
        })
        .filter(|row| webhook_accepts_severity(row.min_severity.as_deref(), max_severity))
        .collect();

    if webhooks.is_empty() {
        return Ok(());
    }

    let payload = build_event_payload(event, mapped_event);

    // Batch insert (issue #949). The previous implementation issued one
    // INSERT per matching webhook, which is N+1 for high-fanout events
    // (e.g. a global webhook subscribed to every artifact upload). We now
    // issue a single multi-row INSERT keyed by an UNNEST of the matching
    // webhook ids. `event` and `payload` are scalar broadcasts: every row
    // shares the same event/payload, so we bind them once and reference
    // them by name in the SELECT.
    //
    // Per-row failure granularity is lost (a single failing webhook id
    // fails the whole batch), but the only realistic failure here is a
    // database/connection error that would fail every row anyway. We log
    // and record metrics at the batch level instead.
    let webhook_ids = collect_webhook_ids(&webhooks);
    let batch_size = webhook_ids.len();

    let result = sqlx::query(BATCH_INSERT_DELIVERIES_SQL)
        .bind(&webhook_ids)
        .bind(mapped_event)
        .bind(&payload)
        .execute(db)
        .await;

    match result {
        Ok(_) => {
            record_batch_enqueue_outcome(mapped_event, batch_size, true);
            crate::api::handlers::webhooks::wake_webhook_delivery_worker();
        }
        Err(e) => {
            tracing::warn!(
                event = mapped_event,
                batch_size,
                error = %e,
                "Failed to batch insert webhook_deliveries rows"
            );
            record_batch_enqueue_outcome(mapped_event, batch_size, false);
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Producer inventory gate (#3411)
// ---------------------------------------------------------------------------

/// Every event type [`map_event_type`] accepts, in mapper order.
///
/// The gate below compares this against what the tree actually emits, so a new
/// mapper arm cannot be added without either a producer or an explicit entry in
/// [`MAPPED_WITHOUT_PRODUCER`].
#[cfg(test)]
const MAPPED_EVENT_TYPES: &[&str] = &[
    "artifact.created",
    "artifact.uploaded",
    "artifact.deleted",
    "repository.created",
    "repository.deleted",
    "user.created",
    "user.deleted",
    "build.started",
    "build.completed",
    "build.failed",
    "age_gate.queued",
    "age_gate.approved",
    "age_gate.rejected",
    "age_gate.reopened",
    "proxy_scan.vulnerable",
];

/// Mapped event types that NOTHING in the tree emits, each with the reason it
/// is allowed to stay that way.
///
/// A webhook event with no producer is a subscribable feature that can never
/// fire — #3411 found three of them (`artifact.created`, `artifact.uploaded`,
/// `artifact.deleted`) after they had been offered as email subscriptions and
/// carried metrics labels since v1.1.9. This inventory is what stops that class
/// recurring silently: adding a mapper arm without a producer fails the gate
/// until the omission is either fixed or recorded here.
#[cfg(test)]
const MAPPED_WITHOUT_PRODUCER: &[(&str, &str)] = &[
    (
        "artifact.created",
        "deliberate alias of artifact.uploaded, which IS emitted (#3411): both \
         names map to the single artifact_uploaded subscription, so emitting \
         both would double-deliver",
    ),
    (
        "build.started",
        "no build subsystem publishes domain events yet",
    ),
    (
        "build.completed",
        "no build subsystem publishes domain events yet",
    ),
    (
        "build.failed",
        "no build subsystem publishes domain events yet",
    ),
];

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    // ----- producer inventory gate (#3411) -------------------------------

    /// Every `.rs` file under `rel` (relative to the crate root), recursively.
    fn rust_sources(rel: &str) -> Vec<std::path::PathBuf> {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).expect("crate src readable") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let mut files = Vec::new();
        walk(
            &std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel),
            &mut files,
        );
        files
    }

    /// A source file truncated at its `#[cfg(test)] mod tests {` marker, so
    /// what only a test does never counts as production behaviour.
    fn production_source(body: &str) -> &str {
        match body.find("#[cfg(test)]\nmod tests {") {
            Some(at) => &body[..at],
            None => body,
        }
    }

    /// Collect every event-type string literal the tree publishes.
    ///
    /// Scans the crate source for the `EventBus` emit/publish surface and takes
    /// the first string literal that follows each call. Each file is truncated
    /// at its `#[cfg(test)] mod tests {` marker so a literal that only a test
    /// emits does not count as a producer — the whole point is that PRODUCTION
    /// code fires the event.
    fn emitted_event_types() -> std::collections::BTreeSet<String> {
        emitted_event_types_by_file()
            .into_values()
            .flatten()
            .collect()
    }

    /// As [`emitted_event_types`], but keyed on the file name that emits, so a
    /// test can assert WHICH producers an event has and not merely that it has
    /// one. `artifact.uploaded` has two (#3411): the generic upload API's
    /// `artifact_service::finalize_upload`, and the shared hosted-publish
    /// catalog registration in `package_service` that every native format
    /// handler goes through.
    fn emitted_event_types_by_file(
    ) -> std::collections::BTreeMap<String, std::collections::BTreeSet<String>> {
        // The EventBus emit/publish surface, plus the thin wrappers over it
        // that pass the event type through as a parameter. A wrapper that is
        // NOT listed here fails CLOSED — the events it emits read as
        // unproduced and the gate below trips — which is the safe direction:
        // a new indirection has to be declared rather than silently hiding a
        // producer from the inventory.
        const CALLS: &[&str] = &[
            ".emit(",
            ".emit_for_repo(",
            ".emit_for_repo_with_data(",
            ".emit_repository_event(",
            ".emit_artifact_event(",
            "DomainEvent::now(",
            "DomainEvent::now_for_repo(",
        ];
        let files = rust_sources("src");
        assert!(
            files.len() >= 100,
            "found only {} source files — wrong crate root?",
            files.len()
        );

        let mut found = std::collections::BTreeMap::new();
        for path in files {
            let file = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let body = std::fs::read_to_string(&path).unwrap_or_default();
            let body = production_source(&body);
            for call in CALLS {
                let mut from = 0usize;
                while let Some(rel) = body[from..].find(call) {
                    let after = from + rel + call.len();
                    from = after;
                    // The event type is the first string literal in the call.
                    let window = &body[after..body.len().min(after + 200)];
                    let Some(open) = window.find('"') else {
                        continue;
                    };
                    let Some(len) = window[open + 1..].find('"') else {
                        continue;
                    };
                    found
                        .entry(file.clone())
                        .or_insert_with(std::collections::BTreeSet::new)
                        .insert(window[open + 1..open + 1 + len].to_string());
                }
            }
        }
        found
    }

    /// THE gate (#3411): every event type `map_event_type` accepts must either
    /// have a producer in the tree or be listed in [`MAPPED_WITHOUT_PRODUCER`]
    /// with a reason — and the converse, so an entry that stops applying (the
    /// event gained a producer) also fails and cannot rot.
    #[test]
    fn every_mapped_event_has_a_producer_or_a_recorded_reason() {
        let emitted = emitted_event_types();
        let recorded: std::collections::BTreeSet<&str> = super::MAPPED_WITHOUT_PRODUCER
            .iter()
            .map(|(e, _)| *e)
            .collect();

        let mut missing = Vec::new();
        let mut stale = Vec::new();
        for event in super::MAPPED_EVENT_TYPES {
            assert!(
                super::map_event_type(event).is_some(),
                "MAPPED_EVENT_TYPES lists '{event}', which map_event_type does not accept"
            );
            match (emitted.contains(*event), recorded.contains(event)) {
                (false, false) => missing.push(*event),
                (true, true) => stale.push(*event),
                _ => {}
            }
        }

        assert!(
            missing.is_empty(),
            "these webhook events are mapped and subscribable but NOTHING emits \
             them, so a subscriber can never be delivered one: {missing:?}. \
             Add a producer, or record the reason in MAPPED_WITHOUT_PRODUCER."
        );
        assert!(
            stale.is_empty(),
            "these events now HAVE a producer but are still listed in \
             MAPPED_WITHOUT_PRODUCER: {stale:?}. Remove the entries."
        );
    }

    /// The gate is only as good as its scanner: prove `emitted_event_types`
    /// actually finds a known producer. `repository.created` is emitted by
    /// `repositories.rs` via `emit_repository_event`, and `age_gate.queued` by
    /// `age_gate_service.rs` via `emit_for_repo`, so a scanner that silently
    /// matched nothing would fail here rather than passing the gate above by
    /// finding no producers at all.
    #[test]
    fn producer_scanner_finds_known_producers() {
        let emitted = emitted_event_types();
        for known in ["repository.created", "age_gate.queued", "artifact.uploaded"] {
            assert!(
                emitted.contains(known),
                "the producer scanner must find '{known}'; it found {emitted:?}"
            );
        }
    }

    /// #3411: the native format handlers (`cargo publish`, `npm publish`,
    /// `docker push`, ...) never went through `finalize_upload`, so
    /// `artifact.uploaded` fired for the generic upload API and for nothing
    /// else. Their producer is the shared catalog registration in
    /// `package_service`; assert BOTH sites stay producers, so removing either
    /// one silently re-opens half the bug while the inventory gate above still
    /// passes on the other half.
    #[test]
    fn artifact_uploaded_has_both_the_generic_and_the_hosted_publish_producer() {
        let by_file = emitted_event_types_by_file();
        for file in ["artifact_service.rs", "package_service.rs"] {
            assert!(
                by_file
                    .get(file)
                    .is_some_and(|events| events.contains("artifact.uploaded")),
                "{file} must emit 'artifact.uploaded'; it emits {:?}",
                by_file.get(file)
            );
        }
    }

    // ----- artifact-writer gate (#3939) ----------------------------------

    /// Handler files whose production code writes an `artifacts` row but
    /// legitimately references no `artifact.uploaded` producer, each with the
    /// reason. Everything else that writes the table must produce the event.
    const ARTIFACT_WRITERS_WITHOUT_PRODUCER: &[(&str, &str)] = &[
        (
            "proxy_helpers.rs",
            "defines the shared `insert_artifact` chokepoint; every caller \
             registers through `register_published_package` (scanned in its own \
             file), so emitting here would double-deliver (#3939)",
        ),
        (
            "test_db_helpers.rs",
            "test-only fixtures that seed rows; not a publish path",
        ),
        (
            "shard_store_tests.rs",
            "test-only module (handlers/conda): seeds catalog rows the upload \
             route does not write (rows with no subdir, metadata names that \
             differ from the row name, concurrent withdrawals) to pin the \
             stored-shard rebuild (#4978); not a publish path",
        ),
        (
            "repodata_render_tests.rs",
            "test-only module (handlers/conda): seeds catalog rows of shapes the \
             upload route cannot produce, to pin the conda cursor render; not a \
             publish path",
        ),
    ];

    /// What counts as an `artifact.uploaded` producer reference in a handler:
    /// the hosted-publish catalog registration (which emits), the
    /// row-holding emit used by Git LFS and chunked upload completion, and
    /// the promotion copy's announcement (promotion and approval, #6549).
    const ARTIFACT_UPLOADED_PRODUCER_REFS: &[&str] = &[
        "register_published_package",
        ".emit_artifact_uploaded(",
        "announce_promoted_copy(",
    ];

    /// True when `src` writes the `artifacts` table: a raw
    /// `INSERT INTO artifacts` (not `artifacts_*` / `artifact_metadata`) or a
    /// call through the shared `insert_artifact` helper.
    fn writes_artifacts(src: &str) -> bool {
        const INSERT: &str = "INSERT INTO artifacts";
        let raw = src.match_indices(INSERT).any(|(at, _)| {
            !src[at + INSERT.len()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        raw || src.contains("insert_artifact(")
    }

    /// Map each `api/handlers` file that writes `artifacts` in production code
    /// to whether it references an `artifact.uploaded` producer.
    fn handler_artifact_writers() -> std::collections::BTreeMap<String, bool> {
        let mut out = std::collections::BTreeMap::new();
        for path in rust_sources("src/api/handlers") {
            let body = std::fs::read_to_string(&path).unwrap_or_default();
            let src = production_source(&body);
            if !writes_artifacts(src) {
                continue;
            }
            let file = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let produces = ARTIFACT_UPLOADED_PRODUCER_REFS
                .iter()
                .any(|r| src.contains(r));
            out.insert(file, produces);
        }
        out
    }

    /// THE #3939 gate: a handler that writes an `artifacts` row must also
    /// produce `artifact.uploaded`, or a webhook subscriber silently hears
    /// nothing for that format (cran, hex, ansible, puppet, rubygems, the
    /// promotion and approval copies, Git LFS and chunked uploads all did).
    /// The allowlist is checked in both directions so it cannot rot.
    #[test]
    fn every_handler_that_writes_artifacts_produces_artifact_uploaded() {
        let writers = handler_artifact_writers();
        let allowed: std::collections::BTreeSet<&str> = ARTIFACT_WRITERS_WITHOUT_PRODUCER
            .iter()
            .map(|(f, _)| *f)
            .collect();

        let silent: Vec<&str> = writers
            .iter()
            .filter(|(file, produces)| !**produces && !allowed.contains(file.as_str()))
            .map(|(file, _)| file.as_str())
            .collect();
        assert!(
            silent.is_empty(),
            "these handlers write `artifacts` but never produce artifact.uploaded, \
             so webhooks never fire for them: {silent:?}. Call \
             package_service::register_published_package (hosted publish) or \
             EventBus::emit_artifact_uploaded (row already in hand), or record \
             the reason in ARTIFACT_WRITERS_WITHOUT_PRODUCER."
        );

        let stale: Vec<&str> = allowed
            .iter()
            .filter(|f| writers.get(**f) != Some(&false))
            .copied()
            .collect();
        assert!(
            stale.is_empty(),
            "ARTIFACT_WRITERS_WITHOUT_PRODUCER entries that no longer write \
             `artifacts` silently (or no longer exist): {stale:?}. Remove them."
        );
    }

    /// The writer gate is only as good as its scanner: it must find the
    /// formats known to write `artifacts` both ways (raw SQL and the shared
    /// helper), or the gate above would pass vacuously.
    #[test]
    fn artifact_writer_scanner_finds_known_writers() {
        let writers = handler_artifact_writers();
        for known in ["cargo.rs", "hex.rs", "promotion.rs", "proxy_helpers.rs"] {
            assert!(
                writers.contains_key(known),
                "the artifact-writer scanner must flag {known}; it found {writers:?}"
            );
        }
        assert!(writers.len() >= 25, "suspiciously few writers: {writers:?}");
    }

    #[test]
    fn writes_artifacts_matches_the_table_not_its_neighbours() {
        assert!(writes_artifacts(
            "sqlx::query(\"INSERT INTO artifacts (id) VALUES ($1)\")"
        ));
        assert!(writes_artifacts("INSERT INTO artifacts\n"));
        assert!(writes_artifacts("proxy_helpers::insert_artifact(&db, art)"));
        assert!(!writes_artifacts(
            "INSERT INTO artifact_metadata (artifact_id)"
        ));
        assert!(!writes_artifacts("INSERT INTO artifacts_archive (id)"));
        assert!(!writes_artifacts("SELECT * FROM artifacts"));
    }

    use super::*;

    fn sample_event(event_type: &str) -> DomainEvent {
        DomainEvent {
            event_type: event_type.to_string(),
            entity_id: "550e8400-e29b-41d4-a716-446655440000".into(),
            repository_id: None,
            actor: Some("alice".into()),
            timestamp: "2026-04-08T12:00:00Z".into(),
            data: None,
        }
    }

    // -----------------------------------------------------------------------
    // map_event_type: every WebhookEvent variant must map
    // -----------------------------------------------------------------------

    #[test]
    fn test_map_artifact_uploaded() {
        assert_eq!(
            map_event_type("artifact.uploaded"),
            Some("artifact_uploaded")
        );
    }

    #[test]
    fn test_map_artifact_created_aliases_uploaded() {
        // The EventBus uses ".created"; the webhook system uses "uploaded".
        // The same alias also lives in email_dispatcher::map_event_type.
        assert_eq!(
            map_event_type("artifact.created"),
            Some("artifact_uploaded")
        );
    }

    #[test]
    fn test_map_artifact_deleted() {
        assert_eq!(map_event_type("artifact.deleted"), Some("artifact_deleted"));
    }

    #[test]
    fn test_map_repository_created() {
        assert_eq!(
            map_event_type("repository.created"),
            Some("repository_created")
        );
    }

    #[test]
    fn test_map_repository_deleted() {
        assert_eq!(
            map_event_type("repository.deleted"),
            Some("repository_deleted")
        );
    }

    #[test]
    fn test_map_user_created() {
        assert_eq!(map_event_type("user.created"), Some("user_created"));
    }

    #[test]
    fn test_map_user_deleted() {
        assert_eq!(map_event_type("user.deleted"), Some("user_deleted"));
    }

    #[test]
    fn test_map_build_started() {
        assert_eq!(map_event_type("build.started"), Some("build_started"));
    }

    #[test]
    fn test_map_build_completed() {
        assert_eq!(map_event_type("build.completed"), Some("build_completed"));
    }

    #[test]
    fn test_map_build_failed() {
        assert_eq!(map_event_type("build.failed"), Some("build_failed"));
    }

    #[test]
    fn test_map_unknown_returns_none() {
        // Unmapped events are silently skipped, not panicked over.
        assert_eq!(map_event_type("permission.created"), None);
        assert_eq!(map_event_type("group.member_added"), None);
        assert_eq!(map_event_type(""), None);
        assert_eq!(map_event_type("totally.bogus"), None);
    }

    #[test]
    fn test_map_covers_all_webhook_event_variants() {
        // Compile-time fence: an exhaustive match over `WebhookEvent`
        // produces the (event_bus_input, expected_output) pair for every
        // variant. If a new variant is added to `WebhookEvent`, this match
        // FAILS TO COMPILE until both the match arm here AND the runtime
        // dispatch in `map_event_type` above are updated. That is the
        // entire point: hand-maintained lists drift silently.
        use crate::api::handlers::webhooks::WebhookEvent;

        fn expected_pair(v: &WebhookEvent) -> (&'static str, &'static str) {
            match v {
                WebhookEvent::ArtifactUploaded => ("artifact.uploaded", "artifact_uploaded"),
                WebhookEvent::ArtifactDeleted => ("artifact.deleted", "artifact_deleted"),
                WebhookEvent::RepositoryCreated => ("repository.created", "repository_created"),
                WebhookEvent::RepositoryDeleted => ("repository.deleted", "repository_deleted"),
                WebhookEvent::UserCreated => ("user.created", "user_created"),
                WebhookEvent::UserDeleted => ("user.deleted", "user_deleted"),
                WebhookEvent::BuildStarted => ("build.started", "build_started"),
                WebhookEvent::BuildCompleted => ("build.completed", "build_completed"),
                WebhookEvent::BuildFailed => ("build.failed", "build_failed"),
                WebhookEvent::AgeGateQueued => ("age_gate.queued", "age_gate_queued"),
                WebhookEvent::AgeGateApproved => ("age_gate.approved", "age_gate_approved"),
                WebhookEvent::AgeGateRejected => ("age_gate.rejected", "age_gate_rejected"),
                WebhookEvent::AgeGateReopened => ("age_gate.reopened", "age_gate_reopened"),
                WebhookEvent::ProxyScanVulnerable => {
                    ("proxy_scan.vulnerable", "proxy_scan_vulnerable")
                }
            }
        }

        // Hand-listed for the body of the test; the exhaustive match above
        // is what the fence relies on. If you add a variant, the compiler
        // forces you to extend `expected_pair`, and you should also extend
        // this list so the runtime side actually exercises every variant.
        let all_variants = [
            WebhookEvent::ArtifactUploaded,
            WebhookEvent::ArtifactDeleted,
            WebhookEvent::RepositoryCreated,
            WebhookEvent::RepositoryDeleted,
            WebhookEvent::UserCreated,
            WebhookEvent::UserDeleted,
            WebhookEvent::BuildStarted,
            WebhookEvent::BuildCompleted,
            WebhookEvent::BuildFailed,
            WebhookEvent::AgeGateQueued,
            WebhookEvent::AgeGateApproved,
            WebhookEvent::AgeGateRejected,
            WebhookEvent::AgeGateReopened,
            WebhookEvent::ProxyScanVulnerable,
        ];

        for variant in &all_variants {
            let (bus_input, expected) = expected_pair(variant);
            assert_eq!(
                map_event_type(bus_input),
                Some(expected),
                "variant {:?} maps {} -> {}",
                variant,
                bus_input,
                expected
            );
            // Also assert the WebhookEvent::Display matches the mapped form
            // so the wire identifier stays in lockstep with the Rust enum.
            assert_eq!(variant.to_string(), expected);
        }
    }

    // -----------------------------------------------------------------------
    // build_event_payload
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_event_payload_shape() {
        let event = sample_event("artifact.created");
        let payload = build_event_payload(&event, "artifact_uploaded");
        let obj = payload.as_object().unwrap();

        // v1 emits exactly four keys: event, entity_id, actor, timestamp.
        // The `payload` key is OMITTED (not serialized as null) until E4
        // wires up the per-event enrichment. Receivers see a missing key,
        // not a null value, so they can tell v1 apart from a deliberate
        // v2-null-payload.
        assert_eq!(obj.len(), 4);
        assert_eq!(payload["event"], "artifact_uploaded");
        assert_eq!(payload["entity_id"], "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(payload["actor"], "alice");
        assert_eq!(payload["timestamp"], "2026-04-08T12:00:00Z");
        assert!(
            obj.get("payload").is_none(),
            "v1 must omit the payload key entirely, not emit null"
        );
    }

    #[test]
    fn test_build_event_payload_omits_payload_key_not_null() {
        // Explicit fence: serialising-then-parsing must not introduce a
        // payload key. If a future change writes `"payload": null` instead
        // of omitting it, this test fails loudly.
        let event = sample_event("artifact.created");
        let payload = build_event_payload(&event, "artifact_uploaded");
        let serialized = serde_json::to_string(&payload).unwrap();
        assert!(
            !serialized.contains("\"payload\""),
            "serialized v1 payload must not contain a payload key, got: {}",
            serialized
        );
    }

    #[test]
    fn test_build_event_payload_uses_mapped_event_name() {
        // The payload's "event" field is the underscore (mapped) form, not
        // the dotted EventBus form. Consumers see snake_case identifiers.
        let event = sample_event("artifact.created");
        let payload = build_event_payload(&event, "artifact_uploaded");
        assert_eq!(payload["event"], "artifact_uploaded");
        assert_ne!(payload["event"], "artifact.created");
    }

    #[test]
    fn test_build_event_payload_no_actor() {
        let event = DomainEvent {
            event_type: "user.deleted".into(),
            entity_id: "u-7".into(),
            repository_id: None,
            actor: None,
            timestamp: "2026-01-01T00:00:00Z".into(),
            data: None,
        };
        let payload = build_event_payload(&event, "user_deleted");
        assert!(payload["actor"].is_null());
    }

    #[test]
    fn test_build_event_payload_is_valid_json() {
        let event = sample_event("artifact.deleted");
        let payload = build_event_payload(&event, "artifact_deleted");
        let serialized = serde_json::to_string(&payload).unwrap();
        let reparsed: serde_json::Value = serde_json::from_str(&serialized).unwrap();
        assert_eq!(reparsed, payload);
    }

    #[test]
    fn test_build_event_payload_preserves_timestamp_format() {
        // The timestamp is passed through verbatim. Consumers parse RFC 3339.
        let event = DomainEvent {
            event_type: "build.failed".into(),
            entity_id: "build-99".into(),
            repository_id: None,
            actor: Some("ci".into()),
            timestamp: "2026-04-27T16:30:00.123456789Z".into(),
            data: None,
        };
        let payload = build_event_payload(&event, "build_failed");
        assert_eq!(payload["timestamp"], "2026-04-27T16:30:00.123456789Z");
    }

    #[test]
    fn test_build_event_payload_flattens_producer_data() {
        // #5160: structured detail is flattened into the envelope so receivers
        // see one object. The reserved keys win if a producer tries to shadow
        // them.
        let mut event = sample_event("proxy_scan.vulnerable");
        event.data = Some(serde_json::json!({
            "repository_key": "remote",
            "max_severity": "critical",
            "event": "spoofed",
        }));
        let payload = build_event_payload(&event, "proxy_scan_vulnerable");
        assert_eq!(payload["event"], "proxy_scan_vulnerable");
        assert_eq!(payload["repository_key"], "remote");
        assert_eq!(payload["max_severity"], "critical");
        assert!(payload.get("data").is_none());
    }

    #[test]
    fn test_event_max_severity_reads_only_from_data() {
        let mut event = sample_event("proxy_scan.vulnerable");
        assert_eq!(event_max_severity(&event), None);
        event.data = Some(serde_json::json!({"max_severity": "high"}));
        assert_eq!(event_max_severity(&event), Some("high"));
        event.data = Some(serde_json::json!({"max_severity": 42}));
        assert_eq!(event_max_severity(&event), None);
    }

    #[test]
    fn test_webhook_min_severity_ordering() {
        // Severity is an enum ordering (Critical=0 .. Info=4), not lexical.
        // A threshold admits anything at least as severe as itself, so a
        // `high` threshold admits `critical` but rejects `medium`, and a
        // `low` threshold admits `critical` but rejects `info`.
        assert!(webhook_accepts_severity(Some("high"), Some("critical")));
        assert!(webhook_accepts_severity(Some("high"), Some("high")));
        assert!(!webhook_accepts_severity(Some("high"), Some("medium")));
        assert!(webhook_accepts_severity(Some("low"), Some("critical")));
        assert!(!webhook_accepts_severity(Some("low"), Some("info")));
        assert!(webhook_accepts_severity(Some("info"), Some("info")));
    }

    #[test]
    fn test_webhook_min_severity_absent_values_pass() {
        // No configured filter accepts everything, and a verdict with no
        // recorded severity is delivered under every filter (the serve gate
        // blocks an ungraded verdict under every policy too).
        assert!(webhook_accepts_severity(None, Some("critical")));
        assert!(webhook_accepts_severity(Some("critical"), None));
        // An alias recognized by `Severity::from_str_loose` is accepted too.
        assert!(webhook_accepts_severity(Some("moderate"), Some("high")));
    }

    // -----------------------------------------------------------------------
    // Skipped event types: producer must not panic
    // -----------------------------------------------------------------------

    #[test]
    fn test_unmapped_event_returns_none_safely() {
        // A handful of permission/group events fire but have no webhook
        // counterpart. Make sure the mapper is total over a representative
        // sample we observe in production grep.
        let unmapped = [
            "permission.created",
            "permission.updated",
            "permission.deleted",
            "group.created",
            "group.updated",
            "group.deleted",
            "group.member_added",
            "group.member_removed",
            "service_account.created",
            "service_account.deleted",
            "quality_gate.created",
            "quality_gate.updated",
            "quality_gate.deleted",
            "quarantine.added",
            "scan.completed",
            "scan.vulnerability_found",
        ];
        for ev in unmapped {
            assert_eq!(map_event_type(ev), None, "{} should be unmapped", ev);
        }
    }

    // -----------------------------------------------------------------------
    // Batched INSERT contract (issue #949)
    // -----------------------------------------------------------------------
    //
    // The full end-to-end producer loop (publish event, look up webhooks,
    // assert webhook_deliveries rows) is covered by issue #952 once the
    // embedded-Postgres harness lands. Until then we exercise the pieces
    // that are pure functions and document the SQL shape the batched
    // path depends on.

    #[test]
    fn test_batch_insert_sql_uses_unnest_over_uuid_array() {
        // Fence: if anyone reverts the producer to a per-row INSERT loop,
        // this canary spot-checks that the batch SQL still contains the
        // UNNEST-over-uuid[] pattern. The integration test in #952 will
        // exercise the actual SQL against a real Postgres.
        assert!(
            BATCH_INSERT_DELIVERIES_SQL.contains("UNNEST($1::uuid[])"),
            "webhook producer must batch-insert via UNNEST to avoid N+1 (issue #949)"
        );
    }

    #[test]
    fn test_batch_insert_sql_targets_webhook_deliveries_table() {
        // The producer inserts into `webhook_deliveries`, not a renamed
        // table. If the schema is renamed, both the migration and this
        // string must change together.
        assert!(
            BATCH_INSERT_DELIVERIES_SQL.contains("INTO webhook_deliveries"),
            "batch SQL must target the webhook_deliveries table"
        );
    }

    #[test]
    fn test_batch_insert_sql_binds_event_and_payload_as_scalars() {
        // $2 is the event type, $3 is the JSON payload. They are broadcast
        // across every row produced by the UNNEST; the SELECT list must
        // reference them positionally so SQLx's bind order matches.
        let sql = BATCH_INSERT_DELIVERIES_SQL;
        assert!(sql.contains("$1::uuid[]"));
        assert!(sql.contains("$2"));
        assert!(sql.contains("$3"));
        // The SELECT list shape: id (from UNNEST), $2 (event), $3 (payload),
        // then constants for attempts/next_retry_at/success.
        assert!(sql.contains("SELECT id, $2, $3, 0, NOW(), false"));
    }

    #[test]
    fn test_batch_insert_sql_writes_zero_attempts_and_unscheduled_retry() {
        // New rows start at attempts=0 and next_retry_at=NOW() so the retry
        // scheduler picks them up on the next 30s tick. success=false marks
        // them as needing a delivery attempt.
        let sql = BATCH_INSERT_DELIVERIES_SQL;
        assert!(sql.contains(", 0, NOW(), false"));
    }

    #[test]
    fn test_collect_webhook_ids_empty_slice() {
        let ids = collect_webhook_ids(&[]);
        assert!(ids.is_empty());
    }

    #[test]
    fn test_collect_webhook_ids_preserves_order() {
        // The metric loop emits one event per row in the batch and relies on
        // the count matching `webhook_ids.len()`. Verify the helper keeps
        // every row and preserves order so the per-row count is exact.
        let a = uuid::Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let b = uuid::Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
        let c = uuid::Uuid::parse_str("33333333-3333-3333-3333-333333333333").unwrap();
        let rows = vec![
            MatchingWebhookRow {
                id: a,
                min_severity: None,
            },
            MatchingWebhookRow {
                id: b,
                min_severity: Some("high".into()),
            },
            MatchingWebhookRow {
                id: c,
                min_severity: None,
            },
        ];
        let ids = collect_webhook_ids(&rows);
        assert_eq!(ids, vec![a, b, c]);
    }

    #[test]
    fn test_collect_webhook_ids_keeps_duplicates() {
        // The lookup query does not DISTINCT, so if the schema ever allows
        // duplicate ids the producer would bind them all. Make sure the
        // helper does not silently de-dup either.
        let a = uuid::Uuid::parse_str("44444444-4444-4444-4444-444444444444").unwrap();
        let rows = vec![
            MatchingWebhookRow {
                id: a,
                min_severity: None,
            },
            MatchingWebhookRow {
                id: a,
                min_severity: None,
            },
        ];
        let ids = collect_webhook_ids(&rows);
        assert_eq!(ids.len(), 2);
        assert_eq!(ids[0], a);
        assert_eq!(ids[1], a);
    }

    #[test]
    fn test_record_batch_enqueue_outcome_success_does_not_panic() {
        // The metrics layer is an in-process counter; we cannot easily read
        // it back from a unit test without a recorder fixture. The behaviour
        // we are pinning here is that the helper accepts both success and
        // failure branches and does not panic on zero-batch or large-batch
        // sizes. Future work (issue #952) wires up a real recorder.
        record_batch_enqueue_outcome("artifact_uploaded", 0, true);
        record_batch_enqueue_outcome("artifact_uploaded", 1, true);
        record_batch_enqueue_outcome("artifact_uploaded", 250, true);
    }

    #[test]
    fn test_record_batch_enqueue_outcome_failure_does_not_panic() {
        record_batch_enqueue_outcome("artifact_uploaded", 0, false);
        record_batch_enqueue_outcome("artifact_uploaded", 1, false);
        record_batch_enqueue_outcome("artifact_uploaded", 250, false);
    }

    #[test]
    fn test_record_batch_enqueue_outcome_accepts_every_mapped_event() {
        // The mapped event string is whatever `map_event_type` returns. Make
        // sure the metric helper accepts every value the mapper can produce.
        for ev in [
            "artifact.uploaded",
            "artifact.created",
            "artifact.deleted",
            "repository.created",
            "repository.deleted",
            "user.created",
            "user.deleted",
            "build.started",
            "build.completed",
            "build.failed",
            "age_gate.queued",
            "age_gate.approved",
            "age_gate.rejected",
            "age_gate.reopened",
            "proxy_scan.vulnerable",
        ] {
            let mapped = map_event_type(ev).expect("mapper must cover this event");
            record_batch_enqueue_outcome(mapped, 1, true);
            record_batch_enqueue_outcome(mapped, 1, false);
        }
    }
}
