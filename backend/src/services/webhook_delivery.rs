//! Delivers webhooks: claims due deliveries, signs and sends them, and backs
//! off or dead-letters the ones that fail.
//!
//! The web API for webhooks is `api::handlers::webhooks`. Its test and redeliver
//! requests build and sign with the functions here.

use uuid::Uuid;

use crate::error::Result;
use crate::services::cluster_work::{Claimed, WorkerIdentity};
use crate::services::webhook_secret_crypto;
use crate::services::webhook_signing::SigningMode;
use crate::services::webhook_signing_keys::{self, InstanceSigningKey};

/// How many receiver response bytes the three delivery paths keep for
/// troubleshooting (#6403). Request timeouts bound time, not size, so the body
/// needs its own cap. `WEBHOOK_RESPONSE_BODY_MAX_BYTES` overrides it.
pub(crate) const WEBHOOK_RESPONSE_BODY_MAX_BYTES_DEFAULT: usize = 4 * 1024;

pub(crate) fn webhook_response_body_max_bytes() -> usize {
    parse_webhook_response_body_max_bytes(
        std::env::var("WEBHOOK_RESPONSE_BODY_MAX_BYTES")
            .ok()
            .as_deref(),
    )
}

pub(crate) fn parse_webhook_response_body_max_bytes(raw: Option<&str>) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(WEBHOOK_RESPONSE_BODY_MAX_BYTES_DEFAULT)
}

pub(crate) fn truncated_response_body_marker(limit: usize, declared_len: Option<u64>) -> String {
    match declared_len {
        Some(total) => format!(" ... [truncated, {limit} of {total} bytes]"),
        None => format!(" ... [truncated, {limit}+ bytes]"),
    }
}

/// Read at most `limit` bytes of a receiver's response for the delivery log.
///
/// Streaming stops at the cap: an oversized body is never fully buffered, and
/// the remainder is left unread when the response is dropped. Status-code
/// handling stays with the caller, so a body read failure only loses the
/// excerpt, never changes the delivery outcome (#6403).
pub(crate) async fn read_bounded_response_body(
    response: reqwest::Response,
    limit: usize,
) -> Option<String> {
    use futures::StreamExt;

    let declared_len = response.content_length();
    let mut stream = response.bytes_stream();
    let mut kept = Vec::new();
    let mut overflow = false;

    loop {
        let Some(chunk) = stream.next().await else {
            break;
        };
        let chunk = chunk.ok()?;
        let remaining = limit - kept.len();
        if chunk.len() > remaining {
            kept.extend_from_slice(&chunk[..remaining]);
            // The cap can be crossed inside one chunk, not only by a chunk
            // arriving after the cap is full.
            overflow = true;
            break;
        }
        kept.extend_from_slice(&chunk);
    }

    let truncated =
        overflow || (kept.len() == limit && declared_len.is_some_and(|total| total > limit as u64));
    let mut body = String::from_utf8_lossy(&kept).into_owned();
    if truncated {
        body.push_str(&truncated_response_body_marker(limit, declared_len));
    }
    Some(body)
}

/// Validate a webhook URL to prevent SSRF attacks.
///
/// Blocks URLs pointing to private/internal networks, loopback addresses,
/// link-local addresses (AWS/cloud metadata), and known internal hostnames.
///
/// Reads `WEBHOOK_ALLOW_PRIVATE_IPS` (not `UPSTREAM_ALLOW_PRIVATE_IPS`)
/// for the RFC1918 / IPv6 unique-local relaxation toggle. Split from the
/// upstream env var in issue #1435 so a test cluster that needs to allow
/// webhook deliveries to a local mock receiver does not also relax the
/// SSRF guard on the remote-proxy upstream path.
pub(crate) fn validate_webhook_url(url_str: &str) -> Result<()> {
    crate::util::validation::validate_outbound_webhook_url(url_str, "Webhook URL")
}

/// Background-task entry point: clear expired previous-secret material so
/// stale ciphertext does not linger past the rotation overlap window.
///
/// Returns the number of rows updated. Safe to call from a scheduler tick.
pub async fn cleanup_expired_previous_secrets(
    db: &sqlx::PgPool,
) -> std::result::Result<u64, sqlx::Error> {
    let result = sqlx::query(
        r#"
        UPDATE webhooks
        SET secret_previous_encrypted  = NULL,
            secret_previous_expires_at = NULL
        WHERE secret_previous_encrypted IS NOT NULL
          AND secret_previous_expires_at IS NOT NULL
          AND secret_previous_expires_at <= NOW()
        "#,
    )
    .execute(db)
    .await?;
    Ok(result.rows_affected())
}

/// V2 retry schedule: 12 attempts, jittered exponential, capped near 24h.
/// `attempt` is 1-indexed (the attempt number we are scheduling).
///
/// Schedule (without jitter): 30s, 1m, 2m, 5m, 10m, 30m, 1h, 2h, 4h, 8h,
/// 16h, 24h. Total max retry window: ~37h, but most failures resolve in
/// the first hour. Each computed delay is jittered +/- 20% so a herd of
/// receivers that all fail at the same instant don't synchronize their
/// next retry.
fn webhook_retry_delay_secs(attempt: i32) -> i64 {
    let base = base_delay_secs(attempt);
    apply_jitter(base, deterministic_jitter_seed(attempt))
}

/// Pure base-schedule lookup, exposed for tests so they can pin the
/// schedule without dealing with jitter randomness.
pub(crate) fn base_delay_secs(attempt: i32) -> i64 {
    match attempt {
        1 => 30,
        2 => 60,
        3 => 120,
        4 => 300,
        5 => 600,
        6 => 1_800,
        7 => 3_600,
        8 => 7_200,
        9 => 14_400,
        10 => 28_800,
        11 => 57_600,
        _ => 86_400,
    }
}

/// Apply +/- 20% jitter to a base delay. A `seed` of 0 returns the base
/// unchanged so unit tests can opt out of randomness.
pub(crate) fn apply_jitter(base: i64, seed: u64) -> i64 {
    if seed == 0 {
        return base;
    }
    let span = (base / 5).max(1);
    let mag = (seed as i64).rem_euclid(span);
    let delta = if seed & 1 == 0 { mag } else { -mag };
    (base + delta).max(1)
}

/// Cheap PRNG seed used at runtime; tests can pass 0 to disable jitter.
fn deterministic_jitter_seed(attempt: i32) -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    nanos
        .wrapping_add(attempt as u64)
        .wrapping_mul(2_654_435_761)
}

/// Outcome of a webhook delivery retry attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RetryOutcome {
    /// Delivery succeeded (2xx status).
    Success,
    /// Max attempts exhausted, delivery is dead-lettered.
    DeadLetter,
    /// Should retry after the given delay in seconds.
    Retry { delay_secs: i64 },
}

/// Determine the outcome of a webhook delivery attempt.
///
/// Given the current attempt count, max attempts, and whether the HTTP call
/// succeeded, returns whether to mark success, dead-letter, or schedule a retry.
pub(crate) fn determine_retry_outcome(
    success: bool,
    current_attempts: i32,
    max_attempts: i32,
) -> RetryOutcome {
    let new_attempts = current_attempts + 1;
    if success {
        RetryOutcome::Success
    } else if new_attempts >= max_attempts {
        RetryOutcome::DeadLetter
    } else {
        RetryOutcome::Retry {
            delay_secs: webhook_retry_delay_secs(new_attempts),
        }
    }
}

/// Check whether an HTTP status code indicates a successful webhook delivery.
pub(crate) fn is_webhook_delivery_success(status_code: u16) -> bool {
    (200..300).contains(&status_code)
}

/// A row from the webhook_deliveries retry queue.
#[derive(Debug)]
pub(crate) struct RetryDeliveryRow {
    pub id: uuid::Uuid,
    pub webhook_id: uuid::Uuid,
    pub event: String,
    pub payload: serde_json::Value,
    pub attempts: i32,
    pub max_attempts: i32,
}

/// Inputs to the v2-wire-contract header builder. Captured as a struct so
/// the three delivery paths (test endpoint, retry path, manual redeliver)
/// can share one well-tested header set.
pub(crate) struct DeliveryHeaderInputs<'a> {
    pub delivery_id: Uuid,
    /// Destination webhook. Bound into every `v2=` signature and sent as
    /// `X-ArtifactKeeper-Webhook-Id` when one is present (#921).
    pub webhook_id: Uuid,
    pub event: &'a str,
    pub event_version: &'a str,
    /// `Some(n)` on the retry path (1-indexed), `None` on the test/redeliver paths.
    pub retry_attempt: Option<i32>,
    /// Caller-supplied custom headers from the webhook row's `headers` JSON.
    pub custom_headers: Option<&'a serde_json::Value>,
    /// Webhook secrets ordered current-first. Empty means "no signing
    /// configured" and the signature header is omitted.
    pub secrets: &'a [&'a str],
    /// Ed25519 keys that add a `v2=<kid>:<sig>` token each (#921). Empty for
    /// `signing_mode = hmac`, which keeps that mode's header byte-identical.
    pub v2_keys: &'a [InstanceSigningKey],
    /// `t=<unix_secs>` value embedded in the signature header. Caller MUST
    /// pass the same value to `webhook_signing::render_header`.
    pub unix_secs: i64,
    /// Bytes that will be POSTed. Must equal the bytes signed by
    /// `webhook_signing::render_header`.
    pub body_bytes: &'a [u8],
}

/// Build the full ordered header set for a v2 webhook delivery. Returns
/// `(header_name, header_value)` pairs so callers can fold them into a
/// `reqwest::RequestBuilder` or assert against them in tests. The order
/// matches the spec: required headers first, custom headers second,
/// signature headers last.
pub(crate) fn build_delivery_request_headers(
    inputs: &DeliveryHeaderInputs<'_>,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::with_capacity(16);

    out.push(("Content-Type".into(), "application/json".into()));
    // v2 headers
    out.push((
        "X-ArtifactKeeper-Delivery".into(),
        inputs.delivery_id.to_string(),
    ));
    out.push(("X-ArtifactKeeper-Event".into(), inputs.event.into()));
    out.push((
        "X-ArtifactKeeper-Event-Version".into(),
        inputs.event_version.into(),
    ));
    if let Some(attempt) = inputs.retry_attempt {
        out.push(("X-ArtifactKeeper-Retry-Attempt".into(), attempt.to_string()));
    }
    // legacy headers (dropped in v1.3.0)
    out.push(("X-Webhook-Event".into(), inputs.event.into()));
    out.push(("X-Webhook-Delivery".into(), inputs.delivery_id.to_string()));
    if let Some(attempt) = inputs.retry_attempt {
        out.push(("X-Webhook-Retry-Attempt".into(), attempt.to_string()));
    }

    // Custom headers from the webhook row.
    if let Some(h) = inputs.custom_headers {
        if let Some(obj) = h.as_object() {
            for (key, value) in obj {
                if let Some(v) = value.as_str() {
                    out.push((key.clone(), v.to_string()));
                }
            }
        }
    }

    // The v2 signature covers the destination webhook id; tell the receiver
    // which id it was signed for. Only sent with a v2 token, so `hmac`
    // webhooks keep their exact pre-#921 header set.
    if !inputs.v2_keys.is_empty() {
        out.push((
            "X-ArtifactKeeper-Webhook-Id".into(),
            inputs.webhook_id.to_string(),
        ));
    }

    // Signature headers (if configured). The legacy header is HMAC-only,
    // so an asymmetric-only webhook sends just the v2 header.
    if !inputs.secrets.is_empty() || !inputs.v2_keys.is_empty() {
        let sig_header = crate::services::webhook_signing::render_signature_header(
            inputs.unix_secs,
            inputs.webhook_id,
            inputs.body_bytes,
            inputs.secrets,
            inputs.v2_keys,
        );
        out.push(("X-ArtifactKeeper-Signature".into(), sig_header));
    }
    // The legacy header carries no timestamp, so it signs the body alone
    // (#5234); the timestamped form lives only in the `v1=` token above.
    if let Some(current) = inputs.secrets.first() {
        let legacy_sig =
            crate::services::webhook_signing::compute_legacy_signature(current, inputs.body_bytes);
        out.push((
            "X-Webhook-Signature".into(),
            format!("sha256={}", legacy_sig),
        ));
    }

    out
}

/// Pure decision logic for `load_active_secrets`. Takes the already-loaded
/// encrypted bytes and the previous-secret expiry, decrypts each via
/// `webhook_secret_crypto::decrypt_secret`, and returns the surfaced
/// secrets in current-first order. Bytes that are empty or that fail to
/// decrypt are silently skipped (with a tracing::warn from the I/O
/// wrapper); this function does no logging itself so unit tests can pin
/// behavior without intercepting tracing output.
///
/// Returns a tuple `(secrets, decrypt_failures)` so the wrapper can log
/// each failure with a stable message format. The Vec contents matter
/// for the wire contract; the failure count is purely diagnostic.
pub(crate) fn decide_active_secrets(
    current_encrypted: Option<&[u8]>,
    previous_encrypted: Option<&[u8]>,
    previous_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    now: chrono::DateTime<chrono::Utc>,
) -> (Vec<String>, usize) {
    let mut out: Vec<String> = Vec::with_capacity(2);
    let mut failures: usize = 0;

    if let Some(bytes) = current_encrypted {
        if !bytes.is_empty() {
            match webhook_secret_crypto::decrypt_secret(bytes) {
                Ok(s) => out.push(s),
                Err(_) => failures += 1,
            }
        }
    }

    if let (Some(bytes), Some(exp)) = (previous_encrypted, previous_expires_at) {
        if !bytes.is_empty() && exp > now {
            match webhook_secret_crypto::decrypt_secret(bytes) {
                Ok(s) => out.push(s),
                Err(_) => failures += 1,
            }
        }
    }

    (out, failures)
}

/// Load and decrypt the secrets that should currently sign deliveries
/// for the given webhook row, together with the row's `signing_mode`.
/// Thin I/O wrapper around `decide_active_secrets`. See that function for
/// the decision logic.
async fn load_active_secrets(
    db: &sqlx::PgPool,
    webhook_id: Uuid,
) -> std::result::Result<(Vec<String>, SigningMode), String> {
    use sqlx::Row;

    let row = sqlx::query(
        r#"
        SELECT secret_encrypted,
               secret_previous_encrypted,
               secret_previous_expires_at,
               signing_mode
        FROM webhooks
        WHERE id = $1
        "#,
    )
    .bind(webhook_id)
    .fetch_optional(db)
    .await
    .map_err(|e| format!("load_active_secrets query: {}", e))?;

    let row = match row {
        Some(r) => r,
        None => return Ok(Default::default()),
    };

    let mode = SigningMode::from_stored(row.get("signing_mode"));
    let cur: Option<Vec<u8>> = row.get("secret_encrypted");
    let prev: Option<Vec<u8>> = row.get("secret_previous_encrypted");
    let exp: Option<chrono::DateTime<chrono::Utc>> = row.get("secret_previous_expires_at");

    let (out, failures) =
        decide_active_secrets(cur.as_deref(), prev.as_deref(), exp, chrono::Utc::now());

    if failures > 0 {
        tracing::warn!(
            webhook_id = %webhook_id,
            failures = failures,
            "one or more webhook secrets failed to decrypt; deliveries may be unsigned"
        );
    }

    Ok((out, mode))
}

/// Signing material for one delivery, already narrowed to the webhook's
/// `signing_mode` (#921).
#[derive(Debug, Default)]
pub(crate) struct DeliverySigning {
    /// HMAC secrets, current first; empty unless the mode uses `v1=`.
    pub(crate) secrets: Vec<String>,
    /// Ed25519 keys; empty unless the mode uses `v2=`.
    pub(crate) v2_keys: Vec<InstanceSigningKey>,
}

impl DeliverySigning {
    pub(crate) fn secret_refs(&self) -> Vec<&str> {
        self.secrets.iter().map(|s| s.as_str()).collect()
    }
}

/// Pure decision for `load_delivery_signing`: keep the HMAC secrets only
/// for `hmac`/`both`, and the instance key only for `asymmetric`/`both`.
/// For `hmac` this returns the secrets untouched and no keys, which is
/// what keeps that mode's wire format byte-identical.
pub(crate) fn select_signing_material(
    mode: SigningMode,
    secrets: Vec<String>,
    instance_key: Option<InstanceSigningKey>,
) -> DeliverySigning {
    DeliverySigning {
        secrets: if mode.uses_hmac() {
            secrets
        } else {
            Vec::new()
        },
        v2_keys: if mode.uses_asymmetric() {
            instance_key.into_iter().collect()
        } else {
            Vec::new()
        },
    }
}

/// Load everything needed to sign a delivery for `webhook_id`. The
/// instance key is only touched for `asymmetric`/`both` webhooks; if it is
/// unavailable the `v2=` token is omitted (logged), mirroring how an
/// undecryptable HMAC secret leaves a delivery unsigned rather than
/// blocking it.
pub(crate) async fn load_delivery_signing(db: &sqlx::PgPool, webhook_id: Uuid) -> DeliverySigning {
    let (secrets, mode) = load_active_secrets(db, webhook_id)
        .await
        .unwrap_or_default();
    let instance_key = if mode.uses_asymmetric() {
        match webhook_signing_keys::ensure_instance_key(db).await {
            Ok(k) => Some(k),
            Err(e) => {
                tracing::warn!(
                    webhook_id = %webhook_id,
                    "webhook signing key unavailable; v2 signature omitted: {}",
                    e
                );
                None
            }
        }
    } else {
        None
    };
    select_signing_material(mode, secrets, instance_key)
}

/// TTL for one webhook retry-delivery claim, in seconds.
///
/// Sized to comfortably cover one send attempt (30s HTTP timeout) plus result
/// bookkeeping; the processor re-extends the claim immediately before each
/// send, so a large claimed batch does not need a batch-sized TTL. If a
/// replica dies mid-send, the delivery becomes claimable again after this
/// long, which is well under the shortest retry backoff step.
const WEBHOOK_RETRY_CLAIM_TTL_SECS: f64 = 120.0;

/// Most deliveries one webhook's lane takes in a single claim (#5195). The
/// lane sends them in order, one at a time; when it finishes, the worker is
/// woken and claims the webhook's next rows, so a busy healthy endpoint drains
/// continuously while other endpoints keep their own lanes.
pub(crate) const WEBHOOK_LANE_ROWS: i64 = 10;

/// Atomically claim due deliveries for up to `max_webhooks` webhooks, at most
/// `per_webhook` rows each (RowClaimedQueue pattern, see
/// [`crate::services::cluster_work`]).
///
/// Rows are locked with `FOR UPDATE SKIP LOCKED` and stamped with a fresh
/// `claim_token` in the same statement, so concurrent replicas drain disjoint
/// deliveries. A row whose previous claim expired (owner crashed mid-send) is
/// claimable again once `next_retry_at` keeps it due.
///
/// Fair per endpoint (#5661, #5195):
/// - every webhook contributes at most `per_webhook` rows, its oldest due ones,
///   so one endpoint's backlog cannot crowd others out of the claim;
/// - a webhook whose oldest due rows are already claimed (a lane is sending
///   them, on this replica or another) is skipped, so each endpoint has one
///   lane in flight and its deliveries go out in `next_retry_at` order;
/// - a webhook in per-endpoint backoff (`delivery_backoff_until` in the
///   future, set after a failed send) is skipped until the backoff ends;
/// - when more webhooks are due than `max_webhooks`, the ones whose oldest due
///   row has waited longest go first.
///
/// Cost is one ordered range scan per webhook over its pending rows
/// (`idx_webhook_deliveries_pending_by_webhook`, migration 417), bounded by
/// `per_webhook`, rather than a ranking of every due row in the table.
///
/// This test-only form restricts the claim to the given webhooks; the worker
/// calls [`claim_due_webhook_deliveries_of`] directly with its free lane
/// count. Tests must never claim unrestricted: the unit tests share one
/// database, and a claim across every webhook holds other tests' fixture rows
/// (and their webhooks' claim locks) while it runs, so their own claims find
/// the endpoint busy and come back empty (#5825, and the #5195 test flake).
#[cfg(test)]
pub(crate) async fn claim_due_webhook_deliveries_for_webhooks(
    db: &sqlx::PgPool,
    webhook_ids: &[Uuid],
    max_webhooks: i64,
    claimed_by: &str,
    claim_ttl_secs: f64,
) -> std::result::Result<Vec<Claimed<RetryDeliveryRow>>, String> {
    claim_due_webhook_deliveries_of(
        db,
        max_webhooks,
        WEBHOOK_LANE_ROWS,
        claimed_by,
        claim_ttl_secs,
        Some(webhook_ids.to_vec()),
    )
    .await
}

/// Lanes per claim kept for endpoints that are not failing (#5195): a claim
/// gives at most `max_webhooks - WEBHOOK_HEALTHY_LANE_RESERVE` lanes to
/// webhooks with consecutive failures, so dead endpoints leaving backoff
/// together cannot take every lane from healthy ones.
const WEBHOOK_HEALTHY_LANE_RESERVE: i64 = 2;

/// Advisory-lock class for the per-webhook claim lock (the issue number).
pub(crate) const WEBHOOK_CLAIM_LOCK_CLASS: i32 = 5195;

/// Statement 1 of the claim: pick the webhooks to give lanes to and take a
/// transaction-scoped advisory lock on each one, skipping any webhook another
/// claimer holds. `heads` reads each webhook's oldest due rows from an
/// index-only, ordered scan of migration 417's index that stops after
/// `per_webhook` rows (reading any other column makes the planner sort the
/// whole backlog); `eligible` looks them up by primary key to drop webhooks
/// whose lane is visibly in flight. The lock is taken on the picked rows only:
/// `picked` is materialized and limited, so the volatile lock call cannot run
/// on rows that are filtered out.
const WEBHOOK_CLAIM_LANES_SQL: &str = r#"
WITH hooks AS (
    SELECT w.id, w.delivery_failures > 0 AS failing
    FROM webhooks w
    WHERE (w.delivery_backoff_until IS NULL OR w.delivery_backoff_until <= NOW())
      AND ($3::uuid[] IS NULL OR w.id = ANY($3))
),
heads AS (
    SELECT h.id AS webhook_id, h.failing, r.id, r.next_retry_at
    FROM hooks h
    CROSS JOIN LATERAL (
        SELECT d.id, d.next_retry_at
        FROM webhook_deliveries d
        WHERE d.webhook_id = h.id
          AND d.success = false
          AND d.attempts < d.max_attempts
          AND d.next_retry_at IS NOT NULL
          AND d.next_retry_at <= NOW()
        ORDER BY d.next_retry_at ASC, d.id ASC
        LIMIT $2
    ) r
),
eligible AS (
    SELECT heads.webhook_id,
           bool_or(heads.failing) AS failing,
           MIN(heads.next_retry_at) AS oldest
    FROM heads
    JOIN webhook_deliveries d ON d.id = heads.id
    GROUP BY heads.webhook_id
    HAVING NOT bool_or(d.claim_expires_at IS NOT NULL AND d.claim_expires_at > NOW())
),
picked AS MATERIALIZED (
    SELECT webhook_id
    FROM (
        SELECT webhook_id, failing, oldest,
               ROW_NUMBER() OVER (PARTITION BY failing ORDER BY oldest, webhook_id) AS nth
        FROM eligible
    ) e
    WHERE NOT failing OR nth <= $4
    ORDER BY oldest ASC, webhook_id ASC
    LIMIT $1
)
SELECT webhook_id
FROM picked
WHERE pg_try_advisory_xact_lock($5, hashtext(webhook_id::text))
"#;

/// Statement 2 of the claim, run after statement 1 in the same transaction,
/// so under a snapshot taken after the webhook locks were acquired: a claimer
/// that held one of these locks before has committed, and its claims are
/// visible here. `lanes` re-checks backoff and in-flight state for the locked
/// webhooks, which makes the one-lane-per-endpoint rule race-free across
/// replicas. `candidate` locks each picked row by primary key and re-checks
/// the due and unclaimed predicates on the locked version; driving the lock
/// from the id list keeps the planner off 067's next_retry_at index, which
/// would walk every due row in the table.
const WEBHOOK_CLAIM_ROWS_SQL: &str = r#"
WITH heads AS (
    SELECT w.id AS webhook_id, r.id, r.next_retry_at
    FROM webhooks w
    CROSS JOIN LATERAL (
        SELECT d.id, d.next_retry_at
        FROM webhook_deliveries d
        WHERE d.webhook_id = w.id
          AND d.success = false
          AND d.attempts < d.max_attempts
          AND d.next_retry_at IS NOT NULL
          AND d.next_retry_at <= NOW()
        ORDER BY d.next_retry_at ASC, d.id ASC
        LIMIT $1
    ) r
    WHERE w.id = ANY($2::uuid[])
      AND (w.delivery_backoff_until IS NULL OR w.delivery_backoff_until <= NOW())
),
lanes AS (
    SELECT heads.webhook_id
    FROM heads
    JOIN webhook_deliveries d ON d.id = heads.id
    GROUP BY heads.webhook_id
    HAVING NOT bool_or(d.claim_expires_at IS NOT NULL AND d.claim_expires_at > NOW())
),
candidate AS (
    SELECT l.id
    FROM (SELECT heads.id FROM heads JOIN lanes USING (webhook_id)) p
    CROSS JOIN LATERAL (
        SELECT d.id
        FROM webhook_deliveries d
        WHERE d.id = p.id
          AND d.success = false
          AND d.next_retry_at IS NOT NULL
          AND d.next_retry_at <= NOW()
          AND d.attempts < d.max_attempts
          AND (d.claim_expires_at IS NULL OR d.claim_expires_at <= NOW())
        FOR UPDATE SKIP LOCKED
    ) l
),
claimed AS (
    UPDATE webhook_deliveries d
    SET claimed_by = $3,
        claim_token = gen_random_uuid(),
        claim_expires_at = NOW() + make_interval(secs => $4)
    FROM candidate
    WHERE d.id = candidate.id
    RETURNING d.id, d.webhook_id, d.event, d.payload, d.attempts, d.max_attempts,
              d.claim_token, d.claimed_by, d.claim_expires_at, d.next_retry_at
)
SELECT id, webhook_id, event, payload, attempts, max_attempts,
       claim_token, claimed_by, claim_expires_at
FROM claimed
ORDER BY next_retry_at ASC, id ASC
"#;

/// The claim, as two statements in one transaction (see
/// [`WEBHOOK_CLAIM_LANES_SQL`] and [`WEBHOOK_CLAIM_ROWS_SQL`]); the advisory
/// locks are released at commit, by which time the claims are visible to
/// every other claimer. `only_webhooks` is `None` on every production path;
/// the same statements, ranking and locking serve the test-only restricted
/// form.
async fn claim_due_webhook_deliveries_of(
    db: &sqlx::PgPool,
    max_webhooks: i64,
    per_webhook: i64,
    claimed_by: &str,
    claim_ttl_secs: f64,
    only_webhooks: Option<Vec<Uuid>>,
) -> std::result::Result<Vec<Claimed<RetryDeliveryRow>>, String> {
    use sqlx::Row;

    let err = |e: sqlx::Error| format!("Failed to claim retry queue: {}", e);
    let mut tx = db.begin().await.map_err(err)?;
    let locked: Vec<Uuid> = sqlx::query_scalar(WEBHOOK_CLAIM_LANES_SQL)
        .bind(max_webhooks)
        .bind(per_webhook)
        .bind(only_webhooks)
        .bind(failing_lane_cap(max_webhooks))
        .bind(WEBHOOK_CLAIM_LOCK_CLASS)
        .fetch_all(&mut *tx)
        .await
        .map_err(err)?;
    if locked.is_empty() {
        tx.commit().await.map_err(err)?;
        return Ok(Vec::new());
    }
    let raw_rows = sqlx::query(WEBHOOK_CLAIM_ROWS_SQL)
        .bind(per_webhook)
        .bind(&locked)
        .bind(claimed_by)
        .bind(claim_ttl_secs)
        .fetch_all(&mut *tx)
        .await
        .map_err(err)?;
    tx.commit().await.map_err(err)?;

    Ok(raw_rows
        .into_iter()
        .map(|row| {
            Claimed::from_claim_row(
                RetryDeliveryRow {
                    id: row.get("id"),
                    webhook_id: row.get("webhook_id"),
                    event: row.get("event"),
                    payload: row.get("payload"),
                    attempts: row.get("attempts"),
                    max_attempts: row.get("max_attempts"),
                },
                row.get("claim_token"),
                row.get("claimed_by"),
                row.get("claim_expires_at"),
            )
        })
        .collect())
}

/// How many of `max_webhooks` lanes one claim may give to failing webhooks.
pub(crate) fn failing_lane_cap(max_webhooks: i64) -> i64 {
    (max_webhooks - WEBHOOK_HEALTHY_LANE_RESERVE).max(0)
}

/// Re-extend the caller's claim on one delivery immediately before the send.
///
/// Returns `false` when the claim was lost (expired and re-claimed by another
/// replica while earlier batch items were being processed) — the caller must
/// then skip the send entirely, because the new owner will POST it.
pub(crate) async fn extend_webhook_delivery_claim(
    db: &sqlx::PgPool,
    delivery: &Claimed<RetryDeliveryRow>,
    claim_ttl_secs: f64,
) -> bool {
    let result = sqlx::query(
        r#"
        UPDATE webhook_deliveries
        SET claim_expires_at = NOW() + make_interval(secs => $2)
        WHERE id = $1
          AND claim_token = $3
        "#,
    )
    .bind(delivery.id)
    .bind(claim_ttl_secs)
    .bind(delivery.claim_token())
    .execute(db)
    .await;

    match result {
        Ok(r) => r.rows_affected() == 1,
        Err(e) => {
            tracing::warn!(
                delivery_id = %delivery.id,
                error = %e,
                "Failed to extend webhook delivery claim; skipping send"
            );
            false
        }
    }
}

/// Mark a claimed delivery as dead (no further retries) without recording an
/// attempt result: webhook deleted/disabled, URL failed validation, or the
/// payload could not be serialized. Token-guarded like every other finalizer.
pub(crate) async fn dead_letter_claimed_delivery(
    db: &sqlx::PgPool,
    delivery: &Claimed<RetryDeliveryRow>,
) {
    let _ = sqlx::query(
        "UPDATE webhook_deliveries \
         SET next_retry_at = NULL, \
             claimed_by = NULL, claim_token = NULL, claim_expires_at = NULL \
         WHERE id = $1 AND claim_token = $2",
    )
    .bind(delivery.id)
    .bind(delivery.claim_token())
    .execute(db)
    .await;
}

/// Upper bound on webhooks whose claimed deliveries are sent concurrently by
/// one replica (#5661). Each webhook's deliveries are sent one at a time, in
/// claim order, so this also caps in-flight sends at one per endpoint.
pub(crate) const WEBHOOK_DELIVERY_CONCURRENCY: usize = 8;

/// How long the delivery worker sleeps when nothing woke it (#5195), in
/// seconds; `WEBHOOK_DELIVERY_POLL_SECS` overrides it (30 was the fixed tick
/// before). New deliveries wake the worker at once (see
/// [`wake_webhook_delivery_worker`]); the poll only picks up rows that became
/// due by time (retries whose backoff elapsed, endpoints leaving backoff, rows
/// enqueued on another replica). One bounded claim query per poll per replica.
const WEBHOOK_DELIVERY_POLL_SECS_DEFAULT: u64 = 5;

/// How often the worker refreshes the per-webhook backlog gauge.
const WEBHOOK_BACKLOG_GAUGE_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// Ceiling on one endpoint's backoff (#5195), in seconds;
/// `WEBHOOK_ENDPOINT_BACKOFF_MAX_SECS` overrides it. The schedule follows the
/// per-delivery retry schedule (30 s, 60 s, 120 s, ...) but stops here, so a
/// receiver that comes back is sent its queued deliveries within five minutes
/// even after a long outage. Every step is at least the poll interval, so a
/// failed endpoint is never re-claimed straight away: `0` leaves exactly that
/// floor, one attempt per poll as before #5195.
pub(crate) const WEBHOOK_ENDPOINT_BACKOFF_MAX_SECS_DEFAULT: i64 = 300;

/// A non-negative whole-seconds setting from the environment, or `default`
/// when it is unset or not a number.
fn env_secs(name: &str, default: i64) -> i64 {
    parse_env_secs(std::env::var(name).ok().as_deref(), default)
}

pub(crate) fn parse_env_secs(raw: Option<&str>, default: i64) -> i64 {
    raw.and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|v| *v >= 0)
        .unwrap_or(default)
}

/// The worker's idle poll interval (at least one second).
fn webhook_delivery_poll() -> std::time::Duration {
    let secs = env_secs(
        "WEBHOOK_DELIVERY_POLL_SECS",
        WEBHOOK_DELIVERY_POLL_SECS_DEFAULT as i64,
    );
    std::time::Duration::from_secs(secs.max(1) as u64)
}

/// The endpoint backoff ceiling in seconds; 0 leaves only the poll-interval
/// floor.
fn webhook_endpoint_backoff_max_secs() -> i64 {
    static MAX: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *MAX.get_or_init(|| {
        env_secs(
            "WEBHOOK_ENDPOINT_BACKOFF_MAX_SECS",
            WEBHOOK_ENDPOINT_BACKOFF_MAX_SECS_DEFAULT,
        )
    })
}

/// Wakes the delivery worker on this replica. Coalesces: any number of calls
/// before the worker next waits produce one extra pass.
pub(crate) static WEBHOOK_DELIVERY_WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Ask the delivery worker to claim now instead of at its next poll. Called by
/// the producer after it enqueues deliveries, by a lane that finished, and when
/// a webhook is re-enabled.
pub fn wake_webhook_delivery_worker() {
    WEBHOOK_DELIVERY_WAKE.notify_one();
}

/// Build the HTTP client every retry-path delivery uses.
pub(crate) fn webhook_delivery_client() -> std::result::Result<reqwest::Client, String> {
    // Webhook trust class: the connect-time SSRF check honors
    // WEBHOOK_ALLOW_PRIVATE_IPS / AK_SSRF_ALLOW_PRIVATE_CIDRS (issue #2380).
    crate::services::http_client::webhook_client_builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {}", e))
}

/// The webhook delivery worker (#5195), spawned once per replica by the
/// scheduler. It never waits for a send: each claimed webhook gets its own
/// lane task, so a receiver that hangs for the full send timeout holds up only
/// its own lane. The worker claims again whenever it is woken (a new delivery
/// was enqueued, or a lane finished and freed its slot) and otherwise every
/// [`webhook_delivery_poll`].
pub async fn run_webhook_delivery_worker(db: sqlx::PgPool) {
    let client = match webhook_delivery_client() {
        Ok(client) => client,
        Err(e) => {
            tracing::error!("Webhook delivery worker not started: {}", e);
            return;
        }
    };
    let lanes = std::sync::Arc::new(tokio::sync::Semaphore::new(WEBHOOK_DELIVERY_CONCURRENCY));
    let poll = webhook_delivery_poll();
    tracing::info!(
        poll_secs = poll.as_secs(),
        endpoint_backoff_max_secs = webhook_endpoint_backoff_max_secs(),
        "Webhook delivery worker started"
    );
    let mut backlog_gauge = WebhookBacklogGauge::default();
    let mut next_gauge = tokio::time::Instant::now();
    loop {
        // #5921: a draining process claims no new deliveries; the lanes it
        // already started finish, and another replica takes the rest.
        if crate::services::shutdown_drain::is_draining() {
            tracing::debug!("draining for shutdown; not claiming webhook deliveries");
        } else if let Err(e) = dispatch_due_webhook_lanes(&db, &client, &lanes, None).await {
            tracing::warn!("Webhook delivery claim failed: {}", e);
        }
        if tokio::time::Instant::now() >= next_gauge {
            backlog_gauge.refresh(&db).await;
            next_gauge = tokio::time::Instant::now() + WEBHOOK_BACKLOG_GAUGE_EVERY;
        }
        tokio::select! {
            _ = tokio::time::sleep(poll) => {}
            _ = WEBHOOK_DELIVERY_WAKE.notified() => {}
        }
    }
}

/// Claim due deliveries for as many webhooks as there are free lanes and start
/// one lane task per webhook. Returns how many lanes were started, without
/// waiting for any send.
pub(crate) async fn dispatch_due_webhook_lanes(
    db: &sqlx::PgPool,
    client: &reqwest::Client,
    lanes: &std::sync::Arc<tokio::sync::Semaphore>,
    only_webhooks: Option<Vec<Uuid>>,
) -> std::result::Result<usize, String> {
    let free = lanes.available_permits();
    if free == 0 {
        // A finishing lane wakes the worker.
        return Ok(0);
    }
    let rows = claim_due_webhook_deliveries_of(
        db,
        free as i64,
        WEBHOOK_LANE_ROWS,
        WorkerIdentity::for_process().as_str(),
        WEBHOOK_RETRY_CLAIM_TTL_SECS,
        only_webhooks,
    )
    .await?;
    if rows.is_empty() {
        return Ok(0);
    }
    tracing::debug!("Claimed {} webhook deliveries", rows.len());

    let mut started = 0;
    for lane in group_owned_deliveries_by_webhook(rows) {
        let Ok(permit) = lanes.clone().try_acquire_owned() else {
            // Only this task takes permits, so this is unreachable; release
            // rather than hold claims nobody will send.
            let refs: Vec<&Claimed<RetryDeliveryRow>> = lane.iter().collect();
            release_unattempted_claims(db, &refs).await;
            continue;
        };
        let db = db.clone();
        let client = client.clone();
        tokio::spawn(async move {
            // Wakes the worker when the lane ends, even if it panicked, so the
            // freed slot (and the endpoint's next rows) are claimed at once.
            let mut done = LaneDone {
                _permit: permit,
                wake: true,
            };
            let refs: Vec<&Claimed<RetryDeliveryRow>> = lane.iter().collect();
            if let Err(e) = deliver_webhook_lane(&db, &client, refs).await {
                // A database error: leave the retry to the next poll rather
                // than spinning the worker against a struggling database.
                tracing::warn!("Webhook delivery lane failed: {}", e);
                done.wake = false;
            }
        });
        started += 1;
    }
    Ok(started)
}

/// Held by a running lane: frees its slot on drop and, unless the lane hit a
/// database error, wakes the worker.
struct LaneDone {
    _permit: tokio::sync::OwnedSemaphorePermit,
    wake: bool,
}

impl Drop for LaneDone {
    fn drop(&mut self) {
        if self.wake {
            wake_webhook_delivery_worker();
        }
    }
}

/// What happened to one claimed delivery in a retry pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeliveryStep {
    /// Not sent: dead-lettered without an attempt, or the claim was lost.
    Skipped,
    /// Sent and accepted by the receiver.
    Delivered,
    /// Sent and failed. `endpoint` says whether the failure is the
    /// endpoint's (see [`is_endpoint_level_failure`]) rather than this
    /// delivery's.
    Failed { endpoint: bool },
}

/// Whether a failed send says the endpoint is unavailable, as opposed to the
/// receiver rejecting this one delivery (#5195). No response (connection
/// error, timeout), 5xx, 3xx and most 4xx (401, 403, 404, 408, 410, 425,
/// 429, ...) are the endpoint's: its URL, credentials or capacity are wrong
/// for every delivery, so the endpoint backs off. 400, 409, 413, 415 and 422
/// reject the payload: the receiver is up, so only that delivery is
/// rescheduled on its own retry schedule and the lane carries on with the
/// endpoint's other deliveries.
pub(crate) fn is_endpoint_level_failure(status: Option<i32>) -> bool {
    !matches!(status, Some(400 | 409 | 413 | 415 | 422))
}

/// Send each claimed delivery and record the outcome, waiting for all of them.
/// The worker does not use it (it starts lanes and returns); tests use it to
/// drive the real send path for exactly the rows they claimed.
///
/// Deliveries are grouped by webhook. Webhooks are served concurrently (up to
/// [`WEBHOOK_DELIVERY_CONCURRENCY`]); each webhook's own deliveries are sent
/// in order, one at a time.
#[cfg(test)]
pub(crate) async fn deliver_claimed_webhook_batch(
    db: &sqlx::PgPool,
    rows: &[Claimed<RetryDeliveryRow>],
) -> std::result::Result<(), String> {
    use futures::StreamExt;

    if rows.is_empty() {
        return Ok(());
    }
    let client = webhook_delivery_client()?;

    let mut pending = group_deliveries_by_webhook(rows).into_iter();
    let mut in_flight = futures::stream::FuturesUnordered::new();
    for lane in pending.by_ref().take(WEBHOOK_DELIVERY_CONCURRENCY) {
        in_flight.push(deliver_webhook_lane(db, &client, lane));
    }
    let mut first_error = None;
    while let Some(result) = in_flight.next().await {
        if let Err(e) = result {
            first_error.get_or_insert(e);
        }
        if let Some(lane) = pending.next() {
            in_flight.push(deliver_webhook_lane(db, &client, lane));
        }
    }

    first_error.map_or(Ok(()), Err)
}

/// Group claimed deliveries by webhook, keeping claim order within each group
/// and ordering groups by their first delivery.
#[cfg(test)]
fn group_deliveries_by_webhook(
    rows: &[Claimed<RetryDeliveryRow>],
) -> Vec<Vec<&Claimed<RetryDeliveryRow>>> {
    group_by_webhook(rows.iter(), |row| row.webhook_id)
}

/// [`group_deliveries_by_webhook`] for owned rows, so each lane can move into
/// its own task.
fn group_owned_deliveries_by_webhook(
    rows: Vec<Claimed<RetryDeliveryRow>>,
) -> Vec<Vec<Claimed<RetryDeliveryRow>>> {
    group_by_webhook(rows.into_iter(), |row| row.webhook_id)
}

pub(crate) fn group_by_webhook<T>(
    rows: impl Iterator<Item = T>,
    key: impl Fn(&T) -> Uuid,
) -> Vec<Vec<T>> {
    let mut lanes: Vec<Vec<T>> = Vec::new();
    let mut index: std::collections::HashMap<Uuid, usize> = std::collections::HashMap::new();
    for row in rows {
        let slot = *index.entry(key(&row)).or_insert_with(|| {
            lanes.push(Vec::new());
            lanes.len() - 1
        });
        lanes[slot].push(row);
    }
    lanes
}

/// Send one webhook's claimed deliveries in order. After an endpoint-level
/// failure the endpoint goes into backoff (#5195): its remaining deliveries
/// are released unattempted (attempts and `next_retry_at` unchanged) and the
/// claim skips the webhook until the backoff ends, so a receiver that is down
/// is sent one delivery per backoff step rather than one per worker pass. A
/// failure that is the delivery's own (a payload rejection) reschedules only
/// that delivery. A lane in which the endpoint answered (delivered, or
/// rejected a payload) clears the backoff, and if such a lane then hits an
/// endpoint-level failure the count restarts at 1, so an endpoint that
/// mostly works never climbs the schedule.
async fn deliver_webhook_lane(
    db: &sqlx::PgPool,
    client: &reqwest::Client,
    lane: Vec<&Claimed<RetryDeliveryRow>>,
) -> std::result::Result<(), String> {
    let Some(webhook_id) = lane.first().map(|d| d.webhook_id) else {
        return Ok(());
    };
    let mut answered = false;
    for (i, delivery) in lane.iter().enumerate() {
        let step = match deliver_one_claimed_webhook(db, client, delivery).await {
            Ok(step) => step,
            Err(e) => {
                release_unattempted_claims(db, &lane[i..]).await;
                return Err(e);
            }
        };
        match step {
            DeliveryStep::Delivered | DeliveryStep::Failed { endpoint: false } => answered = true,
            DeliveryStep::Skipped => {}
            DeliveryStep::Failed { endpoint: true } => {
                let rest = &lane[i + 1..];
                release_unattempted_claims(db, rest).await;
                back_off_webhook_endpoint(db, webhook_id, rest.len(), answered).await;
                return Ok(());
            }
        }
    }
    if answered {
        clear_webhook_endpoint_backoff(db, webhook_id).await;
    }
    Ok(())
}

/// The endpoint backoff after `failures` consecutive failed sends: the
/// per-delivery retry schedule, capped at `max_secs`.
pub(crate) fn webhook_endpoint_backoff_base_secs(failures: i32, max_secs: i64) -> i64 {
    base_delay_secs(failures.max(1)).min(max_secs)
}

/// The jittered backoff for each consecutive-failure count from 1 until the
/// cap, indexed by the SQL in [`back_off_webhook_endpoint`]. Every step is at
/// least `floor_secs` (the poll interval), jitter included, so a failed
/// endpoint is never re-claimed by the wake of its own finished lane; a cap of
/// 0 gives `[floor_secs]`. `seed` decorrelates endpoints (the webhook id).
pub(crate) fn webhook_endpoint_backoff_schedule(
    max_secs: i64,
    floor_secs: i64,
    seed: u64,
) -> Vec<f64> {
    let floor = floor_secs.max(1);
    let mut steps = Vec::new();
    for failures in 1..=12 {
        let base = webhook_endpoint_backoff_base_secs(failures, max_secs);
        let jittered = apply_jitter(base.max(1), deterministic_jitter_seed(failures) ^ seed);
        steps.push(jittered.max(floor) as f64);
        if base >= max_secs {
            break;
        }
    }
    steps
}

/// Record an endpoint-level failed send and start (or lengthen) its backoff.
/// `restart` (the endpoint answered earlier in the same lane) sets the count
/// to 1 instead of adding to it.
pub(crate) async fn back_off_webhook_endpoint(
    db: &sqlx::PgPool,
    webhook_id: Uuid,
    deferred: usize,
    restart: bool,
) {
    let result: std::result::Result<Option<(i32, f64)>, sqlx::Error> = sqlx::query_as(
        r#"
        UPDATE webhooks
        SET delivery_failures = CASE WHEN $3 THEN 1 ELSE delivery_failures + 1 END,
            delivery_backoff_until = NOW() + make_interval(
                secs => ($2::float8[])[LEAST(
                    CASE WHEN $3 THEN 1 ELSE delivery_failures + 1 END,
                    cardinality($2::float8[])
                )]
            )
        WHERE id = $1
        RETURNING delivery_failures,
                  EXTRACT(EPOCH FROM (delivery_backoff_until - NOW()))::float8
        "#,
    )
    .bind(webhook_id)
    .bind(webhook_endpoint_backoff_schedule(
        webhook_endpoint_backoff_max_secs(),
        webhook_delivery_poll().as_secs() as i64,
        webhook_id.as_u128() as u64,
    ))
    .bind(restart)
    .fetch_optional(db)
    .await;
    match result {
        Ok(Some((failures, backoff_secs))) => {
            tracing::debug!(
                %webhook_id,
                failures,
                backoff_secs,
                deferred,
                "Webhook delivery failed; endpoint backed off"
            );
            crate::services::metrics_service::record_webhook_endpoint_failure(
                webhook_id,
                backoff_secs,
            );
        }
        Ok(None) => {}
        // The failed row is already rescheduled; without the backoff the
        // endpoint is simply tried again on the next pass.
        Err(e) => {
            tracing::warn!(%webhook_id, error = %e, "Failed to record webhook endpoint backoff")
        }
    }
}

/// Clear an endpoint's backoff after a successful send. Writes nothing for an
/// endpoint that was not backed off.
async fn clear_webhook_endpoint_backoff(db: &sqlx::PgPool, webhook_id: Uuid) {
    let result = sqlx::query(
        "UPDATE webhooks SET delivery_failures = 0, delivery_backoff_until = NULL \
         WHERE id = $1 AND (delivery_failures <> 0 OR delivery_backoff_until IS NOT NULL)",
    )
    .bind(webhook_id)
    .execute(db)
    .await;
    match result {
        Ok(r) if r.rows_affected() > 0 => {
            crate::services::metrics_service::record_webhook_endpoint_recovered(webhook_id)
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(%webhook_id, error = %e, "Failed to clear webhook endpoint backoff")
        }
    }
}

/// Per-webhook backlog gauge (`ak_webhook_delivery_backlog`): pending
/// deliveries (not yet delivered, not dead-lettered) per webhook, refreshed by
/// the worker every [`WEBHOOK_BACKLOG_GAUGE_EVERY`] from the partial index of
/// migration 417. A webhook whose backlog drained is reported as 0 once, then
/// dropped from the set.
#[derive(Default)]
struct WebhookBacklogGauge {
    reported: std::collections::HashSet<Uuid>,
}

impl WebhookBacklogGauge {
    async fn refresh(&mut self, db: &sqlx::PgPool) {
        let rows: Vec<(Uuid, i64)> = match sqlx::query_as(
            "SELECT webhook_id, COUNT(*) FROM webhook_deliveries \
             WHERE success = false AND attempts < max_attempts AND next_retry_at IS NOT NULL \
             GROUP BY webhook_id",
        )
        .fetch_all(db)
        .await
        {
            Ok(rows) => rows,
            Err(e) => {
                tracing::debug!(error = %e, "Webhook backlog gauge query failed");
                return;
            }
        };
        self.reported = report_webhook_backlog(&self.reported, &rows);
    }
}

/// Publish the backlog gauge for `rows` and zero webhooks that were reported
/// before but have no backlog now. Returns the webhooks now reported.
pub(crate) fn report_webhook_backlog(
    previous: &std::collections::HashSet<Uuid>,
    rows: &[(Uuid, i64)],
) -> std::collections::HashSet<Uuid> {
    let now: std::collections::HashSet<Uuid> = rows.iter().map(|(id, _)| *id).collect();
    for (id, pending) in rows {
        crate::services::metrics_service::set_webhook_delivery_backlog(*id, *pending as f64);
    }
    for id in previous.difference(&now) {
        crate::services::metrics_service::set_webhook_delivery_backlog(*id, 0.0);
    }
    now
}

/// Drop this owner's claim on deliveries it will not send in this pass,
/// without recording an attempt. Token-guarded per row.
async fn release_unattempted_claims(db: &sqlx::PgPool, deliveries: &[&Claimed<RetryDeliveryRow>]) {
    if deliveries.is_empty() {
        return;
    }
    let ids: Vec<Uuid> = deliveries.iter().map(|d| d.id).collect();
    let tokens: Vec<Uuid> = deliveries.iter().map(|d| d.claim_token()).collect();
    if let Err(e) = sqlx::query(
        "UPDATE webhook_deliveries d \
         SET claimed_by = NULL, claim_token = NULL, claim_expires_at = NULL \
         FROM UNNEST($1::uuid[], $2::uuid[]) AS c(id, token) \
         WHERE d.id = c.id AND d.claim_token = c.token",
    )
    .bind(&ids)
    .bind(&tokens)
    .execute(db)
    .await
    {
        // The claims still expire on their own after the claim TTL.
        tracing::warn!(error = %e, "Failed to release deferred webhook delivery claims");
    }
}

/// Send one claimed delivery and record its outcome.
async fn deliver_one_claimed_webhook(
    db: &sqlx::PgPool,
    client: &reqwest::Client,
    delivery: &Claimed<RetryDeliveryRow>,
) -> std::result::Result<DeliveryStep, String> {
    use sqlx::Row;

    // Look up the webhook URL and headers. Signing-secret material is
    // loaded separately via `load_active_secrets` so the retry path can
    // use the AES-GCM-decrypted secrets directly for HMAC. The legacy
    // bcrypt `secret_hash` cannot sign (irreversible) and is therefore
    // not read here.
    let webhook_row =
        sqlx::query("SELECT url, headers FROM webhooks WHERE id = $1 AND is_enabled = true")
            .bind(delivery.webhook_id)
            .fetch_optional(db)
            .await
            .map_err(|e| format!("Failed to fetch webhook: {}", e))?;

    let webhook_row = match webhook_row {
        Some(w) => w,
        None => {
            // Webhook deleted or disabled: mark delivery as dead letter
            dead_letter_claimed_delivery(db, delivery).await;
            return Ok(DeliveryStep::Skipped);
        }
    };

    let url: String = webhook_row.get("url");
    let headers: Option<serde_json::Value> = webhook_row.get("headers");

    // Validate URL before delivery (SSRF prevention)
    if validate_webhook_url(&url).is_err() {
        dead_letter_claimed_delivery(db, delivery).await;
        tracing::warn!(
            "Webhook URL failed validation during retry, delivery {} dead-lettered",
            delivery.id
        );
        return Ok(DeliveryStep::Skipped);
    }

    // Serialize once so the bytes we sign are exactly the bytes we POST.
    let body_bytes = match serde_json::to_vec(&delivery.payload) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(
                delivery_id = %delivery.id,
                error = %e,
                "Failed to serialize webhook payload; dead-lettering"
            );
            dead_letter_claimed_delivery(db, delivery).await;
            return Ok(DeliveryStep::Skipped);
        }
    };

    // Look up the pinned event_schema_version for this webhook so
    // the header is correct even when the delivery row was enqueued
    // before E4 landed. Cheap; one row, one column.
    let event_version: String =
        sqlx::query_scalar("SELECT event_schema_version FROM webhooks WHERE id = $1")
            .bind(delivery.webhook_id)
            .fetch_optional(db)
            .await
            .map_err(|e| format!("load event_schema_version: {}", e))?
            .unwrap_or_else(|| "2026-04-01".to_string());

    let unix_secs = chrono::Utc::now().timestamp();
    let signing = load_delivery_signing(db, delivery.webhook_id).await;
    let secret_refs = signing.secret_refs();

    let header_inputs = DeliveryHeaderInputs {
        delivery_id: delivery.id,
        webhook_id: delivery.webhook_id,
        event: &delivery.event,
        event_version: &event_version,
        retry_attempt: Some(delivery.attempts + 1),
        custom_headers: headers.as_ref(),
        secrets: &secret_refs,
        v2_keys: &signing.v2_keys,
        unix_secs,
        body_bytes: &body_bytes,
    };
    // Re-assert ownership immediately before the side effect: earlier
    // items in this batch may have taken long enough (30s timeout each)
    // that this row's claim lapsed and another replica took it over. The
    // new owner will POST it; sending here too would duplicate it.
    if !extend_webhook_delivery_claim(db, delivery, WEBHOOK_RETRY_CLAIM_TTL_SECS).await {
        tracing::info!(
            delivery_id = %delivery.id,
            "Webhook retry claim lost before send; skipping (new owner will deliver)"
        );
        return Ok(DeliveryStep::Skipped);
    }

    let mut request = client.post(&url);
    for (name, value) in build_delivery_request_headers(&header_inputs) {
        request = request.header(name, value);
    }

    let (success, response_status, response_body) = match request.body(body_bytes).send().await {
        Ok(response) => {
            let status = response.status().as_u16() as i32;
            let body =
                read_bounded_response_body(response, webhook_response_body_max_bytes()).await;
            (
                is_webhook_delivery_success(status as u16),
                Some(status),
                body,
            )
        }
        // Without the URL: the stored text is served by the deliveries list.
        Err(e) => (false, None, Some(e.without_url().to_string())),
    };

    let new_attempts = delivery.attempts + 1;
    let outcome = determine_retry_outcome(success, delivery.attempts, delivery.max_attempts);

    if outcome == RetryOutcome::Success {
        // Delivery succeeded
        let _ = sqlx::query(
            r#"
            UPDATE webhook_deliveries
            SET success = true,
                response_status = $2,
                response_body = $3,
                attempts = $4,
                delivered_at = NOW(),
                next_retry_at = NULL,
                claimed_by = NULL,
                claim_token = NULL,
                claim_expires_at = NULL
            WHERE id = $1
              AND claim_token = $5
            "#,
        )
        .bind(delivery.id)
        .bind(response_status)
        .bind(&response_body)
        .bind(new_attempts)
        .bind(delivery.claim_token())
        .execute(db)
        .await;
    } else if outcome == RetryOutcome::DeadLetter {
        // Max attempts exhausted: dead letter. Token-guarded so a stale
        // owner cannot dead-letter (and auto-disable the webhook for) a
        // delivery that a new owner is still driving.
        let dead_lettered = sqlx::query(
            r#"
            UPDATE webhook_deliveries
            SET response_status = $2,
                response_body = $3,
                attempts = $4,
                next_retry_at = NULL,
                claimed_by = NULL,
                claim_token = NULL,
                claim_expires_at = NULL
            WHERE id = $1
              AND claim_token = $5
            "#,
        )
        .bind(delivery.id)
        .bind(response_status)
        .bind(&response_body)
        .bind(new_attempts)
        .bind(delivery.claim_token())
        .execute(db)
        .await;

        let owns_dead_letter =
            matches!(dead_lettered, Ok(ref result) if result.rows_affected() == 1);
        if owns_dead_letter {
            tracing::info!(
                "Webhook delivery {} exhausted {} attempts, dead-lettered",
                delivery.id,
                new_attempts
            );

            // Auto-disable + notifier. Failures here are logged but do
            // not retry the (already dead-lettered) delivery.
            if let Err(e) = crate::services::webhook_notifier::auto_disable_webhook_for_dead_letter(
                db,
                delivery.webhook_id,
                delivery.id,
            )
            .await
            {
                tracing::warn!(
                    delivery_id = %delivery.id,
                    webhook_id = %delivery.webhook_id,
                    error = %e,
                    "auto-disable on dead-letter failed"
                );
            }

            crate::services::metrics_service::record_webhook_dead_letter(&delivery.event);
        }
    } else if let RetryOutcome::Retry { delay_secs } = outcome {
        // Schedule next retry, releasing the claim so any replica can
        // pick the delivery up once the backoff elapses.
        let _ = sqlx::query(
            r#"
            UPDATE webhook_deliveries
            SET response_status = $2,
                response_body = $3,
                attempts = $4,
                next_retry_at = NOW() + ($5 || ' seconds')::interval,
                claimed_by = NULL,
                claim_token = NULL,
                claim_expires_at = NULL
            WHERE id = $1
              AND claim_token = $6
            "#,
        )
        .bind(delivery.id)
        .bind(response_status)
        .bind(&response_body)
        .bind(new_attempts)
        .bind(delay_secs.to_string())
        .bind(delivery.claim_token())
        .execute(db)
        .await;
    }

    crate::services::metrics_service::record_webhook_delivery(&delivery.event, success);

    Ok(if success {
        DeliveryStep::Delivered
    } else {
        DeliveryStep::Failed {
            endpoint: is_endpoint_level_failure(response_status),
        }
    })
}
