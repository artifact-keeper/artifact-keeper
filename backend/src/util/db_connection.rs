//! Which database failures mean the connection is gone, not the statement wrong,
//! and the count of failed pool connections.

use metrics::counter;

/// SQLSTATEs that mean the session itself is gone or unusable, not that the
/// statement was wrong: class 08 (connection exception), 57P01
/// (admin_shutdown), 57P02 (crash_shutdown), 57P03 (cannot_connect_now) and
/// 25006 (read_only_sql_transaction: a failed-over primary that is now a
/// standby).
pub(crate) fn is_transient_sqlstate(code: &str) -> bool {
    code.starts_with("08") || matches!(code, "57P01" | "57P02" | "57P03" | "25006")
}

/// The rendered forms of those failures, for the many call sites that wrap a
/// sqlx error as `AppError::Database(e.to_string())` and so drop the
/// variant and the SQLSTATE. Every marker is PostgreSQL's or sqlx's own
/// wording for a database connection, so an upstream HTTP error that says
/// "connection refused" is never taken for one.
pub(crate) fn is_transient_connection_message(msg: &str) -> bool {
    const MARKERS: &[&str] = &[
        // sqlx::Error::Io: reset, refused, broken pipe, unexpected EOF.
        "error communicating with database",
        // 57P01 / 57P02: the server ended the session.
        "terminating connection due to administrator command",
        "terminating connection because of crash of another server process",
        // 57P03.
        "the database system is starting up",
        "the database system is shutting down",
        "the database system is in recovery mode",
        "the database system is not yet accepting connections",
        // 25006 after a failover.
        "in a read-only transaction",
    ];
    let lower = msg.to_ascii_lowercase();
    MARKERS.iter().any(|m| lower.contains(m))
}

/// Count one database pool connection failure (#4549), labelled by `stage`:
///
///   * `startup` — an initial pool-connect attempt failed at boot: Postgres
///     refusing sessions (`FATAL: sorry, too many clients already` seen from
///     this side as a connect error) or the attempt hitting
///     `DATABASE_ACQUIRE_TIMEOUT_SECS`. Each of the bounded startup retries
///     increments once, so a refusal storm shows its shape before the process
///     exits or recovers.
///   * `request` — a pool acquire timed out while serving a request and the
///     caller was answered `503 POOL_EXHAUSTED`.
///
/// The server-side `FATAL` lines themselves are only visible in the Postgres
/// log: a pool growth attempt that fails is absorbed by sqlx's internal
/// retry-until-acquire-timeout loop and leaves no other client-side trace.
/// Together the two stages cover the two places #4549's saturation became
/// visible — a replacement pod dying at startup and requests shedding load.
pub fn record_db_pool_connection_failure(stage: &'static str) {
    counter!("ak_db_pool_connection_failures_total", "stage" => stage.to_string()).increment(1);
}
