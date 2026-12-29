//! Artifact Keeper - Backend Library
//!
//! Open-source artifact registry supporting 13+ package formats.

// Optimised builds compute the layout of every nested async fn, and the
// longest proxy call chains nest deeper than the default limit of 128
// ("queries overflow the depth limit"). Debug and test builds do not reach it.
#![recursion_limit = "256"]
// A CI test-shard build (`--features test-shard-<name>`, see
// scripts/ci/test-shards.py) compiles only that shard's inline test modules,
// so `#[cfg(test)]` helpers and imports shared between shards are
// legitimately unused in some of them (test-helper macros too, #6329:
// `archive_scan_suite!`, `total_order_proptest!`), and a helper module such as
// `scanner_service::test_helpers` can end up looking like a misplaced last
// test module to `clippy::items_after_test_module`. Relax exactly those
// lints, and only in that build: the ordinary build compiles every test
// module and keeps all four (Check Rust's clippy runs it with `-D warnings`).
#![cfg_attr(
    all(test, ak_test_shard_subset),
    allow(
        dead_code,
        unused_imports,
        unused_macros,
        clippy::items_after_test_module
    )
)]

#[macro_use]
mod macros;

/// CI test-surface contract (#3494): every backend/tests/ target must be
/// wired into a workflow or carry a justified exemption. Lives in the lib so
/// `--lib` (which every CI Rust-test job runs) always executes the gate.
mod ci_test_surface;

/// Online-migration safety gate (PF-008, #2524): no new migration may take a
/// write-blocking lock on a hot table. Lives in the lib for the same reason as
/// `ci_test_surface` — `--lib` runs it in every CI Rust-test job.
mod migration_safety;

/// Crypto regression harness (#6729): the provider the entry points install,
/// loopback TLS handshakes from the backend's clients, and data written by
/// v1.12.4 that must still read. Every later FIPS/PQC change is measured
/// against it (epic #6728).
#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod crypto_regression_tests;

/// Which part of a source file is production code, for the tests that read the
/// source; not shard-gated so a test in any shard can use it.
#[cfg(test)]
pub(crate) mod source_scan;

/// The shared TLS test init and loopback peers the harness uses; not
/// shard-gated so a TLS test in any shard can use them.
#[cfg(test)]
pub(crate) mod tls_test_support;

pub mod api;
pub mod build_info;
pub mod cli;
pub mod config;
pub mod db;
pub mod error;
pub mod formats;
pub mod grpc;
pub mod migration_compat;
pub mod migration_repair;
pub mod models;
pub mod services;
pub mod storage;
pub mod telemetry;
pub mod tls_provider;
// Test-harness plumbing (DB skip-vs-fail decision, #2924). Always compiled so
// both the crate's `#[cfg(test)]` unit tests and the out-of-crate integration
// tests under `backend/tests/` (which see the library without `cfg(test)`) can
// share one place; `#[doc(hidden)]` because it carries no production behavior.
#[doc(hidden)]
pub mod testing;
pub mod util;

pub use config::Config;
pub use error::{AppError, Result};

/// The embedded migration set. The binary runs it at startup and
/// [`testing::try_isolated_pool`] runs it against a freshly created database,
/// so both apply exactly the same SQL from exactly one copy of it.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

// CHANGELOG-only PR trigger (#1525 follow-up: path-filter + branch-protection gap)
