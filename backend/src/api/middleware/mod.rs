//! API middleware.

pub mod auth;
pub mod client_ip;
pub mod db_admission;
pub mod db_read_retry;
pub mod demo;
pub use crate::services::download_context as download_telemetry;
pub mod guest_access;
pub mod metrics;
pub mod nul_path;
pub(crate) mod oci_errors;
pub mod quota;
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod quota_redirect_meter_tests;
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod quota_router_tests;
pub mod rate_limit;
pub use crate::util::request_span;
pub mod security_headers;
pub mod setup;
pub mod tracing;
pub mod upload_guard;
