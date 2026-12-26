//! API module - HTTP handlers and middleware.

pub mod download_response;
pub mod extractors;
pub mod handlers;
pub mod mcp;
pub mod middleware;
pub mod openapi;
pub mod routes;
pub mod scan_worker;
pub mod serve;
pub mod token_scope_service;
// Lives below the web layer (#6741); every existing path keeps working.
pub use crate::models::dto;
pub use crate::util::validation;

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod app_state_builder_tests;
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod route_inventory;

// So does the shared state.
pub use crate::services::app_state::*;
