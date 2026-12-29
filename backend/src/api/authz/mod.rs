//! IAM permission catalog and route-authorization declarations.
//!
//! This module defines the typed permission catalog, parses the authorization
//! declarations carried by OpenAPI operations, and keeps a registry of them
//! keyed by method and route. It is deliberately non-enforcing: no middleware
//! or handler consults it, and existing handler authorization remains
//! authoritative until the shadow-enforcement and cutover changes.
//! Part of the IAM epic (#4214).

pub mod catalog;
pub mod declaration;
pub mod registry;

// The route guard's comparison with the assembled router. In the router shard,
// where the router enumeration it builds on (`api::route_inventory`) lives.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
pub(crate) mod route_inventory;
