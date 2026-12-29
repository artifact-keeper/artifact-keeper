//! Small, dependency-free utilities shared across the backend.

pub mod bounded_archive;
pub mod byte_budget;
pub mod cidr;
pub mod content_coding;
pub mod db_connection;
pub mod etag;
pub mod glob;
pub mod http_metrics;
pub mod metadata_epoch;
pub mod oci_digest;
pub mod request_context;
pub mod request_span;
pub mod sql_like;
pub mod strict_tar;
pub mod template;
pub mod validation;
