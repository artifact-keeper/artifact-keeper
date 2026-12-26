//! The MCP registry pieces that call format routes in process, or serve only
//! the web layer. The package checks and settings are in `services::mcp_*`.

pub mod catalog;
pub mod remote;
pub mod resolver;
pub mod seed;
