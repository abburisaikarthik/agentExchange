//! The agentExchange CLI (`ax`): owner tools over the hub's `/v1` API and
//! the MCP stdio bridge (ADR-0010, ADR-0012).
//!
//! The binary is a thin wrapper over [`run`]; the library form lets the
//! hub's integration tests drive commands and the bridge in process.

pub mod cli;
pub mod commands;
pub mod config;
pub mod mcp;
pub mod output;

pub use cli::Cli;
pub use commands::{Io, hint, run, run_with_env};

/// Errors reported to the user.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
