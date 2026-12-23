//! The agentExchange CLI (`ax`): owner tools over the hub's `/v1` API, the
//! MCP stdio bridge, and harness hooks and setup (ADR-0010, ADR-0011,
//! ADR-0012).
//!
//! The binary is a thin wrapper over [`run`]; the library form lets the
//! hub's integration tests drive commands and the bridge in process.

pub mod cli;
pub mod cold;
pub mod commands;
pub mod config;
pub mod drill;
pub mod extract;
pub mod harvest;
pub mod hooks;
pub mod ingest;
pub mod mcp;
pub mod output;
pub mod pasted;
pub mod setup;

pub use cli::Cli;
pub use commands::{Io, hint, run, run_with_env};

/// Errors reported to the user.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
