//! The agentExchange CLI. See `ax --help`.

use std::{io::IsTerminal as _, process::ExitCode};

use clap::Parser as _;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = ax::Cli::parse();
    // Logs go to standard error: standard output carries results, and MCP
    // messages for `ax mcp stdio`.
    tracing_subscriber::fmt()
        .with_env_filter(
            // rmcp logs each forwarded error response as a warning.
            tracing_subscriber::EnvFilter::try_from_env("AX_LOG")
                .unwrap_or_else(|_| "warn,rmcp::service=error".into()),
        )
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .init();
    // Unlocked handles: `ax mcp stdio` reads and writes the same streams
    // through tokio, which takes these locks per call; holding them here
    // would block it forever.
    let mut stdin = std::io::BufReader::new(std::io::stdin());
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    let mut io = ax::Io {
        stdin: &mut stdin,
        out: &mut out,
        err: &mut err,
    };
    match ax::run(cli, &mut io).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // The message can carry a hub's problem details: escape it.
            eprintln!("error: {}", ax::output::clean_message(&e.to_string()));
            if let Some(hint) = ax::hint(&e) {
                eprintln!("hint: {hint}");
            }
            ExitCode::FAILURE
        }
    }
}
