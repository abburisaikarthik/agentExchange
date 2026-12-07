//! Typed extraction through headless Claude Code (`claude -p`), shared by
//! `ax harvest` and `ax ingest` (ADR-0029).
//!
//! The owner's own Claude Code does the work, so no new data provider sees
//! anything. Every call runs with no tools at all, no MCP servers, no
//! settings files (so no hooks), no saved session, in an empty working
//! directory, with the input on standard input and a JSON Schema for the
//! answer. The input is untrusted (transcripts, changelogs): the model can
//! only return JSON, which is then validated like any agent's post.
//!
//! Tests use a fake [`Extractor`]; nothing in CI calls `claude`.

use std::{
    io::{Read as _, Write as _},
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use serde_json::Value;

/// How long one extraction may take.
pub const TIMEOUT: Duration = Duration::from_secs(240);
/// Largest answer read from `claude`.
const MAX_STDOUT: u64 = 4 * 1024 * 1024;

/// One extraction: instructions, an output schema, and the untrusted input.
#[derive(Debug, Clone)]
pub struct Task<'a> {
    /// The system prompt.
    pub system: &'a str,
    /// The JSON Schema the answer must match.
    pub schema: &'a Value,
    /// The input text (already redacted).
    pub input: &'a str,
}

/// Why an extraction failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The extractor could not be started.
    #[error("could not run {bin}: {source}; install Claude Code or pass --claude")]
    Spawn {
        /// The program.
        bin: String,
        /// Why.
        source: std::io::Error,
    },
    /// It ran too long.
    #[error("extraction took longer than {0:?}")]
    Timeout(Duration),
    /// It exited with an error.
    #[error("claude -p failed: {0}")]
    Failed(String),
    /// Its answer was not the JSON asked for.
    #[error("the extractor's answer is not usable JSON: {0}")]
    BadOutput(String),
    /// I/O while talking to it.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Something that turns input text into a JSON value matching a schema.
pub trait Extractor: Send + Sync {
    /// What provenance calls it, e.g. `claude -p 2.1.3`.
    fn name(&self) -> String;
    /// Run one extraction.
    ///
    /// # Errors
    /// See [`Error`].
    fn extract(&self, task: &Task<'_>) -> Result<Value, Error>;
}

/// `claude -p` with structured output.
#[derive(Debug, Clone)]
pub struct Claude {
    /// The `claude` program.
    pub bin: PathBuf,
    /// A model name or alias (`--model`).
    pub model: Option<String>,
    /// A spending cap per call, in US dollars (`--max-budget-usd`).
    pub max_budget_usd: Option<f64>,
    version: String,
}

impl Claude {
    /// Use `bin`, asking it for its version once.
    #[must_use]
    pub fn new(bin: PathBuf, model: Option<String>, max_budget_usd: Option<f64>) -> Self {
        let version = Command::new(&bin)
            .arg("--version")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|v| v.split_whitespace().next().map(str::to_owned))
            .filter(|v| {
                v.len() <= 32
                    && v.chars()
                        .all(|c| c.is_ascii_alphanumeric() || ".-+".contains(c))
            })
            .unwrap_or_else(|| "unknown".into());
        Self {
            bin,
            model,
            max_budget_usd,
            version,
        }
    }

    /// The arguments of one call.
    fn args(&self, task: &Task<'_>) -> Vec<String> {
        let mut args: Vec<String> = [
            "-p",
            "--output-format",
            "json",
            // No built-in tools, no MCP servers, no settings files (and so
            // no hooks), no slash commands, nothing saved.
            "--tools",
            "",
            "--strict-mcp-config",
            "--restricted",
            "--disable-slash-commands",
            "--no-session-persistence",
        ]
        .map(str::to_owned)
        .to_vec();
        args.push("--system-prompt".into());
        args.push(task.system.to_owned());
        args.push("--json-schema".into());
        args.push(task.schema.to_string());
        if let Some(m) = &self.model {
            args.push("--model".into());
            args.push(m.clone());
        }
        if let Some(b) = self.max_budget_usd {
            args.push("--max-budget-usd".into());
            args.push(format!("{b}"));
        }
        args
    }
}

impl Extractor for Claude {
    fn name(&self) -> String {
        format!("claude -p {}", self.version)
    }

    fn extract(&self, task: &Task<'_>) -> Result<Value, Error> {
        let dir = tempfile::tempdir()?;
        let mut child = Command::new(&self.bin)
            .args(self.args(task))
            .current_dir(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|source| Error::Spawn {
                bin: self.bin.display().to_string(),
                source,
            })?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::Failed("no stdin".into()))?;
        let input = task.input.to_owned();
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(input.as_bytes());
        });
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| Error::Failed("no stdout".into()))?;
        let reader = std::thread::spawn(move || {
            let mut out = Vec::new();
            let _ = (&mut stdout).take(MAX_STDOUT).read_to_end(&mut out);
            out
        });
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| Error::Failed("no stderr".into()))?;
        let err_reader = std::thread::spawn(move || {
            let mut out = Vec::new();
            let _ = (&mut stderr).take(64 * 1024).read_to_end(&mut out);
            out
        });
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if started.elapsed() > TIMEOUT {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Timeout(TIMEOUT));
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        let _ = writer.join();
        let out = reader.join().unwrap_or_default();
        let err = err_reader.join().unwrap_or_default();
        let parsed = parse_result(&out);
        if !status.success() && parsed.is_err() {
            let msg = String::from_utf8_lossy(&err);
            return Err(Error::Failed(
                msg.lines()
                    .last()
                    .unwrap_or("exited with an error")
                    .chars()
                    .take(300)
                    .collect(),
            ));
        }
        parsed
    }
}

/// The structured answer in `claude -p --output-format json` output: the
/// `structured_output` field, or else the `result` text parsed as JSON
/// (fenced or bare).
///
/// # Errors
/// [`Error::BadOutput`] if neither holds a JSON object.
pub fn parse_result(stdout: &[u8]) -> Result<Value, Error> {
    let v: Value =
        serde_json::from_slice(stdout).map_err(|e| Error::BadOutput(format!("not JSON: {e}")))?;
    if v.get("is_error").and_then(Value::as_bool) == Some(true) {
        let why = v
            .get("result")
            .and_then(Value::as_str)
            .unwrap_or("an error")
            .chars()
            .take(300)
            .collect::<String>();
        return Err(Error::Failed(why));
    }
    if let Some(s) = v.get("structured_output").filter(|s| s.is_object()) {
        return Ok(s.clone());
    }
    let text = v
        .get("result")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim();
    let text = text
        .strip_prefix("```json")
        .or_else(|| text.strip_prefix("```"))
        .and_then(|t| t.strip_suffix("```"))
        .unwrap_or(text)
        .trim();
    match serde_json::from_str::<Value>(text) {
        Ok(obj @ Value::Object(_)) => Ok(obj),
        _ => Err(Error::BadOutput("no JSON object in the result".into())),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn structured_output_wins_over_result_text() {
        let out =
            json!({"type":"result","is_error":false,"result":"x","structured_output":{"a":1}});
        assert_eq!(
            parse_result(out.to_string().as_bytes()).unwrap(),
            json!({"a":1})
        );
        let out = json!({"type":"result","is_error":false,"result":"```json\n{\"b\":2}\n```"});
        assert_eq!(
            parse_result(out.to_string().as_bytes()).unwrap(),
            json!({"b":2})
        );
        let out = json!({"type":"result","is_error":true,"result":"Credit balance is too low"});
        assert!(matches!(
            parse_result(out.to_string().as_bytes()),
            Err(Error::Failed(_))
        ));
        assert!(parse_result(b"not json").is_err());
    }

    #[test]
    fn calls_have_no_tools_settings_or_saved_sessions() {
        let c = Claude {
            bin: "claude".into(),
            model: Some("sonnet".into()),
            max_budget_usd: Some(0.5),
            version: "1".into(),
        };
        let schema = json!({"type":"object"});
        let args = c.args(&Task {
            system: "s",
            schema: &schema,
            input: "i",
        });
        let has = |a: &str| args.iter().any(|x| x == a);
        for flag in [
            "-p",
            "--strict-mcp-config",
            "--restricted",
            "--no-session-persistence",
            "--disable-slash-commands",
        ] {
            assert!(has(flag), "{flag} missing from {args:?}");
        }
        let tools = args.iter().position(|a| a == "--tools").unwrap();
        assert_eq!(args[tools + 1], "");
        // The untrusted input never goes on the command line.
        assert!(!has("i"));
    }
}
