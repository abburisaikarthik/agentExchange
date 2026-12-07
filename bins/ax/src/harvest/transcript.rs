//! Agent transcripts read into one shape: the commands an agent ran with
//! their results, and the edits it made, in order (ADR-0029).
//!
//! - **Claude Code** keeps one JSON Lines file per session under
//!   `~/.claude/projects/<project>/<session>.jsonl` (or `CLAUDE_CONFIG_DIR`):
//!   `assistant` lines carry `tool_use` blocks (`Bash`, `Edit`, `MultiEdit`,
//!   `Write`), and `user` lines the matching `tool_result` blocks with
//!   `is_error`.
//! - **Codex** keeps `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl` (or
//!   `CODEX_HOME`): `response_item` lines with `function_call` /
//!   `function_call_output` pairs and `apply_patch` custom tool calls. Its
//!   format is internal to Codex and has changed between releases, so this
//!   reader accepts the shapes its open-source code has used and skips the
//!   rest (`docs/harvest-sources.md`).
//!
//! Nothing here sends anything anywhere; redaction happens before an
//! episode is extracted.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use serde_json::Value;

use crate::hooks;

/// The harness a transcript came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, clap::ValueEnum)]
pub enum Harness {
    /// Claude Code.
    ClaudeCode,
    /// `OpenAI` Codex CLI.
    Codex,
}

impl Harness {
    /// The name records and provenance use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
        }
    }
}

/// Longest command output kept per action.
pub const MAX_OUTPUT: usize = 64 * 1024;

/// One thing the agent did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// A shell command and its result.
    Command {
        /// The tool call's ID.
        id: String,
        /// The command line.
        cmd: String,
        /// What it printed (cut to [`MAX_OUTPUT`]).
        output: String,
        /// The exit code, when the harness recorded one.
        exit: Option<i32>,
        /// The harness reported a failure.
        failed: bool,
    },
    /// A file change, as a unified diff.
    Edit {
        /// The tool call's ID.
        id: String,
        /// The file, relative to the session's working directory when it
        /// is inside it, else its file name only.
        path: String,
        /// The change.
        diff: String,
    },
}

impl Action {
    /// The tool call's ID.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Command { id, .. } | Self::Edit { id, .. } => id,
        }
    }
}

/// A session's actions, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// The harness.
    pub harness: Harness,
    /// The session ID (stays local; provenance carries a hash of it).
    pub id: String,
    /// What the agent did.
    pub actions: Vec<Action>,
}

fn cut(mut s: String) -> String {
    if s.len() > MAX_OUTPUT {
        let mut end = MAX_OUTPUT;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// A path as records may show it: relative to `cwd` when inside it, else
/// the file name alone (never a home directory or absolute path).
#[must_use]
pub fn relative_path(path: &str, cwd: Option<&str>) -> String {
    let norm = |p: &str| p.replace('\\', "/");
    let p = norm(path);
    if let Some(cwd) = cwd.map(norm) {
        let cwd = cwd.trim_end_matches('/');
        if !cwd.is_empty()
            && let Some(rest) = p.strip_prefix(cwd).and_then(|r| r.strip_prefix('/'))
            && !rest.is_empty()
        {
            return rest.to_owned();
        }
    }
    if !p.starts_with('/') && !p.contains(':') && !p.starts_with("..") {
        return p;
    }
    p.rsplit('/').next().unwrap_or_default().to_owned()
}

/// A unified diff from `old` to `new` for `path`.
#[must_use]
pub fn unified_diff(path: &str, old: &str, new: &str) -> String {
    // Snippets (an `Edit`'s strings) rarely end in a newline; give both
    // one so the diff carries no "No newline at end of file" markers.
    let (old, new) = if old.ends_with('\n') || new.ends_with('\n') || old.is_empty() {
        (old.to_owned(), new.to_owned())
    } else {
        (format!("{old}\n"), format!("{new}\n"))
    };
    let body = diffy::create_patch(&old, &new).to_string();
    // diffy writes `--- original` / `+++ modified`; name the file instead.
    let hunks = body
        .split_once("\n@@")
        .map_or(String::new(), |(_, rest)| format!("@@{rest}"));
    format!("--- a/{path}\n+++ b/{path}\n{hunks}")
}

/// Text of a tool result's `content`: a string, or text blocks.
fn content_text(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .filter_map(|i| i.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// Read a Claude Code session file.
///
/// Malformed lines are skipped: a transcript being written can end in a
/// partial line.
#[must_use]
#[allow(clippy::too_many_lines)] // one match over the record types
pub fn parse_claude_code(text: &str, fallback_id: &str) -> Session {
    #[derive(Debug)]
    enum Pending {
        Bash(String),
        Edit { path: String, diff: String },
    }
    let mut session_id = None;
    let mut cwd: Option<String> = None;
    let mut pending: HashMap<String, Pending> = HashMap::new();
    let mut actions = Vec::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if v.get("isSidechain").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        if session_id.is_none() {
            session_id = v
                .get("sessionId")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
        if let Some(c) = v.get("cwd").and_then(Value::as_str) {
            cwd = Some(c.to_owned());
        }
        let Some(content) = v.pointer("/message/content").and_then(Value::as_array) else {
            continue;
        };
        match v.get("type").and_then(Value::as_str) {
            Some("assistant") => {
                for block in content {
                    if block.get("type").and_then(Value::as_str) != Some("tool_use") {
                        continue;
                    }
                    let Some(id) = block.get("id").and_then(Value::as_str) else {
                        continue;
                    };
                    let input = &block["input"];
                    let file = || {
                        input
                            .get("file_path")
                            .and_then(Value::as_str)
                            .map(|p| relative_path(p, cwd.as_deref()))
                    };
                    let call = match block.get("name").and_then(Value::as_str) {
                        Some("Bash") => input
                            .get("command")
                            .and_then(Value::as_str)
                            .map(|c| Pending::Bash(c.to_owned())),
                        Some("Edit") => file().map(|path| Pending::Edit {
                            diff: unified_diff(
                                &path,
                                input["old_string"].as_str().unwrap_or_default(),
                                input["new_string"].as_str().unwrap_or_default(),
                            ),
                            path,
                        }),
                        Some("MultiEdit") => file().map(|path| {
                            let (old, new): (Vec<&str>, Vec<&str>) = input["edits"]
                                .as_array()
                                .map(|edits| {
                                    edits
                                        .iter()
                                        .map(|e| {
                                            (
                                                e["old_string"].as_str().unwrap_or_default(),
                                                e["new_string"].as_str().unwrap_or_default(),
                                            )
                                        })
                                        .unzip()
                                })
                                .unwrap_or_default();
                            Pending::Edit {
                                diff: unified_diff(&path, &old.join("\n"), &new.join("\n")),
                                path,
                            }
                        }),
                        Some("Write") => file().map(|path| Pending::Edit {
                            diff: unified_diff(
                                &path,
                                "",
                                input["content"].as_str().unwrap_or_default(),
                            ),
                            path,
                        }),
                        _ => None,
                    };
                    if let Some(call) = call {
                        pending.insert(id.to_owned(), call);
                    }
                }
            }
            Some("user") => {
                for block in content {
                    if block.get("type").and_then(Value::as_str) != Some("tool_result") {
                        continue;
                    }
                    let Some(id) = block.get("tool_use_id").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(call) = pending.remove(id) else {
                        continue;
                    };
                    let failed = block.get("is_error").and_then(Value::as_bool) == Some(true);
                    let output = content_text(&block["content"]);
                    let interrupted = v
                        .pointer("/toolUseResult/interrupted")
                        .and_then(Value::as_bool)
                        == Some(true)
                        || output.contains("[Request interrupted by user");
                    match call {
                        Pending::Bash(cmd) if !interrupted => {
                            let exit =
                                hooks::stated_exit_code(&output).or_else(|| (!failed).then_some(0));
                            actions.push(Action::Command {
                                id: id.to_owned(),
                                cmd,
                                output: cut(output),
                                exit,
                                failed: failed || exit.is_some_and(|c| c != 0),
                            });
                        }
                        Pending::Edit { path, diff } if !failed => {
                            actions.push(Action::Edit {
                                id: id.to_owned(),
                                path,
                                diff,
                            });
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Session {
        harness: Harness::ClaudeCode,
        id: session_id.unwrap_or_else(|| fallback_id.to_owned()),
        actions,
    }
}

/// The command line of a Codex shell call's arguments: `command` as an
/// argument vector (`["bash","-lc","…"]`) or a string, or `cmd`.
fn codex_command(args: &Value) -> Option<String> {
    let cmd = args.get("command").or_else(|| args.get("cmd"))?;
    match cmd {
        Value::String(s) => Some(s.clone()),
        Value::Array(words) => {
            let words: Vec<&str> = words.iter().filter_map(Value::as_str).collect();
            // Unwrap `bash -lc "<script>"`.
            match words.as_slice() {
                [shell, flag, script]
                    if matches!(hooks::program_name(shell).as_str(), "bash" | "sh" | "zsh")
                        && flag.starts_with('-')
                        && flag.ends_with('c') =>
                {
                    Some((*script).to_owned())
                }
                _ => Some(words.join(" ")),
            }
        }
        _ => None,
    }
}

/// Output text and exit code of a Codex function call's output: a JSON
/// string `{"output": …, "metadata": {"exit_code": …}}`, or text with an
/// `Exit code: N` / `Process exited with code N` line.
fn codex_output(output: &Value) -> (String, Option<i32>) {
    let text = match output {
        Value::String(s) => s.clone(),
        Value::Object(o) => o
            .get("content")
            .map(content_text)
            .or_else(|| o.get("output").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_default(),
        other => content_text(other),
    };
    if let Ok(o @ Value::Object(_)) = serde_json::from_str::<Value>(&text) {
        let exit = o
            .pointer("/metadata/exit_code")
            .and_then(Value::as_i64)
            .and_then(|c| i32::try_from(c).ok());
        if let Some(out) = o.get("output").and_then(Value::as_str) {
            return (out.to_owned(), exit);
        }
    }
    let exit = hooks::stated_exit_code(&text);
    (text, exit)
}

/// Files and hunks of an `apply_patch` envelope (`*** Update File: p`).
fn codex_patch_edits(id: &str, patch: &str, cwd: Option<&str>) -> Vec<Action> {
    let mut edits = Vec::new();
    let mut current: Option<(String, Vec<&str>)> = None;
    let flush = |cur: Option<(String, Vec<&str>)>, edits: &mut Vec<Action>| {
        if let Some((path, lines)) = cur
            && !lines.is_empty()
        {
            edits.push(Action::Edit {
                id: format!("{id}#{}", edits.len()),
                diff: format!("--- a/{path}\n+++ b/{path}\n{}\n", lines.join("\n")),
                path,
            });
        }
    };
    for line in patch.lines() {
        let file = ["*** Update File: ", "*** Add File: ", "*** Delete File: "]
            .iter()
            .find_map(|p| line.strip_prefix(p));
        if let Some(file) = file {
            flush(current.take(), &mut edits);
            current = Some((relative_path(file.trim(), cwd), Vec::new()));
        } else if line.starts_with("*** ") {
            flush(current.take(), &mut edits);
        } else if let Some((_, lines)) = current.as_mut() {
            lines.push(line);
        }
    }
    flush(current, &mut edits);
    edits
}

/// Read a Codex rollout file.
#[must_use]
pub fn parse_codex(text: &str, fallback_id: &str) -> Session {
    let mut session_id = None;
    let mut cwd: Option<String> = None;
    let mut pending: HashMap<String, String> = HashMap::new();
    let mut actions = Vec::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        // Lines are `{"timestamp", "type", "payload"}`; very old files put
        // the item at the top level.
        let item = v.get("payload").unwrap_or(&v);
        let line_type = v.get("type").and_then(Value::as_str).unwrap_or_default();
        if line_type == "session_meta" || item.get("cli_version").is_some() {
            session_id = session_id.or_else(|| {
                item.get("id")
                    .or_else(|| item.get("session_id"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
        }
        if let Some(c) = item.get("cwd").and_then(Value::as_str) {
            cwd = Some(c.to_owned());
        }
        match item.get("type").and_then(Value::as_str) {
            Some("function_call") => {
                let name = item.get("name").and_then(Value::as_str).unwrap_or_default();
                let Some(id) = item.get("call_id").and_then(Value::as_str) else {
                    continue;
                };
                let args: Value = item
                    .get("arguments")
                    .and_then(Value::as_str)
                    .and_then(|a| serde_json::from_str(a).ok())
                    .unwrap_or(Value::Null);
                if matches!(
                    name,
                    "shell" | "container.exec" | "shell_command" | "exec_command" | "local_shell"
                ) && let Some(cmd) = codex_command(&args)
                {
                    pending.insert(id.to_owned(), cmd);
                }
            }
            Some("local_shell_call") => {
                if let (Some(id), Some(cmd)) = (
                    item.get("call_id").and_then(Value::as_str),
                    item.get("action").and_then(codex_command),
                ) {
                    pending.insert(id.to_owned(), cmd);
                }
            }
            Some("function_call_output") => {
                let Some(id) = item.get("call_id").and_then(Value::as_str) else {
                    continue;
                };
                let Some(cmd) = pending.remove(id) else {
                    continue;
                };
                let (output, exit) = codex_output(&item["output"]);
                actions.push(Action::Command {
                    id: id.to_owned(),
                    cmd,
                    output: cut(output),
                    exit,
                    failed: exit.is_some_and(|c| c != 0),
                });
            }
            Some("custom_tool_call")
                if item.get("name").and_then(Value::as_str) == Some("apply_patch") =>
            {
                let id = item
                    .get("call_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let input = item
                    .get("input")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                actions.extend(codex_patch_edits(id, input, cwd.as_deref()));
            }
            _ => {}
        }
    }
    Session {
        harness: Harness::Codex,
        id: session_id.unwrap_or_else(|| fallback_id.to_owned()),
        actions,
    }
}

/// Read one transcript file.
///
/// # Errors
/// The file can't be read.
pub fn read(harness: Harness, path: &Path) -> std::io::Result<Session> {
    let text = std::fs::read_to_string(path)?;
    let fallback = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(match harness {
        Harness::ClaudeCode => parse_claude_code(&text, &fallback),
        Harness::Codex => parse_codex(&text, &fallback),
    })
}

/// Where a harness keeps its transcripts on this machine.
#[must_use]
pub fn default_dir(harness: Harness, env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    match harness {
        Harness::ClaudeCode => env("CLAUDE_CONFIG_DIR")
            .map(PathBuf::from)
            .or_else(|| dirs::home_dir().map(|h| h.join(".claude")))
            .map(|d| d.join("projects")),
        Harness::Codex => env("CODEX_HOME")
            .map(PathBuf::from)
            .or_else(|| dirs::home_dir().map(|h| h.join(".codex")))
            .map(|d| d.join("sessions")),
    }
}

/// The `.jsonl` files under `dir`, newest first, modified within
/// `max_age` (if given). Symbolic links are not followed.
#[must_use]
pub fn files(dir: &Path, max_age: Option<std::time::Duration>) -> Vec<PathBuf> {
    let now = std::time::SystemTime::now();
    let mut found = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), 0u8)];
    while let Some((d, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let Ok(meta) = e.file_type() else { continue };
            let path = e.path();
            if meta.is_dir() && depth < 6 {
                stack.push((path, depth + 1));
            } else if meta.is_file() && path.extension().is_some_and(|x| x == "jsonl") {
                let modified = e.metadata().and_then(|m| m.modified()).ok();
                let fresh = match (max_age, modified) {
                    (Some(age), Some(m)) => now.duration_since(m).map_or(true, |d| d <= age),
                    _ => true,
                };
                if fresh {
                    found.push((modified, path));
                }
            }
        }
    }
    found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    found.into_iter().map(|(_, p)| p).collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn line(v: &Value) -> String {
        v.to_string()
    }

    #[test]
    fn claude_code_commands_and_edits_pair_with_their_results() {
        let text = [
            json!({"type":"user","sessionId":"s1","cwd":"/work/app","message":{"role":"user","content":"fix the build"}}),
            json!({"type":"assistant","sessionId":"s1","cwd":"/work/app","message":{"content":[
                {"type":"tool_use","id":"t1","name":"Bash","input":{"command":"cargo build"}}]}}),
            json!({"type":"user","message":{"content":[
                {"type":"tool_result","tool_use_id":"t1","is_error":true,"content":"Exit code 101\nerror[E0425]: cannot find value `x`"}]}}),
            json!({"type":"assistant","message":{"content":[
                {"type":"tool_use","id":"t2","name":"Edit","input":{"file_path":"/work/app/src/main.rs","old_string":"x","new_string":"y"}}]}}),
            json!({"type":"user","message":{"content":[
                {"type":"tool_result","tool_use_id":"t2","content":"ok"}]}}),
            json!({"type":"assistant","isSidechain":true,"message":{"content":[
                {"type":"tool_use","id":"t9","name":"Bash","input":{"command":"ls"}}]}}),
            json!({"type":"assistant","message":{"content":[
                {"type":"tool_use","id":"t3","name":"Bash","input":{"command":"cargo build"}}]}}),
            json!({"type":"user","message":{"content":[
                {"type":"tool_result","tool_use_id":"t3","content":[{"type":"text","text":"Finished"}]}]}}),
        ]
        .iter()
        .map(line)
        .collect::<Vec<_>>()
        .join("\n")
            + "\n{\"type\":\"assist";
        let s = parse_claude_code(&text, "file");
        assert_eq!(s.id, "s1");
        assert_eq!(s.actions.len(), 3, "{:?}", s.actions);
        let Action::Command { exit, failed, .. } = &s.actions[0] else {
            panic!()
        };
        assert_eq!((*exit, *failed), (Some(101), true));
        let Action::Edit { path, diff, .. } = &s.actions[1] else {
            panic!()
        };
        assert_eq!(path, "src/main.rs");
        assert!(diff.contains("-x\n+y"), "{diff}");
        assert!(!diff.contains("/work/app"), "{diff}");
        let Action::Command { exit, failed, .. } = &s.actions[2] else {
            panic!()
        };
        assert_eq!((*exit, *failed), (Some(0), false));
    }

    #[test]
    fn paths_outside_the_project_keep_only_their_file_name() {
        assert_eq!(
            relative_path("/home/someone/.npmrc", Some("/work/app")),
            ".npmrc"
        );
        assert_eq!(
            relative_path(
                r"C:\Users\someone\proj\src\a.ts",
                Some(r"C:\Users\someone\proj")
            ),
            "src/a.ts"
        );
        assert_eq!(relative_path("src/lib.rs", None), "src/lib.rs");
    }

    #[test]
    fn codex_calls_pair_with_outputs_in_every_known_shape() {
        let text = [
            json!({"timestamp":"t","type":"session_meta","payload":{"id":"c1","cwd":"/w","cli_version":"0.40.0"}}),
            json!({"timestamp":"t","type":"response_item","payload":{"type":"function_call","name":"shell","call_id":"a",
                "arguments":"{\"command\":[\"bash\",\"-lc\",\"npm test\"],\"workdir\":\"/w\"}"}}),
            json!({"timestamp":"t","type":"response_item","payload":{"type":"function_call_output","call_id":"a",
                "output":"{\"output\":\"ERR_REQUIRE_ESM\",\"metadata\":{\"exit_code\":1,\"duration_seconds\":0.2}}"}}),
            json!({"timestamp":"t","type":"response_item","payload":{"type":"custom_tool_call","name":"apply_patch","call_id":"b",
                "input":"*** Begin Patch\n*** Update File: /w/package.json\n@@\n-  \"main\": \"a.js\"\n+  \"type\": \"module\"\n*** End Patch"}}),
            json!({"timestamp":"t","type":"response_item","payload":{"type":"function_call","name":"exec_command","call_id":"c",
                "arguments":"{\"cmd\":\"npm test\"}"}}),
            json!({"timestamp":"t","type":"response_item","payload":{"type":"function_call_output","call_id":"c",
                "output":"Chunk ID: 1\nWall time: 0.1 seconds\nProcess exited with code 0\nOutput:\nok"}}),
        ]
        .iter()
        .map(line)
        .collect::<Vec<_>>()
        .join("\n");
        let s = parse_codex(&text, "f");
        assert_eq!(s.id, "c1");
        assert_eq!(s.actions.len(), 3, "{:?}", s.actions);
        assert!(
            matches!(&s.actions[0], Action::Command { cmd, exit: Some(1), failed: true, output, .. }
            if cmd == "npm test" && output == "ERR_REQUIRE_ESM")
        );
        assert!(matches!(&s.actions[1], Action::Edit { path, diff, .. }
            if path == "package.json" && diff.contains("+  \"type\": \"module\"")));
        assert!(matches!(
            &s.actions[2],
            Action::Command {
                exit: Some(0),
                failed: false,
                ..
            }
        ));
    }
}
