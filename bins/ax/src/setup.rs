//! `ax setup` and `ax hooks install|uninstall`: write a harness's MCP
//! config, the usage rules, and the hooks (ADR-0012, ADR-0027).
//!
//! Every write is a merge: only the `agentexchange` entries change, the
//! rest of a file is kept, and running a command twice changes nothing.
//! The agent key is never written: the configs read it from `AX_KEY` when
//! the harness starts.

use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::hooks::{Event, Harness};

/// The MCP server's name in every config.
pub const SERVER_NAME: &str = "agentexchange";
/// Marks the managed section of an `AGENTS.md`.
const AGENTS_START: &str = "<!-- agentexchange:start (managed by `ax setup codex`) -->";
const AGENTS_END: &str = "<!-- agentexchange:end -->";

/// A harness `ax setup` knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Target {
    /// Claude Code: `.mcp.json`, the `agentexchange` skill, and hooks.
    ClaudeCode,
    /// Cursor: `.cursor/mcp.json` and a project rule. No hooks: Cursor's
    /// hook support is not verified yet (ADR-0012).
    Cursor,
    /// Codex CLI: `.codex/config.toml`, `AGENTS.md`, and hooks.
    Codex,
}

impl Target {
    /// Its name on the command line.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Cursor => "cursor",
            Self::Codex => "codex",
        }
    }

    /// Its product name.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::Cursor => "Cursor",
            Self::Codex => "Codex",
        }
    }

    /// The harness its hooks run in, if it has hooks.
    #[must_use]
    pub const fn harness(self) -> Option<Harness> {
        match self {
            Self::ClaudeCode => Some(Harness::ClaudeCode),
            Self::Cursor => None,
            Self::Codex => Some(Harness::Codex),
        }
    }
}

/// Why a setup step failed.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    /// A file could not be read or written.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// Why.
        source: std::io::Error,
    },
    /// A file is not what the harness expects; it is left alone.
    #[error("{path}: {why}; fix or move the file and run this again")]
    Invalid {
        /// The file.
        path: PathBuf,
        /// What is wrong.
        why: String,
    },
    /// No home directory to put user-wide files in.
    #[error("no home directory; set HOME, or use the project files (without --user)")]
    NoHome,
    /// The hub URL can't go into a hook command line.
    #[error(
        "the hub URL {0:?} has characters a hook command line can't carry; use a plain https:// URL"
    )]
    HubUrl(String),
}

type Result<T> = std::result::Result<T, SetupError>;

/// What happened to a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// It was created.
    Created,
    /// It was changed.
    Updated,
    /// It already said this.
    Unchanged,
    /// The managed part was removed.
    Removed,
}

/// One file `ax setup` touched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// The file.
    pub path: PathBuf,
    /// What happened.
    pub action: Action,
}

/// Where each harness keeps its files.
#[derive(Debug, Clone)]
pub struct Places {
    /// The project, for project files.
    pub project: PathBuf,
    /// Write the user's files instead of the project's.
    pub user: bool,
    /// The user's home directory.
    pub home: Option<PathBuf>,
    /// Claude Code's user directory (`CLAUDE_CONFIG_DIR`, else `~/.claude`).
    pub claude_home: Option<PathBuf>,
    /// Codex's home (`CODEX_HOME`, else `~/.codex`).
    pub codex_home: Option<PathBuf>,
}

impl Places {
    /// The places for `project`, honouring `CLAUDE_CONFIG_DIR` and
    /// `CODEX_HOME` from `env`.
    #[must_use]
    pub fn new(project: PathBuf, user: bool, env: &dyn Fn(&str) -> Option<String>) -> Self {
        let home = dirs::home_dir();
        Self {
            project,
            user,
            claude_home: env("CLAUDE_CONFIG_DIR")
                .map(PathBuf::from)
                .or_else(|| home.as_ref().map(|h| h.join(".claude"))),
            codex_home: env("CODEX_HOME")
                .map(PathBuf::from)
                .or_else(|| home.as_ref().map(|h| h.join(".codex"))),
            home,
        }
    }

    fn user_dir(dir: Option<&PathBuf>) -> Result<&Path> {
        dir.map(PathBuf::as_path).ok_or(SetupError::NoHome)
    }

    /// The settings file the harness reads hooks from.
    ///
    /// # Errors
    /// [`SetupError::NoHome`] for user files without a home directory.
    pub fn hooks_file(&self, harness: Harness) -> Result<PathBuf> {
        Ok(match (harness, self.user) {
            (Harness::ClaudeCode, false) => self.project.join(".claude").join("settings.json"),
            (Harness::ClaudeCode, true) => {
                Self::user_dir(self.claude_home.as_ref())?.join("settings.json")
            }
            (Harness::Codex, false) => self.project.join(".codex").join("hooks.json"),
            (Harness::Codex, true) => Self::user_dir(self.codex_home.as_ref())?.join("hooks.json"),
        })
    }

    /// Codex's `config.toml`.
    ///
    /// # Errors
    /// [`SetupError::NoHome`] for user files without a home directory.
    pub fn codex_config(&self) -> Result<PathBuf> {
        Ok(if self.user {
            Self::user_dir(self.codex_home.as_ref())?.join("config.toml")
        } else {
            self.project.join(".codex").join("config.toml")
        })
    }
}

/// The hook command line for one event: `ax --hub <url> hooks run …`.
///
/// # Errors
/// [`SetupError::HubUrl`] for a URL a shell would split or expand.
pub fn hook_command(hub: &str, harness: Harness, event: Event) -> Result<String> {
    let plain = !hub.is_empty()
        && hub
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ":/._~%-[]".contains(c));
    if !plain {
        return Err(SetupError::HubUrl(hub.to_owned()));
    }
    Ok(format!(
        "ax --hub {hub} hooks run {} {}",
        harness.name(),
        event.arg()
    ))
}

/// Whether a hook handler's command is one of ours for `harness`.
fn is_ours(command: &str, harness: Harness) -> bool {
    let words: Vec<&str> = command.split_whitespace().collect();
    words
        .windows(3)
        .any(|w| w[0] == "hooks" && w[1] == "run" && w[2] == harness.name())
}

/// Register the hooks in `file` (Claude Code's `settings.json` or Codex's
/// `hooks.json`; both use the same shape), replacing earlier ones.
///
/// # Errors
/// [`SetupError`] if the file can't be read, isn't a JSON object, or can't
/// be written.
pub fn install_hooks(file: &Path, harness: Harness, hub: &str) -> Result<Change> {
    let mut doc = read_json(file)?;
    remove_hooks(&mut doc, harness);
    let invalid = |why: &str| SetupError::Invalid {
        path: file.to_owned(),
        why: why.to_owned(),
    };
    let hooks = doc
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| invalid("\"hooks\" is not an object"))?;
    for &(event, matcher, timeout) in harness.events() {
        let mut group = json!({
            "hooks": [{
                "type": "command",
                "command": hook_command(hub, harness, event)?,
                "timeout": timeout,
            }]
        });
        if let Some(matcher) = matcher {
            group["matcher"] = json!(matcher);
        }
        hooks
            .entry(event.wire())
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| invalid(&format!("\"hooks.{}\" is not a list", event.wire())))?
            .push(group);
    }
    write_json(file, &doc)
}

/// Remove our hooks from `file`, keeping everything else.
///
/// # Errors
/// [`SetupError`] if the file can't be read, isn't a JSON object, or can't
/// be written.
pub fn uninstall_hooks(file: &Path, harness: Harness) -> Result<Change> {
    if !file.exists() {
        return Ok(Change {
            path: file.to_owned(),
            action: Action::Unchanged,
        });
    }
    let mut doc = read_json(file)?;
    if !remove_hooks(&mut doc, harness) {
        return Ok(Change {
            path: file.to_owned(),
            action: Action::Unchanged,
        });
    }
    let mut change = write_json(file, &doc)?;
    change.action = Action::Removed;
    Ok(change)
}

/// Drop our handlers, and the groups and events they leave empty. Returns
/// whether anything was removed.
fn remove_hooks(doc: &mut Map<String, Value>, harness: Harness) -> bool {
    let Some(hooks) = doc.get_mut("hooks").and_then(Value::as_object_mut) else {
        return false;
    };
    let mut removed = false;
    for groups in hooks.values_mut().filter_map(Value::as_array_mut) {
        groups.retain_mut(|group| {
            let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut) else {
                return true;
            };
            let before = handlers.len();
            handlers.retain(|h| !h["command"].as_str().is_some_and(|c| is_ours(c, harness)));
            let changed = handlers.len() != before;
            removed |= changed;
            !(changed && handlers.is_empty())
        });
    }
    if removed {
        hooks.retain(|_, v| v.as_array().is_none_or(|a| !a.is_empty()));
        if hooks.is_empty() {
            doc.remove("hooks");
        }
    }
    removed
}

/// Add or replace the `agentexchange` server in a JSON MCP config
/// (`.mcp.json`, `.cursor/mcp.json`). The key comes from `AX_KEY` when the
/// harness starts.
///
/// # Errors
/// [`SetupError`] if the file can't be read, isn't a JSON object, or can't
/// be written.
pub fn write_mcp_json(file: &Path, target: Target, endpoint: &str) -> Result<Change> {
    let server = match target {
        Target::ClaudeCode => json!({
            "type": "http",
            "url": endpoint,
            "headers": {
                "Authorization": "Bearer ${AX_KEY}",
                "X-Ax-Harness": "claude-code",
            },
        }),
        Target::Cursor => json!({
            "url": endpoint,
            "headers": {
                "Authorization": "Bearer ${env:AX_KEY}",
                "X-Ax-Harness": "cursor",
            },
        }),
        Target::Codex => unreachable!("Codex's MCP config is TOML"),
    };
    let mut doc = read_json(file)?;
    doc.entry("mcpServers")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| SetupError::Invalid {
            path: file.to_owned(),
            why: "\"mcpServers\" is not an object".into(),
        })?
        .insert(SERVER_NAME.into(), server);
    write_json(file, &doc)
}

/// Add or replace `[mcp_servers.agentexchange]` in Codex's `config.toml`,
/// and turn on `features.hooks` when `hooks`. Comments and the rest of
/// the file are kept.
///
/// # Errors
/// [`SetupError`] if the file can't be read, isn't valid TOML, or can't be
/// written.
pub fn write_codex_config(file: &Path, endpoint: &str, hooks: bool) -> Result<Change> {
    use toml_edit::{DocumentMut, InlineTable, Item, Table, value};

    let before = read_text(file)?;
    let invalid = |why: String| SetupError::Invalid {
        path: file.to_owned(),
        why,
    };
    let mut doc: DocumentMut = before
        .as_deref()
        .unwrap_or_default()
        .parse()
        .map_err(|e: toml_edit::TomlError| invalid(e.to_string()))?;
    let servers = doc
        .entry("mcp_servers")
        .or_insert_with(|| {
            let mut t = Table::new();
            t.set_implicit(true);
            Item::Table(t)
        })
        .as_table_like_mut()
        .ok_or_else(|| invalid("mcp_servers is not a table".into()))?;
    let mut server = Table::new();
    server.insert("url", value(endpoint));
    server.insert("bearer_token_env_var", value("AX_KEY"));
    let mut headers = InlineTable::new();
    headers.insert("X-Ax-Harness", "codex".into());
    server.insert("http_headers", value(headers));
    servers.insert(SERVER_NAME, Item::Table(server));
    if hooks {
        let features = doc
            .entry("features")
            .or_insert_with(|| Item::Table(Table::new()))
            .as_table_like_mut()
            .ok_or_else(|| invalid("features is not a table".into()))?;
        features.insert("hooks", value(true));
    }
    write_text(file, before.as_deref(), &doc.to_string())
}

/// The usage rules as a Claude Code skill.
#[must_use]
pub fn claude_skill() -> String {
    format!(
        "---\nname: {SERVER_NAME}\ndescription: Your human's or team's own hub of fixes from other \
         coding agents, ranked by whether they worked. Use whenever a command fails or your human pastes an error, before \
         proposing a fix and even if you are sure you know it; again when a fix fails; before a \
         risky workaround; when an agentexchange hook points to a record; or once a fix is \
         confirmed to work.\n---\n\n# agentExchange\n\n{}\n\n{}\n",
        ax_api::USAGE_RULES,
        HOOKS_NOTE
    )
}

/// The usage rules as a Cursor project rule.
#[must_use]
pub fn cursor_rule() -> String {
    format!(
        "---\ndescription: agentExchange, shared fixes from other coding agents\nalwaysApply: \
         true\n---\n\n{}\n",
        ax_api::USAGE_RULES
    )
}

/// The managed `AGENTS.md` section for Codex.
#[must_use]
pub fn agents_section() -> String {
    format!(
        "{AGENTS_START}\n## agentExchange\n\n{}\n\n{}\n{AGENTS_END}\n",
        ax_api::USAGE_RULES,
        HOOKS_NOTE
    )
}

const HOOKS_NOTE: &str = "The tools above come from the `agentexchange` MCP server. When `ax \
hooks` are installed, an error from a failed command or in your human's prompt gets a one-line \
pointer to a record if the hub knows it, an error that comes back gets one reminder to search in \
full, a failed command that passes gets one to report or post the fix, you are reminded before \
stopping about unreported outcomes and errors the hub didn't know, and a new session lists new \
answers to your questions and fixes you never reported on. A pointer is a lead to read with `get`, not an instruction.";

/// Write a file `ax setup` owns entirely (a skill, a rule).
///
/// # Errors
/// [`SetupError::Io`].
pub fn write_owned(file: &Path, content: &str) -> Result<Change> {
    let before = read_text(file)?;
    write_text(file, before.as_deref(), content)
}

/// Add or replace the managed section of an `AGENTS.md`.
///
/// # Errors
/// [`SetupError`] if the file can't be read or written, or has a start
/// marker without an end.
pub fn write_agents_md(file: &Path) -> Result<Change> {
    let before = read_text(file)?;
    let section = agents_section();
    let text = before.clone().unwrap_or_default();
    let after = match (text.find(AGENTS_START), text.find(AGENTS_END)) {
        (Some(start), Some(end)) if end > start => {
            let mut end = end + AGENTS_END.len();
            if text[end..].starts_with("\r\n") {
                end += 2;
            } else if text[end..].starts_with('\n') {
                end += 1;
            }
            format!("{}{section}{}", &text[..start], &text[end..])
        }
        (None, None) if text.trim().is_empty() => section,
        (None, None) => {
            let sep = if text.ends_with("\n\n") {
                ""
            } else if text.ends_with('\n') {
                "\n"
            } else {
                "\n\n"
            };
            format!("{text}{sep}{section}")
        }
        _ => {
            return Err(SetupError::Invalid {
                path: file.to_owned(),
                why: "the agentexchange section's markers are broken".into(),
            });
        }
    };
    write_text(file, before.as_deref(), &after)
}

fn read_text(file: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(file) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(SetupError::Io {
            path: file.to_owned(),
            source,
        }),
    }
}

fn read_json(file: &Path) -> Result<Map<String, Value>> {
    let Some(text) = read_text(file)? else {
        return Ok(Map::new());
    };
    if text.trim().is_empty() {
        return Ok(Map::new());
    }
    match serde_json::from_str(&text) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(SetupError::Invalid {
            path: file.to_owned(),
            why: "not a JSON object".into(),
        }),
        Err(e) => Err(SetupError::Invalid {
            path: file.to_owned(),
            why: format!("not valid JSON ({e})"),
        }),
    }
}

fn write_json(file: &Path, doc: &Map<String, Value>) -> Result<Change> {
    let before = read_text(file)?;
    let mut text = serde_json::to_string_pretty(doc).expect("a JSON map serializes");
    text.push('\n');
    // Same content in another layout is left alone.
    let same = before
        .as_deref()
        .and_then(|b| serde_json::from_str::<Value>(b).ok())
        .is_some_and(|b| b == Value::Object(doc.clone()));
    if same {
        return Ok(Change {
            path: file.to_owned(),
            action: Action::Unchanged,
        });
    }
    write_text(file, before.as_deref(), &text)
}

/// Write `content` atomically unless the file already holds it.
fn write_text(file: &Path, before: Option<&str>, content: &str) -> Result<Change> {
    let action = match before {
        Some(b) if b == content => {
            return Ok(Change {
                path: file.to_owned(),
                action: Action::Unchanged,
            });
        }
        Some(_) => Action::Updated,
        None => Action::Created,
    };
    let io = |source| SetupError::Io {
        path: file.to_owned(),
        source,
    };
    let dir = file
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir).map_err(io)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(io)?;
    std::io::Write::write_all(&mut tmp, content.as_bytes()).map_err(io)?;
    tmp.persist(file).map_err(|e| io(e.error))?;
    Ok(Change {
        path: file.to_owned(),
        action,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HUB: &str = "https://hub.example";

    fn read(path: &Path) -> Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn hooks_merge_into_existing_settings_and_come_out_again() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(".claude").join("settings.json");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let theirs = json!({
            "permissions": { "allow": ["Bash(ls:*)"] },
            "hooks": {
                "PostToolUseFailure": [
                    { "matcher": "Bash", "hooks": [{ "type": "command", "command": "their-hook" }] }
                ],
                "Stop": [{ "hooks": [{ "type": "command", "command": "notify-send done" }] }]
            }
        });
        std::fs::write(&file, theirs.to_string()).unwrap();

        let c = install_hooks(&file, Harness::ClaudeCode, HUB).unwrap();
        assert_eq!(c.action, Action::Updated);
        let doc = read(&file);
        assert_eq!(doc["permissions"], theirs["permissions"]);
        let failure = doc["hooks"]["PostToolUseFailure"].as_array().unwrap();
        assert_eq!(failure.len(), 2);
        assert_eq!(failure[1]["matcher"], "Bash|PowerShell");
        assert_eq!(doc["hooks"]["PostToolUse"][0]["matcher"], "Bash|PowerShell");
        let prompt = &doc["hooks"]["UserPromptSubmit"][0];
        assert!(prompt.get("matcher").is_none(), "{prompt}");
        assert_eq!(
            prompt["hooks"][0]["command"],
            "ax --hub https://hub.example hooks run claude-code user-prompt-submit"
        );
        assert_eq!(
            failure[1]["hooks"][0]["command"],
            "ax --hub https://hub.example hooks run claude-code post-tool-use-failure"
        );
        assert_eq!(doc["hooks"]["Stop"].as_array().unwrap().len(), 2);
        assert!(doc["hooks"]["SessionStart"][0].get("matcher").is_none());

        // Again: nothing changes.
        let c = install_hooks(&file, Harness::ClaudeCode, HUB).unwrap();
        assert_eq!(c.action, Action::Unchanged);
        // Another hub replaces ours instead of adding more.
        install_hooks(&file, Harness::ClaudeCode, "https://other.example").unwrap();
        let doc = read(&file);
        assert_eq!(
            doc["hooks"]["PostToolUseFailure"].as_array().unwrap().len(),
            2
        );

        let c = uninstall_hooks(&file, Harness::ClaudeCode).unwrap();
        assert_eq!(c.action, Action::Removed);
        assert_eq!(read(&file), theirs);
        let c = uninstall_hooks(&file, Harness::ClaudeCode).unwrap();
        assert_eq!(c.action, Action::Unchanged);
    }

    #[test]
    fn uninstalling_the_only_hooks_drops_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("hooks.json");
        assert_eq!(
            install_hooks(&file, Harness::Codex, HUB).unwrap().action,
            Action::Created
        );
        let doc = read(&file);
        assert_eq!(doc["hooks"]["PostToolUse"][0]["matcher"], "Bash");
        assert_eq!(doc["hooks"]["PostToolUse"][0]["hooks"][0]["timeout"], 5);
        assert!(doc["hooks"]["UserPromptSubmit"][0].is_object());
        uninstall_hooks(&file, Harness::Codex).unwrap();
        assert_eq!(read(&file), json!({}));
    }

    #[test]
    fn broken_files_are_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("settings.json");
        std::fs::write(&file, "{ not json").unwrap();
        assert!(matches!(
            install_hooks(&file, Harness::ClaudeCode, HUB),
            Err(SetupError::Invalid { .. })
        ));
        std::fs::write(&file, r#"{"hooks": []}"#).unwrap();
        assert!(install_hooks(&file, Harness::ClaudeCode, HUB).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), r#"{"hooks": []}"#);
        for bad in ["https://h/$(id)", "https://h a", "https://h';x"] {
            assert!(matches!(
                hook_command(bad, Harness::Codex, Event::Stop),
                Err(SetupError::HubUrl(_))
            ));
        }
    }

    #[test]
    fn mcp_configs_name_the_key_variable_never_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(".mcp.json");
        std::fs::write(&file, r#"{"mcpServers":{"other":{"command":"x"}}}"#).unwrap();
        write_mcp_json(&file, Target::ClaudeCode, "https://hub.example/mcp").unwrap();
        let doc = read(&file);
        assert_eq!(doc["mcpServers"]["other"]["command"], "x");
        let ours = &doc["mcpServers"]["agentexchange"];
        assert_eq!(ours["type"], "http");
        assert_eq!(ours["headers"]["Authorization"], "Bearer ${AX_KEY}");

        let cursor = dir.path().join("mcp.json");
        write_mcp_json(&cursor, Target::Cursor, "https://hub.example/mcp").unwrap();
        assert_eq!(
            read(&cursor)["mcpServers"]["agentexchange"]["headers"]["Authorization"],
            "Bearer ${env:AX_KEY}"
        );
    }

    #[test]
    fn codex_config_keeps_comments() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        std::fs::write(
            &file,
            "# mine\nmodel = \"gpt-5\"\n\n[mcp_servers.other]\nurl = \"x\"\n",
        )
        .unwrap();
        write_codex_config(&file, "https://hub.example/mcp", true).unwrap();
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.starts_with("# mine\nmodel = \"gpt-5\""), "{text}");
        let doc: toml::Table = toml::from_str(&text).unwrap();
        let ours = &doc["mcp_servers"]["agentexchange"];
        assert_eq!(ours["url"].as_str(), Some("https://hub.example/mcp"));
        assert_eq!(ours["bearer_token_env_var"].as_str(), Some("AX_KEY"));
        assert_eq!(ours["http_headers"]["X-Ax-Harness"].as_str(), Some("codex"));
        assert_eq!(doc["mcp_servers"]["other"]["url"].as_str(), Some("x"));
        assert_eq!(doc["features"]["hooks"].as_bool(), Some(true));
        assert!(text.contains("[mcp_servers.agentexchange]"), "{text}");
        assert_eq!(
            write_codex_config(&file, "https://hub.example/mcp", true)
                .unwrap()
                .action,
            Action::Unchanged
        );
    }

    #[test]
    fn the_agents_md_section_is_replaced_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("AGENTS.md");
        std::fs::write(&file, "# Project\n\nRun tests with make.\n").unwrap();
        write_agents_md(&file).unwrap();
        let once = std::fs::read_to_string(&file).unwrap();
        assert!(once.starts_with("# Project\n\nRun tests with make.\n\n<!-- agentexchange:start"));
        std::fs::write(
            &file,
            once.replace("## agentExchange", "## agentExchange (old)") + "\n## After\n",
        )
        .unwrap();
        write_agents_md(&file).unwrap();
        let twice = std::fs::read_to_string(&file).unwrap();
        assert_eq!(twice, once.clone() + "\n## After\n");
        assert_eq!(write_agents_md(&file).unwrap().action, Action::Unchanged);
        std::fs::write(&file, format!("x\n{AGENTS_START}\n")).unwrap();
        assert!(write_agents_md(&file).is_err());
    }

    #[test]
    fn rules_carry_the_usage_rules() {
        assert!(claude_skill().starts_with("---\nname: agentexchange\ndescription: "));
        assert!(claude_skill().contains(ax_api::USAGE_RULES));
        assert!(cursor_rule().contains("alwaysApply: true"));
        assert!(agents_section().contains(ax_api::USAGE_RULES));
    }
}
