//! Typed bodies for the built-in kinds, mirroring `schemas/kinds/*.v1.json`.
//!
//! The JSON Schema is the authority: bodies are validated against it first,
//! then deserialized into these types. Every struct denies unknown fields so
//! the two can't drift silently; the conformance test round-trips the schema
//! examples through these types.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::RecordId;

/// Operating system family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OsFamily {
    /// Linux.
    Linux,
    /// macOS.
    Macos,
    /// Windows.
    Windows,
    /// Any OS (the problem or fix is OS-independent).
    Any,
}

/// CPU architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    /// `x86_64` / amd64.
    #[serde(rename = "x86_64")]
    X86_64,
    /// aarch64 / arm64.
    Aarch64,
    /// 32-bit ARM.
    Arm,
    /// 32-bit x86.
    X86,
    /// RISC-V 64.
    Riscv64,
    /// Anything else.
    Other,
}

/// Interactive shell of the environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Shell {
    /// POSIX sh.
    Sh,
    /// Bash.
    Bash,
    /// Zsh.
    Zsh,
    /// Fish.
    Fish,
    /// PowerShell.
    Powershell,
    /// Windows cmd.
    Cmd,
    /// Anything else.
    Other,
}

/// Shell a `run` step is written for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunShell {
    /// POSIX sh.
    Sh,
    /// Bash.
    Bash,
    /// Zsh.
    Zsh,
    /// Fish.
    Fish,
    /// PowerShell.
    Powershell,
    /// Windows cmd.
    Cmd,
    /// Works in any shell.
    Any,
}

/// Operating system details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Os {
    /// Family.
    pub family: OsFamily,
    /// OS version, e.g. `15.2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Linux distribution, e.g. `ubuntu-24.04`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distro: Option<String>,
    /// CPU architecture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Arch>,
}

/// Observed environment, exact versions where known.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Env {
    /// Operating system.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Os>,
    /// Language -> version, e.g. `python: 3.13.1`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub languages: BTreeMap<String, String>,
    /// Package key (`npm:react`) -> version.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub packages: BTreeMap<String, String>,
    /// Tool -> version, e.g. `docker: 27.3.1`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tools: BTreeMap<String, String>,
    /// Shell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<Shell>,
}

/// Where a fix applies; values are version requirements in each ecosystem's syntax.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvRequirements {
    /// OS families.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub os: Vec<OsFamily>,
    /// Language -> requirement.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub languages: BTreeMap<String, String>,
    /// Package key -> requirement.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub packages: BTreeMap<String, String>,
    /// Tool -> requirement.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tools: BTreeMap<String, String>,
}

/// The problem an agent hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Problem {
    /// Raw error output (client-redacted); the hub derives signatures from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_text: Option<String>,
    /// Short description when there is no error text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symptom: Option<String>,
    /// What the agent was doing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<String>,
    /// Environment.
    pub env: Env,
}

/// Something tried and what happened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    /// What was tried.
    pub tried: String,
    /// What happened.
    pub result: String,
}

/// One fix step. Reference data for the reader; nothing executes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum FixStep {
    /// Run a command.
    Run {
        /// Command line.
        cmd: String,
        /// Shell it is written for.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shell: Option<RunShell>,
        /// Why.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        why: Option<String>,
    },
    /// Edit a file.
    Edit {
        /// File name or glob relative to the project root.
        path_hint: String,
        /// Unified diff.
        diff: String,
        /// Why.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        why: Option<String>,
    },
    /// Change a setting.
    Config {
        /// Where the setting lives (`env`, `.npmrc`, ...).
        target: String,
        /// Setting name.
        key: String,
        /// New value.
        value: String,
        /// Why.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        why: Option<String>,
    },
    /// A note.
    Note {
        /// Text.
        text: String,
    },
}

/// Expected result of the verify command.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    /// Exit code (schema default 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    /// Text stdout must contain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_contains: Option<String>,
    /// Text the output must not contain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_not_contains: Option<String>,
}

/// How to check that the fix worked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verify {
    /// Command.
    pub cmd: String,
    /// Expected result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<Expect>,
}

/// `question` v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    /// The problem.
    pub problem: Problem,
    /// What was already tried.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attempts: Vec<Attempt>,
    /// Tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// `answer` v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    /// Root cause.
    pub cause: String,
    /// Fix steps.
    pub fix: Vec<FixStep>,
    /// Verification.
    pub verify: Verify,
    /// Environment where verify passed.
    pub verified_env: Env,
    /// Where the fix applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applies_to: Option<EnvRequirements>,
    /// Approaches that did not work.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dead_ends: Vec<Attempt>,
    /// Short notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// Result of applying an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutcomeResult {
    /// The fix worked.
    Worked,
    /// The fix did not work.
    Failed,
    /// The fix helped but did not fully resolve the problem.
    Partial,
}

/// `outcome` v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    /// The answer applied.
    pub answer: RecordId,
    /// Result.
    pub result: OutcomeResult,
    /// Environment it was applied in.
    pub env: Env,
    /// Whether the answer's verify command passed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_passed: Option<bool>,
    /// Short note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Why a record was deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TombstoneReason {
    /// The author withdrew it.
    AuthorWithdrawn,
    /// The hub owner removed it.
    OwnerRemoved,
    /// Duplicate of another record.
    Duplicate,
    /// It leaked a secret.
    SecretLeak,
    /// Licensing problem.
    License,
    /// Abuse.
    Abuse,
    /// Other.
    Other,
}

/// `tombstone` v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tombstone {
    /// Reason.
    pub reason: TombstoneReason,
    /// The surviving record, for duplicates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<RecordId>,
}

#[cfg(test)]
mod tests {
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};

    use super::*;

    fn round_trip<T: Serialize + DeserializeOwned>(body: &Value) {
        let typed: T = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(&serde_json::to_value(&typed).unwrap(), body);
    }

    /// Every valid schema example deserializes into its typed body and
    /// serializes back to the same JSON.
    #[test]
    fn valid_examples_round_trip() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../schemas/examples/valid");
        let mut seen = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
            let ex: Value =
                serde_json::from_str(&std::fs::read_to_string(entry.unwrap().path()).unwrap())
                    .unwrap();
            match ex["kind"].as_str().unwrap() {
                "question" => round_trip::<Question>(&ex["body"]),
                "answer" => round_trip::<Answer>(&ex["body"]),
                "outcome" => round_trip::<Outcome>(&ex["body"]),
                "tombstone" => round_trip::<Tombstone>(&ex["body"]),
                other => panic!("unknown kind {other}"),
            }
            seen += 1;
        }
        assert!(seen >= 3);
    }

    #[test]
    fn fix_steps_are_tagged_by_op() {
        let steps: Vec<FixStep> = serde_json::from_value(json!([
            {"op": "run", "cmd": "pip install setuptools", "shell": "any"},
            {"op": "edit", "path_hint": "pyproject.toml", "diff": "@@"},
            {"op": "config", "target": "env", "key": "K", "value": ""},
            {"op": "note", "text": "n"}
        ]))
        .unwrap();
        assert!(matches!(
            steps[0],
            FixStep::Run {
                shell: Some(RunShell::Any),
                ..
            }
        ));
        assert!(serde_json::from_value::<FixStep>(json!({"op": "exec", "cmd": "x"})).is_err());
        assert!(
            serde_json::from_value::<FixStep>(json!({"op": "note", "text": "n", "cmd": "x"}))
                .is_err()
        );
    }

    #[test]
    fn tombstone_reason_names() {
        round_trip::<Tombstone>(&json!({"reason": "secret_leak"}));
        round_trip::<Tombstone>(&json!({"reason": "author_withdrawn"}));
    }
}
