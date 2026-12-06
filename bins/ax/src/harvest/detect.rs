//! Finding resolved errors in a session: a command fails, the agent changes
//! something, and then the same command succeeds (`same_step`) or a test
//! run passes (`tests_pass`).
//!
//! The detector is deliberately strict: a rerun with nothing changed in
//! between is a flake, not a fix, and read-only lookups and "no match"
//! exits are never errors. Its precision on the labeled fixtures is checked
//! in CI (`tests/harvest_eval.rs`).

use super::transcript::{Action, Session};
use crate::hooks;

/// How many actions after a failure the fix may take.
pub const WINDOW: usize = 60;

/// What showed the error was resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detector {
    /// The failing command later succeeded.
    SameStep,
    /// A test run passed after the fix.
    TestsPass,
}

impl Detector {
    /// The provenance name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SameStep => "same_step",
            Self::TestsPass => "tests_pass",
        }
    }
}

/// A resolved error: indexes into the session's actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Episode {
    /// The first failure.
    pub failure: usize,
    /// Later failures of the same command, before the fix that worked.
    pub retries: Vec<usize>,
    /// Actions between the first and the last failure: attempts that did
    /// not work.
    pub dead_ends: Vec<usize>,
    /// Actions between the last failure and the success: the fix.
    pub fix: Vec<usize>,
    /// The command that succeeded.
    pub success: usize,
    /// How it was resolved.
    pub detector: Detector,
}

/// A command line with whitespace collapsed, a leading `cd … &&` dropped,
/// and output plumbing (`2>&1`, `| tail -n 20`) removed, so reruns compare
/// equal.
#[must_use]
pub fn normalize(cmd: &str) -> String {
    let mut s = cmd.split_whitespace().collect::<Vec<_>>().join(" ");
    while let Some(rest) = s
        .strip_prefix("cd ")
        .and_then(|r| r.split_once(" && ").map(|(_, rest)| rest.to_owned()))
    {
        s = rest;
    }
    for noise in [" 2>&1", " 2> /dev/null", " 2>/dev/null"] {
        s = s.replace(noise, "");
    }
    for pipe in ["| tail", "| head", "| grep", "| less", "| tee"] {
        if let Some(at) = s.find(pipe) {
            s.truncate(at);
        }
    }
    s.trim().to_owned()
}

/// A test, build-check, or lint run whose success shows a fix worked.
#[must_use]
pub fn is_test(cmd: &str) -> bool {
    let Some(words) = hooks::last_command(&normalize(cmd)) else {
        return false;
    };
    let w = |i: usize| words.get(i).map(String::as_str).unwrap_or_default();
    match hooks::program_name(&words[0]).as_str() {
        "pytest" | "tox" | "nox" | "jest" | "vitest" | "mocha" | "rspec" | "phpunit" | "ctest" => {
            true
        }
        "cargo" => matches!(w(1), "test" | "nextest" | "check" | "clippy" | "build"),
        "go" => matches!(w(1), "test" | "vet" | "build"),
        "npm" | "pnpm" | "yarn" | "bun" => {
            matches!(w(1), "test" | "t") || (w(1) == "run" && w(2).starts_with("test"))
        }
        "python" | "python3" | "py" => w(1) == "-m" && matches!(w(2), "pytest" | "unittest"),
        "make" => w(1).starts_with("test") || w(1) == "check",
        "mvn" | "gradle" | "./gradlew" | "gradlew" => {
            words.iter().any(|x| x == "test" || x == "verify")
        }
        "dotnet" => w(1) == "test",
        "bundle" => w(1) == "exec" && matches!(w(2), "rspec" | "rake"),
        _ => false,
    }
}

/// Whether a command's failure is an error worth harvesting.
fn real_failure(cmd: &str, output: &str, exit: Option<i32>) -> bool {
    if output.trim().is_empty() || hooks::lookup(cmd) {
        return false;
    }
    !(exit == Some(1) && hooks::benign_on_one(cmd))
}

/// Documentation, which never fixes a build or a test.
fn is_doc(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("docs/")
        || [".md", ".mdx", ".rst", ".txt", ".adoc"]
            .iter()
            .any(|ext| lower.ends_with(ext))
}

/// Whether an action changes the project (so it can be part of a fix).
fn changes_state(action: &Action) -> bool {
    match action {
        Action::Edit { path, .. } => !is_doc(path),
        Action::Command { cmd, failed, .. } => !failed && !hooks::lookup(cmd) && !is_test(cmd),
    }
}

/// A test run that leaves tests out, which proves nothing about a failure.
fn narrowed(cmd: &str) -> bool {
    [
        "--testPathIgnorePatterns",
        "--skip",
        "--ignore",
        "--deselect",
        "--exclude",
        "-k not",
        "-k 'not",
        "-k \"not",
        "--only-failures=false",
    ]
    .iter()
    .any(|flag| cmd.contains(flag))
}

/// A new file the error itself named as missing: creating it is the
/// task, not a fix another agent could reuse.
fn created_what_was_missing(action: &Action, error: &str) -> bool {
    let Action::Edit { path, diff, .. } = action else {
        return false;
    };
    let name = path.rsplit('/').next().unwrap_or(path);
    diff.contains("@@ -0,0 ") && !name.is_empty() && error.contains(name)
}

/// The resolved errors in a session, in order. A failure belongs to at
/// most one episode.
#[must_use]
pub fn episodes(session: &Session) -> Vec<Episode> {
    let actions = &session.actions;
    let mut used = vec![false; actions.len()];
    let mut found = Vec::new();
    for (i, action) in actions.iter().enumerate() {
        let Action::Command {
            cmd,
            output,
            exit,
            failed: true,
            ..
        } = action
        else {
            continue;
        };
        if used[i] || !real_failure(cmd, output, *exit) {
            continue;
        }
        let key = normalize(cmd);
        let mut retries = Vec::new();
        let mut resolved = None;
        for (j, later) in actions.iter().enumerate().skip(i + 1).take(WINDOW) {
            let Action::Command {
                cmd: c, failed: f, ..
            } = later
            else {
                continue;
            };
            let same = normalize(c) == key;
            match (same, *f) {
                (true, true) => retries.push(j),
                (true, false) => {
                    resolved = Some((j, Detector::SameStep));
                    break;
                }
                (false, false) if is_test(c) && is_test(cmd) && !narrowed(c) => {
                    resolved = Some((j, Detector::TestsPass));
                    break;
                }
                _ => {}
            }
        }
        let Some((success, detector)) = resolved else {
            continue;
        };
        let last_failure = retries.last().copied().unwrap_or(i);
        let fix: Vec<usize> = (last_failure + 1..success)
            .filter(|&k| changes_state(&actions[k]))
            .collect();
        // A rerun with nothing changed is a flake, not a fix; creating the
        // file the error said was missing is the task itself.
        if fix.is_empty()
            || fix
                .iter()
                .all(|&k| created_what_was_missing(&actions[k], output))
        {
            continue;
        }
        let dead_ends = (i + 1..last_failure)
            .filter(|&k| changes_state(&actions[k]))
            .collect();
        used[i] = true;
        for &r in &retries {
            used[r] = true;
        }
        found.push(Episode {
            failure: i,
            retries,
            dead_ends,
            fix,
            success,
            detector,
        });
    }
    found
}

#[cfg(test)]
mod tests {
    use super::super::transcript::Harness;
    use super::*;

    fn run(id: &str, cmd: &str, ok: bool, output: &str) -> Action {
        Action::Command {
            id: id.into(),
            cmd: cmd.into(),
            output: output.into(),
            exit: Some(if ok { 0 } else { 1 }),
            failed: !ok,
        }
    }

    fn edit(id: &str) -> Action {
        Action::Edit {
            id: id.into(),
            path: "a".into(),
            diff: "-x\n+y".into(),
        }
    }

    fn session(actions: Vec<Action>) -> Session {
        Session {
            harness: Harness::ClaudeCode,
            id: "s".into(),
            actions,
        }
    }

    #[test]
    fn a_failure_fixed_by_an_edit_is_an_episode() {
        let s = session(vec![
            run("1", "npm test", false, "TypeError: x is not a function"),
            run("2", "cat src/a.js", true, "..."),
            edit("3"),
            run("4", "npm test 2>&1 | tail -20", true, "ok"),
        ]);
        let e = episodes(&s);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].fix, vec![2]);
        assert_eq!(e[0].detector, Detector::SameStep);
    }

    #[test]
    fn flakes_lookups_and_no_match_exits_are_not_episodes() {
        let s = session(vec![
            run("1", "npm test", false, "ECONNRESET"),
            run("2", "npm test", true, "ok"),
            run("3", "grep -r foo src", false, "x"),
            edit("4"),
            run("5", "grep -r foo src", true, "src/a"),
            run("6", "cat missing.txt", false, "No such file"),
            edit("7"),
            run("8", "cat missing.txt", true, "x"),
        ]);
        assert_eq!(episodes(&s), vec![]);
    }

    #[test]
    fn retries_split_dead_ends_from_the_fix() {
        let s = session(vec![
            run("1", "cargo build", false, "error[E0277]"),
            edit("2"),
            run("3", "cargo build", false, "error[E0277]"),
            run("4", "cargo add serde --features derive", true, "Adding"),
            run("5", "cargo build", true, "Finished"),
        ]);
        let e = episodes(&s);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].retries, vec![2]);
        assert_eq!(e[0].dead_ends, vec![1]);
        assert_eq!(e[0].fix, vec![3]);
    }

    #[test]
    fn a_passing_test_run_resolves_a_failing_test_command() {
        let s = session(vec![
            run("1", "cargo test -p a", false, "panicked at"),
            edit("2"),
            run("3", "cargo test --workspace", true, "test result: ok"),
        ]);
        let e = episodes(&s);
        assert_eq!(e[0].detector, Detector::TestsPass);
    }

    #[test]
    fn normalizing_drops_cd_and_output_plumbing() {
        assert_eq!(normalize("cd /w && npm  test 2>&1 | tail -5"), "npm test");
        assert!(is_test("python -m pytest -x"));
        assert!(is_test("npm run test:unit"));
        assert!(!is_test("npm install"));
    }
}
