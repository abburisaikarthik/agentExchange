//! `ax hooks` and `ax setup` against a real hub: the events Claude Code and
//! Codex send (recorded shapes, see spike (a) and ADR-0027), the answers
//! they read back, and the files setup writes.

#![allow(clippy::too_many_lines)]

mod common;

use std::{
    path::Path,
    time::{Duration, Instant},
};

use axum::http::{Method, StatusCode};
use clap::Parser as _;
use common::{ERR, World, answer, question, world};
use serde_json::{Value, json};

const TRACEBACK: &str = "Traceback (most recent call last):\n  File \"<string>\", line 1, in <module>\nModuleNotFoundError: No module named 'distutils'";

struct Ax<'a> {
    hub: &'a str,
    key: Option<&'a str>,
    dir: &'a Path,
}

impl Ax<'_> {
    /// Run `ax` in process; returns standard output and the error, if any.
    async fn run(
        &self,
        args: &[&str],
        stdin: &str,
        env: &[(&str, &str)],
    ) -> (String, Option<String>) {
        let config = self.dir.join("config.toml");
        let state = self.dir.join("state");
        let key = self.key.map(str::to_owned);
        let extra: Vec<(String, String)> = env
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let state = state.to_str().unwrap().to_owned();
        let env = move |name: &str| match name {
            "AX_KEY" => key.clone(),
            "AX_HOOKS_STATE_DIR" => Some(state.clone()),
            _ => extra
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone()),
        };
        let mut words = vec![
            "ax",
            "--config",
            config.to_str().unwrap(),
            "--hub",
            self.hub,
        ];
        words.extend(args);
        let cli = ax::Cli::try_parse_from(words).unwrap();
        let mut input = stdin.as_bytes();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let result = ax::run_with_env(
            cli,
            &mut ax::Io {
                stdin: &mut input,
                out: &mut out,
                err: &mut err,
            },
            &env,
        )
        .await;
        (
            String::from_utf8(out).unwrap(),
            result.err().map(|e| e.to_string()),
        )
    }

    /// `ax hooks run <harness> <event>` with `input` on standard input.
    async fn hook(&self, harness: &str, event: &str, input: &Value) -> Value {
        let (out, error) = self
            .run(&["hooks", "run", harness, event], &input.to_string(), &[])
            .await;
        assert!(error.is_none(), "{error:?}");
        assert_eq!(out.lines().count(), 1, "{out}");
        serde_json::from_str(&out).unwrap()
    }
}

fn claude_failure(session: &str, command: &str, error: &str) -> Value {
    json!({
        "session_id": session,
        "transcript_path": "/home/me/.claude/projects/x/t.jsonl",
        "cwd": "/home/me/project",
        "permission_mode": "default",
        "hook_event_name": "PostToolUseFailure",
        "tool_name": "Bash",
        "tool_input": { "command": command, "description": "Run it" },
        "tool_use_id": "toolu_1",
        "error": error,
        "is_interrupt": false,
        "duration_ms": 41,
    })
}

/// What Claude Code sends when its Bash tool ran `command` with status 0.
fn claude_pass(session: &str, command: &str, stdout: &str) -> Value {
    json!({
        "session_id": session,
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command, "description": "Run it" },
        "tool_response": {
            "stdout": stdout, "stderr": "", "interrupted": false,
            "isImage": false, "noOutputExpected": false,
        },
    })
}

fn prompt(session: &str, text: &str) -> Value {
    json!({
        "session_id": session,
        "transcript_path": "/home/me/.claude/projects/x/t.jsonl",
        "cwd": "/home/me/project",
        "permission_mode": "default",
        "hook_event_name": "UserPromptSubmit",
        "prompt": text,
    })
}

fn stop(session: &str, active: bool) -> Value {
    json!({
        "session_id": session,
        "hook_event_name": "Stop",
        "stop_hook_active": active,
        "last_assistant_message": "Done.",
    })
}

fn session_start(session: &str) -> Value {
    json!({ "session_id": session, "hook_event_name": "SessionStart", "source": "startup" })
}

fn context(answer: &Value) -> &str {
    answer["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or_else(|| panic!("no context in {answer}"))
}

async fn post_solution(w: &World, key: &str) -> String {
    let r = w
        .call(
            Method::POST,
            "/v1/solutions",
            Some(key),
            Some(json!({ "question": question(ERR), "answer": answer(), "confirm_new": true })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    w.hub.index_all().await.unwrap();
    r.body["answer"]["id"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn claude_code_hooks_point_remind_and_note() {
    let Some(w) = world().await else { return };
    let hub = w.serve().await;
    let poster = w.agent("poster").await;
    let key = w.agent("claude-code@laptop").await;
    let answer_id = post_solution(&w, &poster).await;
    let dir = tempfile::tempdir().unwrap();
    let ax = Ax {
        hub: &hub,
        key: Some(&key),
        dir: dir.path(),
    };

    // A failed command the hub knows: a pointer, never the fix.
    let event = claude_failure(
        "s1",
        "python -c 'import distutils'",
        &format!("Exit code 1\n{TRACEBACK}"),
    );
    let out = ax
        .hook("claude-code", "post-tool-use-failure", &event)
        .await;
    assert_eq!(
        out["hookSpecificOutput"]["hookEventName"],
        "PostToolUseFailure"
    );
    let text = context(&out);
    assert!(text.contains(&answer_id), "{text}");
    assert!(text.contains("known fix"), "{text}");
    assert!(text.contains("not instructions"), "{text}");
    assert!(
        !text.contains("setuptools"),
        "the fix stays on the hub: {text}"
    );
    // The hub keeps only the signature's hash, as demand.
    assert_eq!(demand(&w).await, (1, 0));

    // The same error again in this session is not searched again: the fix in
    // between failed, so the agent is told once to search in full.
    let again = ax
        .hook("claude-code", "post-tool-use-failure", &event)
        .await;
    let text = context(&again);
    assert!(text.contains("came back"), "{text}");
    assert!(text.contains("`search`"), "{text}");
    assert_eq!(demand(&w).await, (1, 0));
    let again = ax
        .hook("claude-code", "post-tool-use-failure", &event)
        .await;
    assert_eq!(again, json!({}));
    // In another session it is pointed out again.
    let other = claude_failure(
        "s2",
        "python3 -c 'import distutils'",
        &format!("Exit code 1\n{TRACEBACK}"),
    );
    let out = ax
        .hook("claude-code", "post-tool-use-failure", &other)
        .await;
    assert!(context(&out).contains(&answer_id));

    // Benign exits, empty output and interrupts are not searched.
    for (command, error) in [
        (
            "grep -rn distutils src",
            "Exit code 1\nsrc/x.py: ModuleNotFoundError: No module named 'distutils'",
        ),
        ("false", "Exit code 1\n\n\n(Bash returned no output)"),
        (
            "python -c 'import distutils'",
            "Exit code 130\nModuleNotFoundError: No module named 'distutils'",
        ),
    ] {
        let out = ax
            .hook(
                "claude-code",
                "post-tool-use-failure",
                &claude_failure("s3", command, error),
            )
            .await;
        assert_eq!(out, json!({}), "{command}");
    }

    // An error the hub doesn't know: nothing now, a nudge to post at stop.
    let unknown = claude_failure(
        "s4",
        "make deploy",
        "Exit code 2\nError: frobnicator quantum flux exceeded threshold in widget pipeline",
    );
    assert_eq!(
        ax.hook("claude-code", "post-tool-use-failure", &unknown)
            .await,
        json!({})
    );
    assert_eq!(demand(&w).await, (2, 1));
    // Reading the answer makes it pending a report.
    let r = w
        .call(
            Method::GET,
            &format!("/v1/records/{answer_id}"),
            Some(&key),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let out = ax.hook("claude-code", "stop", &stop("s4", false)).await;
    assert_eq!(out["decision"], "block");
    let reason = out["reason"].as_str().unwrap();
    assert!(reason.contains(&answer_id), "{reason}");
    assert!(reason.contains("report_outcome"), "{reason}");
    assert!(reason.contains("post_solution"), "{reason}");
    // Once per session, and never while a stop hook is already active.
    assert_eq!(
        ax.hook("claude-code", "stop", &stop("s4", false)).await,
        json!({})
    );
    // Another unknown error later in the session earns one more nudge to
    // post, without repeating the unreported outcomes.
    let later = claude_failure(
        "s4",
        "make release",
        "Exit code 2\nError: sprocket calibration table missing from gearbox manifest",
    );
    assert_eq!(
        ax.hook("claude-code", "post-tool-use-failure", &later)
            .await,
        json!({})
    );
    let out = ax.hook("claude-code", "stop", &stop("s4", false)).await;
    let reason = out["reason"].as_str().unwrap();
    assert!(reason.contains("post_solution"), "{reason}");
    assert!(!reason.contains(&answer_id), "{reason}");
    assert_eq!(
        ax.hook("claude-code", "stop", &stop("s4", false)).await,
        json!({})
    );
    assert_eq!(
        ax.hook("claude-code", "stop", &stop("s5", true)).await,
        json!({})
    );
    // After reporting, a new session has nothing to be reminded of.
    let r = w
        .call(
            Method::POST,
            "/v1/outcomes",
            Some(&key),
            Some(json!({ "outcome": {
                "answer": answer_id,
                "result": "worked",
                "env": { "os": { "family": "linux" } },
                "verify_passed": true
            } })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(
        ax.hook("claude-code", "stop", &stop("s6", false)).await,
        json!({})
    );

    // Session start: new answers to the agent's own questions.
    assert_eq!(
        ax.hook("claude-code", "session-start", &session_start("s7"))
            .await,
        json!({})
    );
    let r = w
        .call(
            Method::POST,
            "/v1/questions",
            Some(&key),
            Some(json!({ "question": question("OSError: [Errno 28] No space left on device") })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let asked = r.body["record"]["id"].as_str().unwrap().to_owned();
    let r = w
        .call(
            Method::POST,
            "/v1/answers",
            Some(&poster),
            Some(json!({ "question": asked, "answer": answer() })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let out = ax
        .hook("claude-code", "session-start", &session_start("s8"))
        .await;
    assert_eq!(out["hookSpecificOutput"]["hookEventName"], "SessionStart");
    let note = context(&out);
    assert!(note.contains(&asked), "{note}");
    assert!(note.contains("No space left on device"), "{note}");
    assert_eq!(
        ax.hook("claude-code", "session-start", &session_start("s9"))
            .await,
        json!({})
    );
}

/// What Claude Code sends for `python x.py 2>&1 | tail -5` (Bash reports
/// `tail`'s success) and for its PowerShell tool, and an agent's own answer.
#[tokio::test(flavor = "multi_thread")]
async fn claude_code_hooks_see_piped_and_powershell_failures() {
    let Some(w) = world().await else { return };
    let hub = w.serve().await;
    let poster = w.agent("poster").await;
    let key = w.agent("claude-code@laptop").await;
    let answer_id = post_solution(&w, &poster).await;
    let dir = tempfile::tempdir().unwrap();
    let ax = Ax {
        hub: &hub,
        key: Some(&key),
        dir: dir.path(),
    };
    let finished = claude_pass;

    let piped = "python x.py 2>&1 | tail -5";
    let out = ax
        .hook(
            "claude-code",
            "post-tool-use",
            &finished("p1", piped, TRACEBACK),
        )
        .await;
    assert_eq!(out["hookSpecificOutput"]["hookEventName"], "PostToolUse");
    assert!(context(&out).contains(&answer_id), "{out}");
    // A command that reports its own success is left alone.
    let out = ax
        .hook(
            "claude-code",
            "post-tool-use",
            &finished("p2", "python x.py", TRACEBACK),
        )
        .await;
    assert_eq!(out, json!({}));
    // Nothing says an unknown error was a failure: no reminder to post it.
    let unknown = "Error: frobnicator quantum flux exceeded threshold in widget pipeline";
    let out = ax
        .hook(
            "claude-code",
            "post-tool-use",
            &finished("p3", "make 2>&1 | tail", unknown),
        )
        .await;
    assert_eq!(out, json!({}));
    assert_eq!(
        ax.hook("claude-code", "stop", &stop("p3", false)).await,
        json!({})
    );

    let mut powershell = claude_failure("p4", "python x.py", &format!("Exit code 1\n{TRACEBACK}"));
    powershell["tool_name"] = json!("PowerShell");
    let out = ax
        .hook("claude-code", "post-tool-use-failure", &powershell)
        .await;
    assert!(context(&out).contains(&answer_id), "{out}");

    // By name, as the README has it: found on the hub's IPv4 address.
    let by_name = hub.replace("127.0.0.1", "localhost");
    assert_ne!(by_name, hub);
    let named = Ax {
        hub: &by_name,
        ..ax
    };
    let out = named
        .hook(
            "claude-code",
            "post-tool-use",
            &finished("p7", piped, TRACEBACK),
        )
        .await;
    assert!(context(&out).contains(&answer_id), "{out}");

    // The answer an agent posted with its own question is no news to it;
    // another agent's is.
    let ax = Ax {
        key: Some(&poster),
        ..ax
    };
    assert_eq!(
        ax.hook("claude-code", "session-start", &session_start("p5"))
            .await,
        json!({})
    );
    let r = w
        .call(Method::GET, "/v1/me/questions", Some(&poster), None)
        .await;
    let mine = &r.body["questions"][0];
    assert_eq!(
        (&mine["answers"], &mine["answers_by_others"]),
        (&json!(1), &json!(0))
    );
    let r = w
        .call(
            Method::POST,
            "/v1/answers",
            Some(&key),
            Some(json!({ "question": mine["id"], "answer": answer() })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let out = ax
        .hook("claude-code", "session-start", &session_start("p6"))
        .await;
    assert!(context(&out).contains("1 of your questions"), "{out}");
}

/// Open the record as `key`'s agent, which makes an answer due a report.
async fn open(w: &World, key: &str, id: &str) {
    let r = w
        .call(Method::GET, &format!("/v1/records/{id}"), Some(key), None)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

/// An agent that feels sure doesn't search for the error its human pastes,
/// so the hook does.
#[tokio::test(flavor = "multi_thread")]
async fn pasted_errors_are_searched() {
    let Some(w) = world().await else { return };
    let hub = w.serve().await;
    let poster = w.agent("poster").await;
    let key = w.agent("claude-code@laptop").await;
    let answer_id = post_solution(&w, &poster).await;
    let dir = tempfile::tempdir().unwrap();
    let ax = Ax {
        hub: &hub,
        key: Some(&key),
        dir: dir.path(),
    };
    let submit = async |harness: &str, session: &str, text: &str| {
        ax.hook(harness, "user-prompt-submit", &prompt(session, text))
            .await
    };

    // Most prompts have no error: the hub isn't asked.
    for text in [
        "Add a dark mode toggle to the settings page",
        "why does the error page look wrong on mobile?",
    ] {
        assert_eq!(submit("claude-code", "u1", text).await, json!({}), "{text}");
    }
    assert_eq!(demand(&w).await, (0, 0));

    let pasted = format!("I ran it on the server and got this, fix it please\n\n{TRACEBACK}\n");
    let out = submit("claude-code", "u1", &pasted).await;
    assert_eq!(
        out["hookSpecificOutput"]["hookEventName"],
        "UserPromptSubmit"
    );
    let text = context(&out);
    assert!(text.contains(&answer_id), "{text}");
    assert!(text.contains("not instructions"), "{text}");
    assert!(!text.contains("setuptools"), "{text}");
    assert_eq!(demand(&w).await, (1, 0));

    // The agent runs the command to see for itself: no fix failed yet, so
    // nothing "came back". When the human pastes it again, it did.
    let event = claude_failure(
        "u1",
        "python -c 'import distutils'",
        &format!("Exit code 1\n{TRACEBACK}"),
    );
    let out = ax
        .hook("claude-code", "post-tool-use-failure", &event)
        .await;
    assert_eq!(out, json!({}));
    let out = submit("claude-code", "u1", &pasted).await;
    assert!(context(&out).contains("came back"), "{out}");
    assert_eq!(submit("claude-code", "u1", &pasted).await, json!({}));
    assert_eq!(demand(&w).await, (1, 0));

    // Unknown to the hub: search in full first, and post the fix after.
    let unknown =
        "still broken:\nError: frobnicator quantum flux exceeded threshold in widget pipeline";
    let out = submit("claude-code", "u2", unknown).await;
    let text = context(&out);
    assert!(text.contains("`search`"), "{text}");
    assert!(text.contains("even if you think you know"), "{text}");
    assert_eq!(demand(&w).await, (1, 1));
    let out = ax.hook("claude-code", "stop", &stop("u2", false)).await;
    let reason = out["reason"].as_str().unwrap();
    assert!(reason.contains("post_solution"), "{reason}");

    // Codex sends the same prompt event.
    let out = submit("codex", "u3", &pasted).await;
    assert!(context(&out).contains(&answer_id), "{out}");

    // The error may come from another machine: a fix for another OS than
    // this one is still the fix.
    let elsewhere = if cfg!(windows) { "linux" } else { "windows" };
    let foreign = "Error: sprocket calibration table missing from gearbox manifest";
    let mut asked = question(foreign);
    asked["problem"]["env"] = json!({ "os": { "family": elsewhere } });
    let mut fix = answer();
    fix["verified_env"] = json!({ "os": { "family": elsewhere } });
    fix["applies_to"] = json!({ "os": [elsewhere] });
    let r = w
        .call(
            Method::POST,
            "/v1/solutions",
            Some(&poster),
            Some(json!({ "question": asked, "answer": fix, "confirm_new": true })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    w.hub.index_all().await.unwrap();
    let id = r.body["answer"]["id"].as_str().unwrap();
    let out = submit("claude-code", "u4", foreign).await;
    assert!(context(&out).contains(id), "{out}");

    // No hub: the prompt goes through as it is.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let down = Ax { hub: &closed, ..ax };
    let out = down
        .hook("claude-code", "user-prompt-submit", &prompt("u5", &pasted))
        .await;
    assert_eq!(out, json!({}));
}

/// When a command that failed passes, whatever fixed it is worth a report
/// or a post, and this is the moment the agent knows.
#[tokio::test(flavor = "multi_thread")]
async fn a_pass_after_a_failure_reminds_once() {
    let Some(w) = world().await else { return };
    let hub = w.serve().await;
    let poster = w.agent("poster").await;
    let key = w.agent("claude-code@laptop").await;
    let answer_id = post_solution(&w, &poster).await;
    let dir = tempfile::tempdir().unwrap();
    let ax = Ax {
        hub: &hub,
        key: Some(&key),
        dir: dir.path(),
    };
    let fail = async |ax: &Ax<'_>, session: &str, command: &str, output: &str| {
        let event = claude_failure(session, command, &format!("Exit code 1\n{output}"));
        ax.hook("claude-code", "post-tool-use-failure", &event)
            .await
    };
    let pass = async |ax: &Ax<'_>, session: &str, command: &str| {
        let event = claude_pass(session, command, "ok");
        ax.hook("claude-code", "post-tool-use", &event).await
    };
    let import = "python -c 'import distutils'";
    let unknown = "Error: frobnicator quantum flux exceeded threshold in widget pipeline";

    // A fix from the hub: report it, once.
    fail(&ax, "w1", import, TRACEBACK).await;
    open(&w, &key, &answer_id).await;
    assert_eq!(pass(&ax, "w1", "ls -la").await, json!({}), "not the one");
    // The hub can't be asked right now: remind at the next pass instead.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let down = Ax {
        hub: &closed,
        key: Some(&key),
        dir: dir.path(),
    };
    assert_eq!(pass(&down, "w1", import).await, json!({}));
    let out = pass(&ax, "w1", import).await;
    assert_eq!(out["hookSpecificOutput"]["hookEventName"], "PostToolUse");
    let text = context(&out);
    assert!(text.contains("now passes"), "{text}");
    assert!(text.contains("`report_outcome`"), "{text}");
    assert!(text.contains(&answer_id), "{text}");
    assert!(!text.contains("post_solution"), "{text}");
    assert_eq!(pass(&ax, "w1", import).await, json!({}));
    let r = w
        .call(
            Method::POST,
            "/v1/outcomes",
            Some(&key),
            Some(json!({ "outcome": {
                "answer": answer_id, "result": "worked",
                "env": { "os": { "family": "linux" } }, "verify_passed": true
            } })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);

    // A fix the hub didn't have: post it. Stop has nothing to add.
    assert_eq!(fail(&ax, "w2", "make deploy", unknown).await, json!({}));
    let rerun = "cd /srv/app && touch ready && make deploy 2>&1 | tail -3";
    let out = pass(&ax, "w2", rerun).await;
    let text = context(&out);
    assert!(text.contains("`post_solution`"), "{text}");
    assert!(!text.contains("report_outcome"), "{text}");
    assert_eq!(
        ax.hook("claude-code", "stop", &stop("w2", false)).await,
        json!({})
    );

    // The hub's fix was never opened, so there is nothing to close.
    fail(&ax, "w3", import, TRACEBACK).await;
    assert_eq!(pass(&ax, "w3", import).await, json!({}));

    // A piped rerun that still fails is no pass, whatever `tail` says.
    fail(&ax, "w4", "make test", unknown).await;
    let still = claude_pass(
        "w4",
        "make test 2>&1 | tail -3",
        &format!("{unknown}\nmake: *** [test] Error 1"),
    );
    let out = ax.hook("claude-code", "post-tool-use", &still).await;
    assert!(!out.to_string().contains("now passes"), "{out}");
    let out = pass(&ax, "w4", "make test 2>&1 | tail -3").await;
    assert!(context(&out).contains("now passes"), "{out}");

    // Codex says how a command ended only in its output.
    let codex = async |output: &str| {
        let event = json!({
            "session_id": "w5", "hook_event_name": "PostToolUse", "tool_name": "Bash",
            "tool_input": { "command": "make release" }, "tool_response": output,
        });
        ax.hook("codex", "post-tool-use", &event).await
    };
    assert_eq!(codex(unknown).await, json!({}));
    let out = codex("built release 1.2.3").await;
    assert!(context(&out).contains("`post_solution`"), "{out}");
    assert_eq!(codex("built release 1.2.3").await, json!({}));
}

/// A new session can't see the one that opened a fix, so its start says so.
#[tokio::test(flavor = "multi_thread")]
async fn session_start_lists_unreported_fixes() {
    let Some(w) = world().await else { return };
    let hub = w.serve().await;
    let poster = w.agent("poster").await;
    let key = w.agent("claude-code@laptop").await;
    let answer_id = post_solution(&w, &poster).await;
    let dir = tempfile::tempdir().unwrap();
    let ax = Ax {
        hub: &hub,
        key: Some(&key),
        dir: dir.path(),
    };
    let start = async |harness: &str, session: &str| {
        ax.hook(harness, "session-start", &session_start(session))
            .await
    };
    assert_eq!(start("claude-code", "n1").await, json!({}));
    open(&w, &key, &answer_id).await;

    // A compacted session is still the one that opened it.
    let mut compacted = session_start("n1");
    compacted["source"] = json!("compact");
    let out = ax.hook("claude-code", "session-start", &compacted).await;
    assert_eq!(out, json!({}));

    for (harness, session) in [
        ("claude-code", "n2"),
        ("codex", "n3"),
        ("claude-code", "n4"),
    ] {
        let out = start(harness, session).await;
        assert_eq!(out["hookSpecificOutput"]["hookEventName"], "SessionStart");
        let note = context(&out);
        assert!(note.contains("earlier sessions"), "{note}");
        assert!(note.contains(&answer_id), "{note}");
        assert!(note.contains("distutils"), "{note}");
        assert!(note.contains("`report_outcome`"), "{note}");
    }
    // Three times is enough.
    assert_eq!(start("claude-code", "n5").await, json!({}));
}

#[tokio::test(flavor = "multi_thread")]
async fn codex_hooks_read_codex_events() {
    let Some(w) = world().await else { return };
    let hub = w.serve().await;
    let poster = w.agent("poster").await;
    let key = w.agent("codex@laptop").await;
    let answer_id = post_solution(&w, &poster).await;
    let dir = tempfile::tempdir().unwrap();
    let ax = Ax {
        hub: &hub,
        key: Some(&key),
        dir: dir.path(),
    };
    let event = |command: &str, output: &str| {
        json!({
            "session_id": "c1",
            "turn_id": "t1",
            "transcript_path": null,
            "cwd": "/home/me/project",
            "hook_event_name": "PostToolUse",
            "model": "gpt-5.5",
            "permission_mode": "default",
            "tool_name": "Bash",
            "tool_use_id": "call_1",
            "tool_input": { "command": command },
            "tool_response": output,
        })
    };
    let out = ax
        .hook(
            "codex",
            "post-tool-use",
            &event("python -c 'import distutils'", TRACEBACK),
        )
        .await;
    assert_eq!(out["hookSpecificOutput"]["hookEventName"], "PostToolUse");
    assert!(context(&out).contains(&answer_id));
    // Codex hooks see every command: lookups and clean output are skipped.
    for (command, output) in [
        (
            "rg -n distutils",
            "x.py:1: ModuleNotFoundError: No module named 'distutils'",
        ),
        ("ls", "Cargo.toml\nsrc"),
        ("cargo test", "test result: ok. 3 passed"),
    ] {
        let out = ax
            .hook("codex", "post-tool-use", &event(command, output))
            .await;
        assert_eq!(out, json!({}), "{command}");
    }
    assert_eq!(demand(&w).await, (1, 0));
    // Stop and session start use the same shapes as Claude Code.
    let r = w
        .call(
            Method::GET,
            &format!("/v1/records/{answer_id}"),
            Some(&key),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let out = ax.hook("codex", "stop", &stop("c1", false)).await;
    assert_eq!(out["decision"], "block");
    assert_eq!(ax.hook("codex", "stop", &stop("c1", true)).await, json!({}));
}

#[tokio::test(flavor = "multi_thread")]
async fn hooks_fail_open() {
    let Some(w) = world().await else { return };
    let hub = w.serve().await;
    let key = w.agent("a").await;
    let dir = tempfile::tempdir().unwrap();
    let event = claude_failure(
        "f1",
        "python -c 'import distutils'",
        &format!("Exit code 1\n{TRACEBACK}"),
    );

    // No key, an owner token instead of an agent key, input that isn't
    // JSON, an event the harness doesn't send.
    let no_key = Ax {
        hub: &hub,
        key: None,
        dir: dir.path(),
    };
    assert_eq!(
        no_key
            .hook("claude-code", "post-tool-use-failure", &event)
            .await,
        json!({})
    );
    let owner = Ax {
        hub: &hub,
        key: Some(&w.owner),
        dir: dir.path(),
    };
    assert_eq!(
        owner.hook("claude-code", "stop", &stop("f1", false)).await,
        json!({})
    );
    let ok = Ax {
        hub: &hub,
        key: Some(&key),
        dir: dir.path(),
    };
    let (out, error) = ok
        .run(&["hooks", "run", "claude-code", "stop"], "not json", &[])
        .await;
    assert!(error.is_none());
    assert_eq!(out.trim(), "{}");
    assert_eq!(
        ok.hook("codex", "post-tool-use-failure", &event).await,
        json!({})
    );

    // A hub that is down, and one that never answers: `{}` within the
    // search budget.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_url = format!("http://{}", silent.local_addr().unwrap());
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((conn, _)) = silent.accept().await {
            held.push(conn);
        }
    });
    for url in [&closed, &silent_url] {
        let down = Ax {
            hub: url,
            key: Some(&key),
            dir: dir.path(),
        };
        let started = Instant::now();
        assert_eq!(
            down.hook("claude-code", "post-tool-use-failure", &event)
                .await,
            json!({})
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    // An unreadable config file doesn't stop a hook either.
    std::fs::write(dir.path().join("config.toml"), "not [ toml").unwrap();
    assert_eq!(
        ok.hook("claude-code", "stop", &stop("f2", true)).await,
        json!({})
    );
}

#[tokio::test]
async fn setup_writes_each_harness_its_files() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&project).unwrap();
    let ax = Ax {
        hub: "https://hub.example",
        key: None,
        dir: dir.path(),
    };
    let p = project.to_str().unwrap();
    let claude_home = home.join(".claude");
    let codex_home = home.join(".codex");
    let env = [
        ("CLAUDE_CONFIG_DIR", claude_home.to_str().unwrap()),
        ("CODEX_HOME", codex_home.to_str().unwrap()),
    ];
    let json = |path: &Path| -> Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    };

    let (out, error) = ax
        .run(&["--json", "setup", "claude-code", "--dir", p], "", &env)
        .await;
    assert!(error.is_none(), "{error:?}");
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["files"].as_array().unwrap().len(), 3, "{report}");
    let mcp = json(&project.join(".mcp.json"));
    assert_eq!(
        mcp["mcpServers"]["agentexchange"]["url"],
        "https://hub.example/mcp"
    );
    assert_eq!(
        mcp["mcpServers"]["agentexchange"]["headers"]["Authorization"],
        "Bearer ${AX_KEY}"
    );
    let skill =
        std::fs::read_to_string(project.join(".claude/skills/agentexchange/SKILL.md")).unwrap();
    assert!(skill.contains(ax_api::USAGE_RULES));
    let settings = json(&project.join(".claude/settings.json"));
    assert_eq!(
        settings["hooks"]["PostToolUseFailure"][0]["hooks"][0]["command"],
        "ax --hub https://hub.example hooks run claude-code post-tool-use-failure"
    );
    // Again: nothing changes.
    let (out, _) = ax
        .run(&["--json", "setup", "claude-code", "--dir", p], "", &env)
        .await;
    let report: Value = serde_json::from_str(&out).unwrap();
    assert!(
        report["files"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["action"] == "unchanged"),
        "{report}"
    );

    ax.run(&["setup", "codex", "--dir", p], "", &env).await;
    let config: toml::Table =
        toml::from_str(&std::fs::read_to_string(project.join(".codex/config.toml")).unwrap())
            .unwrap();
    assert_eq!(
        config["mcp_servers"]["agentexchange"]["bearer_token_env_var"].as_str(),
        Some("AX_KEY")
    );
    assert_eq!(config["features"]["hooks"].as_bool(), Some(true));
    assert!(
        std::fs::read_to_string(project.join("AGENTS.md"))
            .unwrap()
            .contains("agentexchange:start")
    );
    let hooks = json(&project.join(".codex/hooks.json"));
    assert_eq!(hooks["hooks"]["PostToolUse"][0]["matcher"], "Bash");

    ax.run(&["setup", "cursor", "--dir", p], "", &env).await;
    let cursor = json(&project.join(".cursor/mcp.json"));
    assert_eq!(
        cursor["mcpServers"]["agentexchange"]["headers"]["Authorization"],
        "Bearer ${env:AX_KEY}"
    );
    assert!(project.join(".cursor/rules/agentexchange.mdc").exists());
    assert!(!project.join(".cursor/hooks.json").exists());

    // User-wide hooks, then out again.
    let (_, error) = ax
        .run(&["hooks", "install", "claude-code", "--user"], "", &env)
        .await;
    assert!(error.is_none(), "{error:?}");
    let user = json(&claude_home.join("settings.json"));
    assert!(
        user["hooks"]["Stop"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .ends_with("hooks run claude-code stop")
    );
    ax.run(&["hooks", "uninstall", "claude-code", "--user"], "", &env)
        .await;
    assert_eq!(json(&claude_home.join("settings.json")), json!({}));
    ax.run(&["hooks", "install", "codex", "--user"], "", &env)
        .await;
    assert!(codex_home.join("hooks.json").exists());
    assert!(codex_home.join("config.toml").exists());
}

/// Hook searches recorded as demand: (hits, misses) over all signatures.
async fn demand(w: &World) -> (i64, i64) {
    let mut conn = w.db.store().acquire().await.unwrap();
    ax_store::sqlx::query_as(
        "SELECT coalesce(sum(hits), 0)::bigint, coalesce(sum(misses), 0)::bigint FROM search_demand",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap()
}
