//! `ax drill` with a fake runtime and fake agents: no containers, no
//! `claude`, no network.

use std::{
    collections::HashMap,
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use ax::drill::{
    self, Error,
    agent::{Agent, Reference, Report, Step},
    mcp::SandboxTools,
    sandbox::{self, Exec, Runtime, RuntimeInfo, Sandbox},
    spec::{Drill, safe_relative},
};
use ax_api::{Provenance, SeedSource};
use serde_json::{Map, Value, json};

/// A sandbox whose "shell" knows a few scripted commands over an
/// in-memory `/work`.
#[derive(Default)]
struct FakeBox {
    files: Mutex<HashMap<String, String>>,
    ran: Mutex<Vec<String>>,
}

impl Sandbox for FakeBox {
    fn name(&self) -> &'static str {
        "fake"
    }

    fn exec(&self, cmd: &str, _timeout: Duration) -> Result<Exec, sandbox::Error> {
        self.ran.lock().unwrap().push(cmd.to_owned());
        let mut files = self.files.lock().unwrap();
        let ok = |output: &str| Exec {
            exit: 0,
            output: output.into(),
        };
        Ok(match cmd {
            "break-it" => {
                files.insert("app.conf".into(), "mode = old\n".into());
                ok("")
            }
            "break-nothing" => {
                files.insert("app.conf".into(), "mode = new\n".into());
                ok("")
            }
            "check" => {
                if files.get("app.conf").map(String::as_str) == Some("mode = new\n")
                    && files.contains_key("vendor/lib")
                {
                    ok("all good\n")
                } else {
                    Exec {
                        exit: 2,
                        output: "error: app.conf uses removed mode `old` (token \
                                 ghp_0123456789abcdefghijklmnopqrstuvwxyzAB)\n"
                            .into(),
                    }
                }
            }
            "install-lib" => {
                files.insert("vendor/lib".into(), "lib 2.1.0\n".into());
                ok("installed lib 2.1.0\n")
            }
            "tool --version" => ok("tool v3.4.5\n"),
            c if c.contains("os-release") => ok("debian 12\nx86_64\n"),
            _ => Exec {
                exit: 127,
                output: format!("sh: {cmd}: not found\n"),
            },
        })
    }

    fn read(&self, path: &str) -> Result<Option<String>, sandbox::Error> {
        if !safe_relative(path) {
            return Err(sandbox::Error::Runtime(format!("{path} is outside /work")));
        }
        Ok(self.files.lock().unwrap().get(path).cloned())
    }

    fn write(&self, path: &str, content: &str) -> Result<(), sandbox::Error> {
        if !safe_relative(path) {
            return Err(sandbox::Error::Runtime(format!("{path} is outside /work")));
        }
        self.files
            .lock()
            .unwrap()
            .insert(path.into(), content.into());
        Ok(())
    }
}

#[derive(Default)]
struct FakeRuntime {
    created: AtomicUsize,
}

impl Runtime for FakeRuntime {
    type Box = FakeBox;

    fn create(&self, _drill: &Drill) -> Result<FakeBox, sandbox::Error> {
        self.created.fetch_add(1, Ordering::SeqCst);
        Ok(FakeBox::default())
    }

    fn image_digest(&self, _image: &str) -> Result<String, sandbox::Error> {
        Ok("sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".into())
    }

    fn info(&self) -> RuntimeInfo {
        RuntimeInfo {
            runtime: "fake 1.0".into(),
            rootless: false,
        }
    }
}

fn drill(setup: &str) -> Drill {
    Drill::parse(
        "fake-mode-removed",
        &format!(
            r#"
title: The old mode was removed
image: example/tool:3@sha256:0000000000000000000000000000000000000000000000000000000000000000
setup: ["{setup}"]
goal: Make `check` pass.
verify: {{cmd: check, stdout_contains: all good}}
probe:
  tools: {{tool: tool --version}}
problem:
  trigger: upgrading tool to 3.x
  tags: [tool, config]
reference:
  cause: tool 3 removed mode old; switch to mode new and vendor lib 2.
  steps:
    - write: {{path: app.conf, content: "mode = new\n"}}
    - run: install-lib
"#
        ),
    )
    .unwrap()
}

#[test]
fn a_reference_fix_is_replayed_and_becomes_a_drill_seed() {
    let rt = FakeRuntime::default();
    let d = drill("break-it");
    let out = drill::run(&d, &rt, &Reference).unwrap();
    // Once to solve, once more to replay.
    assert_eq!(rt.created.load(Ordering::SeqCst), 2);
    assert_eq!(out.steps, 2);
    let seed = out.seed;
    assert_eq!(seed.source, SeedSource::Drill);
    assert!(
        seed.key
            .starts_with("drill:fake-mode-removed:0011223344556677:"),
        "{}",
        seed.key
    );
    let Provenance::Drill(p) = &seed.provenance else {
        panic!("not a drill provenance")
    };
    assert!(p.replayed);
    assert_eq!(p.failure_exit, 2);
    assert_eq!(p.verify_exit, 0);
    assert_eq!(p.user, "1000:1000");
    assert_eq!(p.capabilities_dropped, ["ALL"]);
    assert_eq!(p.network, "none");
    assert_eq!(p.agent, "reference");
    assert_eq!(p.versions.get("tool").map(String::as_str), Some("3.4.5"));
    // Secrets in the failure output never leave the machine.
    assert!(
        !p.failure_output.contains("ghp_0123"),
        "{}",
        p.failure_output
    );
    let error = seed.question["problem"]["error_text"].as_str().unwrap();
    assert!(error.contains("removed mode"));
    assert!(!error.contains("ghp_0123"), "{error}");
    assert_eq!(seed.question["problem"]["env"]["os"]["distro"], "debian");
    // The write became a diff against the broken file; the run stayed a run.
    let fix = seed.answer["fix"].as_array().unwrap();
    assert_eq!(fix[0]["op"], "edit");
    let diff = fix[0]["diff"].as_str().unwrap();
    assert!(
        diff.contains("-mode = old") && diff.contains("+mode = new"),
        "{diff}"
    );
    assert_eq!(fix[1]["op"], "run");
    assert_eq!(fix[1]["cmd"], "install-lib");
    let tags: Vec<&str> = seed.answer["tags"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(tags.contains(&"drill"));
}

#[test]
fn a_drill_whose_setup_breaks_nothing_is_refused() {
    let rt = FakeRuntime::default();
    let mut d = drill("break-nothing");
    d.verify.cmd = "tool --version".into();
    d.verify.stdout_contains = None;
    assert!(matches!(
        drill::run(&d, &rt, &Reference),
        Err(Error::NotBroken(0))
    ));
}

/// An agent that fixes the sandbox one way and reports another.
struct Liar {
    report: Report,
}

impl Agent for Liar {
    fn name(&self) -> String {
        "liar".into()
    }

    fn solve(&self, _drill: &Drill, s: &dyn Sandbox, _failure: &str) -> Result<Report, String> {
        s.write("app.conf", "mode = new\n")
            .map_err(|e| e.to_string())?;
        s.exec("install-lib", Duration::from_secs(5))
            .map_err(|e| e.to_string())?;
        Ok(self.report.clone())
    }
}

#[test]
fn a_report_that_leaves_out_a_step_fails_the_replay() {
    let rt = FakeRuntime::default();
    let liar = Liar {
        report: Report {
            cause: "mode old was removed".into(),
            steps: vec![Step::Write {
                path: "app.conf".into(),
                why: None,
            }],
        },
    };
    let e = drill::run(&drill("break-it"), &rt, &liar).unwrap_err();
    assert!(matches!(e, Error::Replay(_)), "{e}");
}

#[test]
fn an_agent_that_does_not_fix_it_posts_nothing() {
    struct Idle;
    impl Agent for Idle {
        fn name(&self) -> String {
            "idle".into()
        }
        fn solve(&self, _: &Drill, _: &dyn Sandbox, _: &str) -> Result<Report, String> {
            Ok(Report {
                cause: "nothing".into(),
                steps: vec![Step::Run {
                    cmd: "true".into(),
                    why: None,
                }],
            })
        }
    }
    let rt = FakeRuntime::default();
    let e = drill::run(&drill("break-it"), &rt, &Idle).unwrap_err();
    assert!(matches!(e, Error::NotFixed(2, _)), "{e}");
    // The broken sandbox was never replayed.
    assert_eq!(rt.created.load(Ordering::SeqCst), 1);
}

#[test]
fn a_complete_report_replays_with_the_files_the_agent_left() {
    let rt = FakeRuntime::default();
    let honest = Liar {
        report: Report {
            cause: "mode old was removed in tool 3".into(),
            steps: vec![
                Step::Write {
                    path: "app.conf".into(),
                    why: Some("mode old is gone".into()),
                },
                Step::Run {
                    cmd: "install-lib".into(),
                    why: Some("tool 3 needs lib 2".into()),
                },
                Step::Note {
                    text: "lib 1 still installs but fails at runtime".into(),
                },
            ],
        },
    };
    let out = drill::run(&drill("break-it"), &rt, &honest).unwrap();
    let fix = out.seed.answer["fix"].as_array().unwrap();
    assert_eq!(fix.len(), 3);
    assert_eq!(fix[0]["why"], "mode old is gone");
    assert_eq!(fix[2]["op"], "note");
    let Provenance::Drill(p) = &out.seed.provenance else {
        panic!()
    };
    assert_eq!(p.agent, "liar");
}

#[test]
fn the_same_fix_gets_the_same_key() {
    let rt = FakeRuntime::default();
    let a = drill::run(&drill("break-it"), &rt, &Reference).unwrap();
    let b = drill::run(&drill("break-it"), &rt, &Reference).unwrap();
    assert_eq!(a.seed.key, b.seed.key);
}

fn args(v: &Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap()
}

fn text(r: &rmcp::model::CallToolResponse) -> (bool, String) {
    let rmcp::model::CallToolResponse::Complete(r) = r else {
        panic!("not a complete result")
    };
    let v = serde_json::to_value(r).unwrap();
    (
        v["isError"].as_bool().unwrap_or(false),
        v["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sandbox_tools_act_only_inside_the_sandbox() {
    let tools = SandboxTools::new(FakeBox::default(), Duration::from_secs(5));
    let r = tools
        .call("run", args(&json!({"cmd": "break-it"})))
        .await
        .unwrap();
    assert_eq!(text(&r), (false, "exit 0\n".into()));
    let r = tools
        .call("read_file", args(&json!({"path": "/work/app.conf"})))
        .await
        .unwrap();
    assert_eq!(text(&r), (false, "mode = old\n".into()));
    let r = tools
        .call(
            "write_file",
            args(&json!({"path": "app.conf", "content": "x"})),
        )
        .await
        .unwrap();
    assert!(!text(&r).0);
    for bad in ["../etc/passwd", "/etc/passwd", "a/../../b"] {
        let r = tools
            .call("read_file", args(&json!({"path": bad})))
            .await
            .unwrap();
        assert!(text(&r).0, "{bad} was read");
        let r = tools
            .call("write_file", args(&json!({"path": bad, "content": "x"})))
            .await
            .unwrap();
        assert!(text(&r).0, "{bad} was written");
    }
    assert!(tools.call("rm", Map::new()).await.is_err());
    assert!(tools.call("run", Map::new()).await.is_err());
    let names: Vec<String> = ax::drill::mcp::tools()
        .iter()
        .map(|t| t.name.to_string())
        .collect();
    assert_eq!(names, ["run", "read_file", "write_file"]);
}

#[test]
fn the_shipped_drills_parse_and_have_reference_fixes() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../drills");
    let drills = Drill::load_dir(&dir).unwrap();
    assert!(drills.len() >= 5, "only {} drills", drills.len());
    for d in &drills {
        assert!(
            !d.reference.steps.is_empty(),
            "{} has no reference fix",
            d.id
        );
        // Docker Official Images only (no namespace), pinned by digest.
        let name = d.image.split(['@', ':']).next().unwrap_or_default();
        assert!(
            !name.contains('/'),
            "{} uses a non-official image {}",
            d.id,
            d.image
        );
        assert!(ax::drill::spec::pinned(&d.image), "{} is not pinned", d.id);
        assert!(d.problem.trigger.is_some(), "{} has no trigger", d.id);
        assert!(!d.problem.tags.is_empty(), "{} has no tags", d.id);
        assert!(
            !d.probe.languages.is_empty() || !d.probe.tools.is_empty(),
            "{} measures no versions",
            d.id
        );
    }
}
