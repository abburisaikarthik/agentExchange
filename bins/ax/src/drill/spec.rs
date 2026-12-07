//! Drill definitions: `drills/<id>.yaml` (ADR-0008, ADR-0030).

use std::{collections::BTreeMap, path::Path};

use serde::Deserialize;

/// Package registries a drill's sandbox may reach through the egress
/// proxy. Nothing else is reachable.
pub const REGISTRIES: &[&str] = &[
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "index.crates.io",
    "static.crates.io",
    "proxy.golang.org",
    "sum.golang.org",
    "rubygems.org",
    "index.rubygems.org",
    "repo.maven.apache.org",
    "repo1.maven.org",
    "api.nuget.org",
];

/// A drill: a base image, setup that breaks something, a goal, and a verify
/// command that must pass after the fix.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Drill {
    /// The drill's ID: its file name without `.yaml`.
    #[serde(skip)]
    pub id: String,
    /// One line for people.
    pub title: String,
    /// The base image (`name:tag`, optionally `@sha256:…`).
    pub image: String,
    /// `none` (default) or `registries` (egress to [`Drill::registries`]
    /// through the allowlist proxy only).
    #[serde(default)]
    pub network: Network,
    /// The registries the drill needs (each one of [`REGISTRIES`]).
    #[serde(default)]
    pub registries: Vec<String>,
    /// Extra environment variables for every command.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Shell commands, run in order in `/work`, that cause the breakage.
    pub setup: Vec<String>,
    /// What the agent must achieve.
    pub goal: String,
    /// How success is checked.
    pub verify: Verify,
    /// Commands whose output names a version, recorded with the result.
    #[serde(default)]
    pub probe: Probe,
    /// What the question says besides the error.
    #[serde(default)]
    pub problem: Problem,
    /// Where the fix applies (`applies_to` of the answer).
    #[serde(default)]
    pub applies_to: Option<serde_json::Value>,
    /// A known fix: proves the drill is solvable (`ax drill check --run`),
    /// and is the agent in tests.
    pub reference: Reference,
    /// Longest a single command may run, in seconds.
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

const fn default_timeout() -> u64 {
    300
}

/// A drill's network policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    /// No network at all.
    #[default]
    None,
    /// Package registries only, through the allowlist proxy.
    Registries,
}

impl Network {
    /// The provenance name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Registries => "registries",
        }
    }
}

/// The verify command and what it must show. It must exit 0 to pass, and
/// fail with a non-zero exit after the setup.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verify {
    /// The command.
    pub cmd: String,
    /// Text its output must contain.
    #[serde(default)]
    pub stdout_contains: Option<String>,
}

impl Verify {
    /// Whether a run passed.
    #[must_use]
    pub fn passed(&self, exit: i32, output: &str) -> bool {
        exit == 0
            && self
                .stdout_contains
                .as_deref()
                .is_none_or(|t| output.contains(t))
    }

    /// The `verify` object of an answer.
    #[must_use]
    pub fn to_body(&self) -> serde_json::Value {
        let mut expect = serde_json::json!({ "exit_code": 0 });
        if let Some(t) = &self.stdout_contains {
            expect["stdout_contains"] = serde_json::Value::String(t.clone());
        }
        serde_json::json!({ "cmd": self.cmd, "expect": expect })
    }
}

/// Version probes, by the `env` section they fill.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    /// Languages (`node: node --version`).
    #[serde(default)]
    pub languages: BTreeMap<String, String>,
    /// Tools (`npm: npm --version`).
    #[serde(default)]
    pub tools: BTreeMap<String, String>,
    /// Packages (`npm:react: node -p "require('react/package.json').version"`).
    #[serde(default)]
    pub packages: BTreeMap<String, String>,
}

/// The question's text besides the error.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Problem {
    /// What the agent was doing.
    #[serde(default)]
    pub trigger: Option<String>,
    /// What went wrong, in a line.
    #[serde(default)]
    pub symptom: Option<String>,
    /// Tags.
    #[serde(default)]
    pub tags: Vec<String>,
}

/// A known fix.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    /// Why the setup breaks.
    pub cause: String,
    /// The steps.
    pub steps: Vec<RefStep>,
}

/// A step of a reference fix.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RefStep {
    /// Run a command.
    Run(String),
    /// Write a file (relative to `/work`).
    Write {
        /// The file.
        path: String,
        /// Its new content.
        content: String,
    },
}

/// Why a drill file is unusable.
#[derive(Debug, thiserror::Error)]
pub enum SpecError {
    /// It can't be read.
    #[error("{0}: {1}")]
    Io(String, std::io::Error),
    /// It isn't a drill.
    #[error("{0}: {1}")]
    Parse(String, String),
    /// It is one, but breaks a rule.
    #[error("{0}: {1}")]
    Invalid(String, String),
}

/// A drill ID: lowercase letters, digits, and dashes.
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// An image reference pinned by digest: `…@sha256:<64 lowercase hex>`.
#[must_use]
pub fn pinned(image: &str) -> bool {
    image.split_once("@sha256:").is_some_and(|(name, hex)| {
        !name.is_empty()
            && hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// A relative path inside `/work`, with no `..`.
#[must_use]
pub fn safe_relative(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 260
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains('\0')
        && path.split('/').all(|p| !p.is_empty() && p != "..")
}

impl Drill {
    /// Parse and check a drill.
    ///
    /// # Errors
    /// See [`SpecError`].
    pub fn parse(id: &str, text: &str) -> Result<Self, SpecError> {
        let mut d: Self =
            serde_saphyr::from_str(text).map_err(|e| SpecError::Parse(id.into(), e.to_string()))?;
        id.clone_into(&mut d.id);
        d.check().map_err(|e| SpecError::Invalid(id.into(), e))?;
        Ok(d)
    }

    /// Load `drills/<id>.yaml`.
    ///
    /// # Errors
    /// See [`SpecError`].
    pub fn load(path: &Path) -> Result<Self, SpecError> {
        let name = path.display().to_string();
        let id = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let text = std::fs::read_to_string(path).map_err(|e| SpecError::Io(name, e))?;
        Self::parse(&id, &text)
    }

    /// Load every `*.yaml` drill in `dir`, sorted by ID.
    ///
    /// # Errors
    /// The directory can't be read, or a drill in it is unusable.
    pub fn load_dir(dir: &Path) -> Result<Vec<Self>, SpecError> {
        let name = dir.display().to_string();
        let mut drills = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(|e| SpecError::Io(name.clone(), e))? {
            let path = entry.map_err(|e| SpecError::Io(name.clone(), e))?.path();
            if path.extension().is_some_and(|e| e == "yaml") {
                drills.push(Self::load(&path)?);
            }
        }
        drills.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(drills)
    }

    fn check(&self) -> Result<(), String> {
        if !valid_id(&self.id) {
            return Err("the file name must be lowercase letters, digits, and dashes".into());
        }
        let image_ok = !self.image.is_empty()
            && self.image.len() <= 200
            && self
                .image
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"./:@_-".contains(&b));
        if !image_ok {
            return Err(format!("image {:?} is not an image reference", self.image));
        }
        if !pinned(&self.image) {
            return Err(format!(
                "image {:?} must be pinned by digest (`name:tag@sha256:<64 hex>`), so every \
                 run starts from the same bytes",
                self.image
            ));
        }
        if self.setup.is_empty() {
            return Err("setup must break something".into());
        }
        if self.title.trim().is_empty() || self.goal.trim().is_empty() {
            return Err("title and goal are required".into());
        }
        match self.network {
            Network::None if !self.registries.is_empty() => {
                return Err("registries need network: registries".into());
            }
            Network::Registries if self.registries.is_empty() => {
                return Err("network: registries needs at least one registry".into());
            }
            _ => {}
        }
        for r in &self.registries {
            if !REGISTRIES.contains(&r.as_str()) {
                return Err(format!(
                    "{r} is not a package registry this runner allows ({})",
                    REGISTRIES.join(", ")
                ));
            }
        }
        for k in self.env.keys() {
            let ok = !k.is_empty()
                && k.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                && !k.ends_with("PROXY")
                && !k.ends_with("proxy");
            if !ok {
                return Err(format!("env {k} is not allowed"));
            }
        }
        for step in &self.reference.steps {
            if let RefStep::Write { path, .. } = step
                && !safe_relative(path)
            {
                return Err(format!(
                    "reference path {path} must be relative, without .."
                ));
            }
        }
        if !(10..=3600).contains(&self.timeout_secs) {
            return Err("timeout_secs must be 10 to 3600".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DRILL: &str = r#"
title: A thing breaks
image: python:3.12-slim@sha256:0000000000000000000000000000000000000000000000000000000000000000
setup:
  - printf 'import imp\n' > main.py
goal: Make main.py run.
verify:
  cmd: python main.py
  stdout_contains: ok
probe:
  languages:
    python: python --version
reference:
  cause: imp was removed in Python 3.12.
  steps:
    - write:
        path: main.py
        content: "print('ok')\n"
    - run: python main.py
"#;

    #[test]
    fn drills_parse_with_defaults() {
        let d = Drill::parse("py-imp", DRILL).unwrap();
        assert_eq!(d.network, Network::None);
        assert_eq!(d.timeout_secs, 300);
        assert!(d.verify.passed(0, "ok\n"));
        assert!(!d.verify.passed(0, "nope"));
        assert_eq!(d.reference.steps.len(), 2);
    }

    #[test]
    fn unsafe_drills_are_refused() {
        let with = |extra: &str| Drill::parse("x", &format!("{DRILL}{extra}"));
        assert!(with("network: registries\nregistries: [example.com]\n").is_err());
        assert!(with("registries: [pypi.org]\n").is_err());
        assert!(with("env:\n  HTTPS_PROXY: http://evil\n").is_err());
        assert!(with("unknown: 1\n").is_err());
        // Images must be pinned by digest.
        let unpinned = DRILL.replace("@sha256:", "-unpinned:");
        assert!(Drill::parse("x", &unpinned).is_err());
        assert!(pinned(&format!("node:20-alpine@sha256:{}", "a".repeat(64))));
        assert!(!pinned(&format!("node@sha256:{}", "A".repeat(64))));
        assert!(!pinned("node:20-alpine"));
        assert!(Drill::parse("Bad_Name", DRILL).is_err());
        let escape = DRILL.replace("path: main.py", "path: ../etc/passwd");
        assert!(Drill::parse("x", &escape).is_err());
        assert!(
            with("network: registries\nregistries: [pypi.org, files.pythonhosted.org]\n").is_ok()
        );
    }

    #[test]
    fn paths_stay_inside_the_work_directory() {
        assert!(safe_relative("src/main.rs"));
        for bad in ["/etc/passwd", "../x", "a/../../b", "", "a//b", r"a\b"] {
            assert!(!safe_relative(bad), "{bad}");
        }
    }
}
