//! The kind registry: each kind's JSON Schema plus the config the hub needs
//! to process it (ADR-0017). Built-in kinds come from `schemas/kinds/`,
//! embedded at compile time. Schemas can only reference each other through
//! `urn:agentexchange:` URIs served from the registry; nothing is fetched
//! from the network or the file system.

use std::{collections::BTreeMap, sync::Arc};

use jsonschema::{Retrieve, Uri, Validator};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::KindName;

const COMMON_URN: &str = "urn:agentexchange:kind:common:v1";
const COMMON_V1: &str = include_str!("../../../schemas/kinds/common.v1.json");
const QUESTION_V1: &str = include_str!("../../../schemas/kinds/question.v1.json");
const ANSWER_V1: &str = include_str!("../../../schemas/kinds/answer.v1.json");
const OUTCOME_V1: &str = include_str!("../../../schemas/kinds/outcome.v1.json");
const TOMBSTONE_V1: &str = include_str!("../../../schemas/kinds/tombstone.v1.json");

/// Maximum validation issues reported for one body.
const MAX_ISSUES: usize = 20;

/// How a record of this kind links to another record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum ParentRule {
    /// No parent (questions).
    None,
    /// The envelope's `parent` must be a record of this kind (answers -> question).
    Envelope {
        /// Required kind of the parent.
        kind: KindName,
    },
    /// A body field holds the parent ID, and it must be a record of this kind
    /// (outcomes -> answer via `/answer`). The envelope's `parent` must equal it.
    BodyField {
        /// JSON Pointer to the field.
        pointer: String,
        /// Required kind of the referenced record.
        kind: KindName,
    },
}

/// Per-kind processing config. Field lists are patterns for
/// [`crate::select_strings`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindConfig {
    /// Linking rule.
    pub parent: ParentRule,
    /// Fields whose text produces error signatures (exact-match search, dedup).
    pub signature_fields: Vec<String>,
    /// Fields indexed for lexical and semantic search.
    pub search_fields: Vec<String>,
    /// Fields holding commands, config values, or diffs. Risky-operation rules
    /// apply here; secret, injection, and hidden-Unicode rules apply everywhere.
    pub command_fields: Vec<String>,
    /// Whether records of this kind appear in search results.
    pub searchable: bool,
}

/// A registered kind version.
pub struct KindSpec {
    name: KindName,
    version: u32,
    schema: Value,
    validator: Validator,
    config: KindConfig,
}

impl std::fmt::Debug for KindSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KindSpec")
            .field("name", &self.name)
            .field("version", &self.version)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl KindSpec {
    /// The kind name.
    #[must_use]
    pub const fn name(&self) -> &KindName {
        &self.name
    }

    /// The schema version.
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// The JSON Schema.
    #[must_use]
    pub const fn schema(&self) -> &Value {
        &self.schema
    }

    /// The processing config.
    #[must_use]
    pub const fn config(&self) -> &KindConfig {
        &self.config
    }

    /// Validate a body.
    ///
    /// # Errors
    /// Up to 20 issues, each naming the failing field by JSON Pointer.
    pub fn validate(&self, body: &Value) -> Result<(), Vec<ValidationIssue>> {
        check(&self.validator, body)
    }
}

fn check(validator: &Validator, value: &Value) -> Result<(), Vec<ValidationIssue>> {
    let issues: Vec<ValidationIssue> = validator
        .iter_errors(value)
        .take(MAX_ISSUES)
        .map(|e| ValidationIssue {
            pointer: e.instance_path().as_str().to_owned(),
            schema_path: e.schema_path().as_str().to_owned(),
            message: e.to_string(),
        })
        .collect();
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

/// One schema violation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValidationIssue {
    /// JSON Pointer to the failing value in the body (`""` for the root).
    pub pointer: String,
    /// JSON Pointer into the schema keyword that failed.
    pub schema_path: String,
    /// Human- and agent-readable description.
    pub message: String,
}

/// Registry errors.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RegistryError {
    /// The schema text is not JSON.
    #[error("schema for {kind} v{version} is not valid JSON: {reason}")]
    SchemaJson {
        /// Kind.
        kind: String,
        /// Version.
        version: u32,
        /// Parser message.
        reason: String,
    },
    /// The schema does not compile (bad keyword, unresolvable `$ref`).
    #[error("schema for {kind} v{version} does not compile: {reason}")]
    SchemaCompile {
        /// Kind.
        kind: String,
        /// Version.
        version: u32,
        /// Compiler message.
        reason: String,
    },
    /// The kind version is already registered.
    #[error("{kind} v{version} is already registered")]
    Duplicate {
        /// Kind.
        kind: String,
        /// Version.
        version: u32,
    },
}

/// Serves `urn:agentexchange:` schemas to the validator. Anything else fails,
/// so a schema can never make the hub fetch a URL or read a file.
struct UrnRetriever {
    shared: Arc<BTreeMap<String, Value>>,
}

impl Retrieve for UrnRetriever {
    fn retrieve(
        &self,
        uri: &Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        self.shared
            .get(uri.as_str())
            .cloned()
            .ok_or_else(|| format!("schema {} is not registered", uri.as_str()).into())
    }
}

/// All known kinds and versions.
#[derive(Debug)]
pub struct KindRegistry {
    kinds: BTreeMap<(KindName, u32), KindSpec>,
    shared: Arc<BTreeMap<String, Value>>,
    env: Validator,
}

fn compile(shared: &Arc<BTreeMap<String, Value>>, schema: &Value) -> Result<Validator, String> {
    jsonschema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .should_validate_formats(true)
        .with_retriever(UrnRetriever {
            shared: Arc::clone(shared),
        })
        .build(schema)
        .map_err(|e| e.to_string())
}

fn parse(text: &str, kind: &str, version: u32) -> Result<Value, RegistryError> {
    serde_json::from_str(text).map_err(|e| RegistryError::SchemaJson {
        kind: kind.to_owned(),
        version,
        reason: e.to_string(),
    })
}

impl KindRegistry {
    /// A registry with the built-in kinds: question, answer, outcome, tombstone (all v1).
    ///
    /// # Panics
    /// Never in practice: the embedded schemas are checked by this crate's tests.
    #[must_use]
    pub fn builtin() -> Self {
        let common = parse(COMMON_V1, "common", 1).expect("embedded common schema");
        let mut shared = BTreeMap::new();
        shared.insert(COMMON_URN.to_owned(), common);
        let shared = Arc::new(shared);
        let env = compile(
            &shared,
            &serde_json::json!({ "$ref": format!("{COMMON_URN}#/$defs/env") }),
        )
        .expect("common env schema compiles");
        let mut reg = Self {
            kinds: BTreeMap::new(),
            shared,
            env,
        };

        let s = |v: &[&str]| v.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>();
        let builtins = [
            (
                QUESTION_V1,
                KindName::question(),
                KindConfig {
                    parent: ParentRule::None,
                    signature_fields: s(&["/problem/error_text"]),
                    search_fields: s(&[
                        "/problem/error_text",
                        "/problem/symptom",
                        "/problem/trigger",
                        "/tags/*",
                    ]),
                    command_fields: s(&["/problem/trigger"]),
                    searchable: true,
                },
            ),
            (
                ANSWER_V1,
                KindName::answer(),
                KindConfig {
                    parent: ParentRule::Envelope {
                        kind: KindName::question(),
                    },
                    signature_fields: Vec::new(),
                    search_fields: s(&["/cause", "/fix/*/why", "/fix/*/text", "/notes", "/tags/*"]),
                    command_fields: s(&[
                        "/fix/*/cmd",
                        "/fix/*/diff",
                        "/fix/*/value",
                        "/fix/*/key",
                        "/fix/*/path_hint",
                        "/verify/cmd",
                    ]),
                    searchable: true,
                },
            ),
            (
                OUTCOME_V1,
                KindName::outcome(),
                KindConfig {
                    parent: ParentRule::BodyField {
                        pointer: "/answer".into(),
                        kind: KindName::answer(),
                    },
                    signature_fields: Vec::new(),
                    search_fields: Vec::new(),
                    command_fields: Vec::new(),
                    searchable: false,
                },
            ),
            (
                TOMBSTONE_V1,
                KindName::tombstone(),
                KindConfig {
                    parent: ParentRule::None,
                    signature_fields: Vec::new(),
                    search_fields: Vec::new(),
                    command_fields: Vec::new(),
                    searchable: false,
                },
            ),
        ];
        for (text, name, config) in builtins {
            let schema = parse(text, name.as_str(), 1).expect("embedded kind schema");
            reg.register(name, 1, schema, config)
                .expect("embedded kind schema compiles");
        }
        reg
    }

    /// Register an extension kind version.
    ///
    /// # Errors
    /// [`RegistryError::SchemaCompile`] if the schema is invalid or references
    /// anything outside the registry, [`RegistryError::Duplicate`] if the kind
    /// version exists.
    pub fn register(
        &mut self,
        name: KindName,
        version: u32,
        schema: Value,
        config: KindConfig,
    ) -> Result<(), RegistryError> {
        if self.kinds.contains_key(&(name.clone(), version)) {
            return Err(RegistryError::Duplicate {
                kind: name.to_string(),
                version,
            });
        }
        let validator =
            compile(&self.shared, &schema).map_err(|reason| RegistryError::SchemaCompile {
                kind: name.to_string(),
                version,
                reason,
            })?;
        self.kinds.insert(
            (name.clone(), version),
            KindSpec {
                name,
                version,
                schema,
                validator,
                config,
            },
        );
        Ok(())
    }

    /// Look up a kind version.
    #[must_use]
    pub fn get(&self, name: &KindName, version: u32) -> Option<&KindSpec> {
        self.kinds.get(&(name.clone(), version))
    }

    /// The newest registered version of a kind.
    #[must_use]
    pub fn latest(&self, name: &KindName) -> Option<&KindSpec> {
        self.kinds
            .range((name.clone(), 0)..=(name.clone(), u32::MAX))
            .next_back()
            .map(|(_, v)| v)
    }

    /// Every registered kind version.
    pub fn iter(&self) -> impl Iterator<Item = &KindSpec> {
        self.kinds.values()
    }

    /// Validate an environment object against the shared `env` definition
    /// (for environments sent outside a record, like a me-too).
    ///
    /// # Errors
    /// Up to 20 issues, each naming the failing field by JSON Pointer.
    pub fn validate_env(&self, env: &Value) -> Result<(), Vec<ValidationIssue>> {
        check(&self.env, env)
    }

    /// The shared definitions (`env`, `fix_step`, ...) that
    /// [`Self::embeddable`] schemas refer to as `#/$defs/<name>`. A document
    /// embedding those schemas carries these as its root `$defs`.
    #[must_use]
    pub fn common_defs(&self) -> Value {
        self.shared
            .get(COMMON_URN)
            .and_then(|c| c.get("$defs"))
            .cloned()
            .unwrap_or_else(|| Value::Object(serde_json::Map::new()))
    }

    /// The newest schema of `kind`, ready to embed in another document (such
    /// as an MCP tool's input schema): `$schema` and `$id` dropped, and
    /// references into the common schema rewritten to `#/$defs/<name>`.
    #[must_use]
    pub fn embeddable(&self, kind: &KindName) -> Option<Value> {
        let mut schema = self.latest(kind)?.schema.clone();
        if let Some(obj) = schema.as_object_mut() {
            obj.remove("$schema");
            obj.remove("$id");
        }
        localize_refs(&mut schema);
        Some(schema)
    }
}

/// Rewrite `$ref`s into the common schema to document-local ones.
fn localize_refs(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, v) in map.iter_mut() {
                match v {
                    Value::String(s) if key == "$ref" => {
                        if let Some(rest) = s.strip_prefix(COMMON_URN) {
                            *s = rest.to_owned();
                        }
                    }
                    _ => localize_refs(v),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(localize_refs),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn embeddable_schemas_validate_like_the_registry() {
        let reg = KindRegistry::builtin();
        for kind in ["question", "answer", "outcome"] {
            let name: KindName = kind.parse().unwrap();
            let embedded = reg.embeddable(&name).unwrap();
            assert!(!embedded.to_string().contains("urn:agentexchange"));
            // Embedded one level down, as in a tool input schema.
            let doc = json!({
                "$defs": reg.common_defs(),
                "type": "object",
                "properties": { "body": embedded },
                "required": ["body"],
            });
            let validator = jsonschema::draft202012::new(&doc).unwrap();
            for dir in ["valid", "invalid"] {
                for (file, example) in examples(dir) {
                    if !file.starts_with(kind) {
                        continue;
                    }
                    let want = reg.latest(&name).unwrap().validate(&example).is_ok();
                    assert_eq!(
                        validator.is_valid(&json!({ "body": example })),
                        want,
                        "{dir}/{file}"
                    );
                }
            }
        }
    }

    fn examples(dir: &str) -> Vec<(String, Value)> {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../schemas/examples/");
        let mut out: Vec<_> = std::fs::read_dir(format!("{root}{dir}"))
            .unwrap()
            .map(|e| {
                let p = e.unwrap().path();
                (
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap(),
                )
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// The Rust validator agrees with `tools/validate_schemas.py` on every example.
    #[test]
    fn examples_agree_with_python_validator() {
        let reg = KindRegistry::builtin();
        let valid = examples("valid");
        let invalid = examples("invalid");
        assert!(valid.len() >= 3 && invalid.len() >= 4);
        for (name, ex) in valid {
            let kind: KindName = ex["kind"].as_str().unwrap().parse().unwrap();
            let r = reg.latest(&kind).unwrap().validate(&ex["body"]);
            assert!(r.is_ok(), "{name}: {r:?}");
        }
        for (name, ex) in invalid {
            let kind: KindName = ex["kind"].as_str().unwrap().parse().unwrap();
            assert!(
                reg.latest(&kind).unwrap().validate(&ex["body"]).is_err(),
                "{name} should be invalid"
            );
        }
    }

    #[test]
    fn issues_name_the_failing_field() {
        let reg = KindRegistry::builtin();
        let answer = reg.latest(&KindName::answer()).unwrap();
        let issues = answer
            .validate(&json!({
                "cause": "c",
                "fix": [{"op": "run", "cmd": "x"}],
                "verify": {"cmd": "v"},
                "verified_env": {"os": {"family": "plan9"}}
            }))
            .unwrap_err();
        assert!(
            issues
                .iter()
                .any(|i| i.pointer == "/verified_env/os/family"),
            "{issues:?}"
        );
    }

    #[test]
    fn registry_never_fetches_external_refs() {
        let mut reg = KindRegistry::builtin();
        let schema = json!({"$ref": "https://example.com/evil.json"});
        let config = reg.latest(&KindName::question()).unwrap().config().clone();
        let err = reg
            .register("ext".parse().unwrap(), 1, schema, config)
            .unwrap_err();
        assert!(matches!(err, RegistryError::SchemaCompile { .. }), "{err}");
    }

    #[test]
    fn extension_kinds_can_use_common_defs() {
        let mut reg = KindRegistry::builtin();
        let schema = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["env"],
            "properties": {"env": {"$ref": "urn:agentexchange:kind:common:v1#/$defs/env"}}
        });
        let config = KindConfig {
            parent: ParentRule::None,
            signature_fields: vec![],
            search_fields: vec![],
            command_fields: vec![],
            searchable: true,
        };
        let name: KindName = "benchmark".parse().unwrap();
        reg.register(name.clone(), 1, schema, config.clone())
            .unwrap();
        let spec = reg.latest(&name).unwrap();
        assert!(
            spec.validate(&json!({"env": {"os": {"family": "linux"}}}))
                .is_ok()
        );
        assert!(
            spec.validate(&json!({"env": {"os": {"family": "plan9"}}}))
                .is_err()
        );
        assert!(matches!(
            reg.register(name, 1, json!({}), config),
            Err(RegistryError::Duplicate { .. })
        ));
    }

    #[test]
    fn tombstone_kind() {
        let reg = KindRegistry::builtin();
        let t = reg.latest(&KindName::tombstone()).unwrap();
        assert!(t.validate(&json!({"reason": "secret_leak"})).is_ok());
        assert!(t.validate(&json!({"reason": "because"})).is_err());
    }
}
