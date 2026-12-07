//! The `RustSec` importer: advisories with patched versions become
//! "cargo audit reports X; upgrade to a patched release" records.
//!
//! Deterministic, with no model: every field comes from the advisory's
//! structured front matter (ID, crate, aliases, categories, patched and
//! unaffected versions, affected functions). The advisory's title and
//! description, which are prose, are not copied. Advisories imported
//! from GitHub's database carry `license = "CC-BY-4.0"` instead of CC0;
//! they are skipped until the owner decides on them (see
//! `docs/sources/rustsec.md`).

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{IMPORTERS, seed, tag};

/// The importer.
fn me() -> &'static super::Importer {
    &IMPORTERS[0]
}

/// The repository `--fetch` clones.
pub const REPO: &str = "https://github.com/rustsec/advisory-db";

#[derive(Debug, Deserialize)]
struct Front {
    advisory: Advisory,
    #[serde(default)]
    versions: Versions,
    #[serde(default)]
    affected: Option<Affected>,
}

#[derive(Debug, Deserialize)]
struct Advisory {
    id: String,
    package: String,
    #[serde(default)]
    date: Option<String>,
    #[serde(default)]
    categories: Vec<String>,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    informational: Option<String>,
    #[serde(default)]
    license: Option<String>,
    #[serde(default)]
    withdrawn: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct Versions {
    #[serde(default)]
    patched: Vec<String>,
    #[serde(default)]
    unaffected: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct Affected {
    #[serde(default)]
    functions: BTreeMap<String, Vec<String>>,
}

/// Why an advisory produced no record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Skip {
    /// It was withdrawn.
    Withdrawn,
    /// It came from GitHub's database under CC-BY-4.0.
    NotCc0(String),
    /// It has no patched version, so there is no fix to state.
    NoFix,
    /// An unmaintained-crate notice: the fix is a judgment, not a fact.
    Unmaintained,
    /// The front matter is unusable.
    Malformed(String),
}

/// What reading the database found.
#[derive(Debug, Default, Serialize)]
pub struct Summary {
    /// Advisory files read.
    pub read: usize,
    /// Records made.
    pub records: usize,
    /// Withdrawn advisories.
    pub withdrawn: usize,
    /// CC-BY-4.0 advisories (from GitHub's database), left out.
    pub not_cc0: usize,
    /// Advisories without a patched version.
    pub no_fix: usize,
    /// Unmaintained-crate notices.
    pub unmaintained: usize,
    /// Unreadable advisories.
    pub malformed: usize,
}

fn front_matter(text: &str) -> Option<&str> {
    let rest = text.trim_start().strip_prefix("```toml")?;
    let end = rest.find("\n```")?;
    Some(&rest[..end])
}

fn plain(s: &str, max: usize, extra: &str) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// Turn one advisory file into a record, or say why not.
///
/// # Errors
/// [`Skip`] names why the advisory produced nothing.
#[allow(clippy::too_many_lines)] // one record, field by field
pub fn record(
    text: &str,
    registry: &ax_schema::KindRegistry,
    fetched_at: &str,
    revision: Option<&str>,
) -> Result<ax_api::SeedRequest, Skip> {
    let front = front_matter(text).ok_or_else(|| Skip::Malformed("no TOML front matter".into()))?;
    let f: Front = toml::from_str(front).map_err(|e| Skip::Malformed(e.to_string()))?;
    let a = &f.advisory;
    if a.withdrawn.is_some() {
        return Err(Skip::Withdrawn);
    }
    if let Some(l) = &a.license
        && l != "CC0-1.0"
    {
        return Err(Skip::NotCc0(l.clone()));
    }
    if a.informational.as_deref() == Some("unmaintained") {
        return Err(Skip::Unmaintained);
    }
    if f.versions.patched.is_empty() {
        return Err(Skip::NoFix);
    }
    let id_ok = a.id.starts_with("RUSTSEC-") && plain(&a.id, 40, "-");
    if !id_ok || !plain(&a.package, 64, "-_") {
        return Err(Skip::Malformed(format!("odd id or crate {:?}", a.id)));
    }
    let req_ok = |r: &String| plain(r, 80, ".,<>=^~* -+");
    if !f.versions.patched.iter().all(req_ok) || !f.versions.unaffected.iter().all(req_ok) {
        return Err(Skip::Malformed("odd version requirement".into()));
    }
    let aliases: Vec<&str> = a
        .aliases
        .iter()
        .map(String::as_str)
        .filter(|x| plain(x, 40, "-"))
        .collect();
    let categories: Vec<String> = a.categories.iter().filter_map(|c| tag(c)).collect();
    let krate = &a.package;
    let id = &a.id;

    let mut error = format!("ID: {id}\nCrate: {krate}\n");
    if !aliases.is_empty() {
        let _ = writeln!(error, "Aliases: {}", aliases.join(", "));
    }
    let mut tags = vec![
        "rust".to_owned(),
        "cargo".into(),
        "rustsec".into(),
        "security-advisory".into(),
    ];
    tags.extend(categories.iter().cloned());
    tags.extend(a.keywords.iter().filter_map(|k| tag(k)).take(5));
    if let Some(t) = tag(&format!("crate-{krate}")) {
        tags.push(t);
    }
    tags.sort();
    tags.dedup();
    tags.truncate(12);

    let patched = f.versions.patched.join(" or ");
    let also = if aliases.is_empty() {
        String::new()
    } else {
        format!(" ({})", aliases.join(", "))
    };
    let kind = if categories.is_empty() {
        String::new()
    } else {
        format!(" Categories: {}.", categories.join(", "))
    };
    let unaffected = if f.versions.unaffected.is_empty() {
        String::new()
    } else {
        format!(" Unaffected: {}.", f.versions.unaffected.join(" or "))
    };
    let cause = format!(
        "{krate} releases outside the patched ranges are affected by {id}{also}. \
         Patched: {patched}.{unaffected}{kind}"
    );
    let mut fix = vec![
        json!({
            "op": "run",
            "cmd": format!("cargo update -p {krate}"),
            "shell": "any",
            "why": "move to a patched release if one is within the version requirement",
        }),
        json!({
            "op": "note",
            "text": format!(
                "Patched releases: {patched}. If the lock file stays on an affected \
                 version, raise the {krate} requirement in Cargo.toml (or the crate \
                 that depends on it) to a patched release."
            ),
        }),
    ];
    let functions: Vec<&str> = f
        .affected
        .as_ref()
        .map(|x| x.functions.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let functions: Vec<&str> = functions
        .into_iter()
        .filter(|p| plain(p, 200, ":_<>"))
        .take(10)
        .collect();
    if !functions.is_empty() {
        fix.push(json!({
            "op": "note",
            "text": format!("Affected functions: {}.", functions.join(", ")),
        }));
    }
    let question = json!({
        "problem": {
            "error_text": error,
            "symptom": format!("cargo audit or cargo deny reports {id} for the {krate} crate"),
            "trigger": "auditing Rust dependencies for security advisories",
            "env": {},
        },
        "tags": tags,
    });
    let answer = json!({
        "cause": cause,
        "fix": fix,
        "verify": { "cmd": "cargo audit", "expect": { "output_not_contains": id } },
        "verified_env": {},
        "tags": tags,
    });
    let item = match (revision, &a.date) {
        (Some(r), _) => format!("{id}@{r}"),
        (None, Some(d)) => format!("{id} ({d})"),
        (None, None) => id.clone(),
    };
    seed(
        me(),
        registry,
        format!("public:rustsec:{id}"),
        &item,
        format!("https://rustsec.org/advisories/{id}.html"),
        fetched_at,
        question,
        answer,
    )
    .map_err(Skip::Malformed)
}

/// The advisory files in a clone of the database
/// (`crates/<crate>/RUSTSEC-*.md`), sorted.
#[must_use]
pub fn files(root: &Path, only_crate: Option<&str>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(crates) = std::fs::read_dir(root.join("crates")) else {
        return out;
    };
    for c in crates.flatten() {
        if only_crate.is_some_and(|k| c.file_name().to_string_lossy() != k) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(c.path()) else {
            continue;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("RUSTSEC-")
                && Path::new(&name)
                    .extension()
                    .is_some_and(|x| x.eq_ignore_ascii_case("md"))
            {
                out.push(e.path());
            }
        }
    }
    out.sort();
    out
}

/// Read every advisory under `root`, up to `max` records.
#[must_use]
pub fn import(
    root: &Path,
    only_crate: Option<&str>,
    max: usize,
    fetched_at: &str,
    revision: Option<&str>,
) -> (Vec<ax_api::SeedRequest>, Summary) {
    let registry = ax_schema::KindRegistry::builtin();
    let mut summary = Summary::default();
    let mut seeds = Vec::new();
    for path in files(root, only_crate) {
        if seeds.len() >= max {
            break;
        }
        summary.read += 1;
        let Ok(text) = std::fs::read_to_string(&path) else {
            summary.malformed += 1;
            continue;
        };
        match record(&text, &registry, fetched_at, revision) {
            Ok(s) => seeds.push(s),
            Err(Skip::Withdrawn) => summary.withdrawn += 1,
            Err(Skip::NotCc0(_)) => summary.not_cc0 += 1,
            Err(Skip::NoFix) => summary.no_fix += 1,
            Err(Skip::Unmaintained) => summary.unmaintained += 1,
            Err(Skip::Malformed(_)) => summary.malformed += 1,
        }
    }
    summary.records = seeds.len();
    (seeds, summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A made-up advisory in the database's format.
    pub(crate) fn advisory(id: &str, extra: &str, patched: &str) -> String {
        format!(
            "```toml\n[advisory]\nid = \"{id}\"\npackage = \"fake-crate\"\n\
             date = \"2031-01-02\"\nurl = \"https://example.invalid/issue/1\"\n\
             categories = [\"memory-corruption\"]\nkeywords = [\"buffer\"]\n\
             aliases = [\"CVE-2031-0001\"]\n{extra}\n\n[affected.functions]\n\
             \"fake_crate::Reader::fill\" = [\"< 1.2.3\"]\n\n[versions]\n\
             patched = [{patched}]\n```\n\n# A title written by a person\n\n\
             A description written by a person, which is prose and is not \
             copied into any record.\n"
        )
    }

    #[test]
    fn an_advisory_becomes_facts_without_its_prose() {
        let reg = ax_schema::KindRegistry::builtin();
        let text = advisory("RUSTSEC-2031-0001", "", "\">= 1.2.3\"");
        let s = record(&text, &reg, "2031-02-03T00:00:00Z", Some("abc123")).unwrap();
        assert_eq!(s.source, ax_api::SeedSource::Public);
        assert_eq!(s.key, "public:rustsec:RUSTSEC-2031-0001");
        assert_eq!(s.license.as_deref(), Some("CC0-1.0"));
        assert_eq!(
            s.source_url.as_deref(),
            Some("https://rustsec.org/advisories/RUSTSEC-2031-0001.html")
        );
        let all = format!("{}{}", s.question, s.answer);
        assert!(!all.contains("written by a person"), "{all}");
        assert!(all.contains("CVE-2031-0001"));
        assert!(all.contains(">= 1.2.3"));
        assert!(all.contains("fake_crate::Reader::fill"));
        assert_eq!(s.answer["fix"][0]["cmd"], "cargo update -p fake-crate");
        let ax_api::Provenance::Public(p) = &s.provenance else {
            panic!()
        };
        assert_eq!(p.item, "RUSTSEC-2031-0001@abc123");
        assert_eq!(p.terms_review, "docs/sources/rustsec.md");
    }

    #[test]
    fn advisories_without_a_clear_fix_or_license_are_skipped() {
        let reg = ax_schema::KindRegistry::builtin();
        let t = "2031-02-03T00:00:00Z";
        let r = |extra: &str, patched: &str| {
            record(
                &advisory("RUSTSEC-2031-0002", extra, patched),
                &reg,
                t,
                None,
            )
        };
        assert_eq!(
            r("license = \"CC-BY-4.0\"", "\">= 1\"").unwrap_err(),
            Skip::NotCc0("CC-BY-4.0".into())
        );
        assert_eq!(
            r("withdrawn = \"2031-03-01\"", "\">= 1\"").unwrap_err(),
            Skip::Withdrawn
        );
        assert_eq!(
            r("informational = \"unmaintained\"", "").unwrap_err(),
            Skip::Unmaintained
        );
        assert_eq!(r("", "").unwrap_err(), Skip::NoFix);
        assert!(matches!(
            r("", "\"$(rm -rf /)\"").unwrap_err(),
            Skip::Malformed(_)
        ));
        assert!(matches!(
            record("no front matter", &reg, t, None).unwrap_err(),
            Skip::Malformed(_)
        ));
    }
}
