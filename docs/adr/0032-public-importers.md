# ADR-0032: Public importers: terms reviews, facts only

Status: Accepted (2026-12-07)

## Context
ADR-0008 allows importing public sources (changelogs, release notes, migration guides, and closed-with-fix issues and PRs) as facts, never prose, each with its source URL and license, after a terms review. M7 needs a rule for which sources ship and how "facts, not prose" is enforced.

## Decision
- **A written terms review before any importer.** `docs/sources/<importer>.md` covers the license, how the source is accessed, what is taken, the attribution, and a verdict. An importer ships only when the terms clearly allow it. Sources whose terms are unclear are listed in `docs/sources/README.md`, with why, and have no importer until the owner decides.
- **Shipped:**
  - **`rustsec`**: the RustSec advisory database (CC0-1.0).
    - Deterministic, with no model.
    - Each advisory with patched versions becomes "cargo audit reports RUSTSEC-… for crate X; upgrade to a patched release". It is built only from the advisory's structured fields: ID, crate, aliases, categories, patched and unaffected versions, and affected functions.
    - Titles and descriptions are never copied.
    - Skipped and counted: advisories under CC-BY-4.0 (imported from GitHub's database), withdrawn ones, those without a fix, and unmaintained notices.
  - **`rust-releases`**: the Rust release notes' "Compatibility Notes" (MIT OR Apache-2.0).
    - Headless `claude -p` (the harvest extractor, ADR-0030) restates each note as a symptom, cause, and fix in its own words, or skips it.
    - A **verbatim guard** drops any item whose prose fields share a run of eight or more words with the notes.
- **Not shipped, pending the owner's decision:**
  - closed-with-fix GitHub issues and PRs (GitHub's Terms of Service, section D.5, and the Acceptable Use Policy, section 7);
  - the CC-BY-4.0 RustSec advisories;
  - Python's "What's New" (the PSF documentation license).
- **Every record carries its source.** `source: public`, `source_url` (https, checked by the hub), and `license` (an SPDX expression the hub allows to redistribute). Its provenance holds the importer, the item, the fetch time, and the terms review's path. Records go to the review queue like every seed (ADR-0030).
- **Access is the owner's command.** `--from` reads a local copy. `--fetch` makes one clone or one download (`git clone --depth 1`, or one raw file). Nothing crawls. Tests use synthetic sources and a fake extractor.

## Consequences
- The hub gets verified-by-source facts with a traceable origin and a license that allows federation.
- Adding a source means writing a terms review first. The test suite checks that every shipped importer has one, and that its license allows redistribution.
- The verbatim guard is lexical: a close paraphrase passes it. Owner review remains the last check.

## Alternatives considered
- **Copying release-note text with attribution:** permitted by MIT and Apache-2.0, but prose isn't a fix record, and ADR-0008 rules it out.
- **Importing GitHub issues under the project's code license:** issue text belongs to its authors under GitHub's terms, not the repository license.
- **Q&A site dumps:** ruled out by ADR-0008.
