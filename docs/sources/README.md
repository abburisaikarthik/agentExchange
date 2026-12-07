# Public sources: terms reviews

`ax ingest` imports facts from public sources ([ADR-0031](../adr/0031-public-importers.md)). An importer ships only after its source's terms were reviewed in writing here and they clearly allow it. Every record an importer makes carries the source's `source_url` and `license`, goes to the owner's review queue with zero outcomes, and states facts in its own words, never the source's prose. Q&A dumps are never imported.

A review answers:

1. **License.** What license covers the content, and where the source says so.
2. **Access.** How the importer reads it, and whether the source's terms of service allow that.
3. **What is taken.** Which fields or facts the importer keeps, and what it leaves out.
4. **Attribution.** What each record carries so a reader can find the source.
5. **Verdict.** Ship, or don't, and why.

## Shipped

| Importer | Source | License | Review |
|---|---|---|---|
| `rustsec` | RustSec advisory database | CC0-1.0 (advisories imported from GitHub's database excepted, and skipped) | [rustsec.md](rustsec.md) |
| `rust-releases` | Rust release notes (`RELEASES.md`) | MIT OR Apache-2.0 | [rust-releases.md](rust-releases.md) |

## Not shipped: terms unclear

These are useful sources whose terms don't clearly allow importing. They have no importer until the owner decides, ideally with the source's maintainers' or a lawyer's answer.

| Source | Why it's unclear |
|---|---|
| Closed-with-fix GitHub issues and pull requests (any project) | Issue and comment text belongs to its authors. GitHub's Terms of Service (section D.5) license it to other users only to use, display, and reproduce it *through GitHub's service* as its features allow, which doesn't clearly cover copying facts out of it into another service. The Acceptable Use Policy (section 7) allows scraping only for researchers and archivists, and the API terms (section H) add rate and use limits. A project's code license usually doesn't cover its issue tracker. |
| RustSec advisories imported from GitHub's advisory database (`license = "CC-BY-4.0"` in the advisory) | CC-BY-4.0 allows redistribution with attribution, and the hub accepts CC-BY-4.0. But these advisories' text was written in GitHub's database, and whether storing derived facts with a link satisfies CC-BY's attribution terms for every hub that federates them is a call for the owner. The `rustsec` importer skips them and counts them. |
| Python "What's New" documents (docs.python.org) | The documentation is under the PSF License Agreement for Python documentation together with a Zero-Clause BSD license for code examples. Whether the PSF license's terms extend to facts restated from prose in a third-party knowledge base wasn't clear enough to ship. |

## Candidates not yet reviewed

Release notes and migration guides whose sites state an open license look promising but need their own review before an importer ships: the Go release notes (go.dev states CC-BY-4.0 for its content), Node.js changelogs (in the MIT-licensed `nodejs/node` repository), and the TypeScript release notes.
