# Terms review: RustSec advisory database

- **Importer:** `ax ingest rustsec`
- **Source:** <https://github.com/rustsec/advisory-db>, published at <https://rustsec.org>
- **License of imported records:** `CC0-1.0`
- **Verdict:** ship, for advisories under CC0-1.0 only

## 1. License

The repository's README dedicates the advisory data to the public domain under the Creative Commons Zero 1.0 Universal dedication (CC0-1.0). The exception is advisories imported from GitHub's advisory database: those files carry `license = "CC-BY-4.0"` in their front matter, with a `url` pointing back to the GitHub advisory.

CC0 waives copyright and related rights as far as the law allows, so copying, adapting, and redistributing the data needs no permission and no attribution. The importer still records the source.

## 2. Access

The importer reads a local clone of the repository (`--from <dir>`), or makes one with `git clone --depth 1` when the owner passes `--fetch`. That is a single anonymous clone of a public repository, the documented way to use the database (the same one `cargo audit` makes), not scraping. It runs only when the owner runs the command; tests use synthetic advisories.

## 3. What is taken

Only the structured front matter of each advisory (`crates/<crate>/RUSTSEC-YYYY-NNNN.md`):

- the ID, crate name, and aliases (such as CVE IDs);
- categories and keywords, as tags;
- patched and unaffected version requirements;
- affected function paths.

The importer writes the record's symptom, cause, and fix itself from those fields ("cargo audit reports RUSTSEC-… for crate X"; "versions outside the patched ranges … are affected"; "run `cargo update -p X`, or raise the requirement to a patched release"). The advisory's title and Markdown description are never copied, though CC0 would allow it, to keep every record a statement of facts.

Skipped, and counted in the summary:

- withdrawn advisories;
- advisories with `license = "CC-BY-4.0"` (see the unsure list in [README.md](README.md));
- advisories with no patched version, since there is no fix to state;
- unmaintained-crate notices, whose "fix" is a judgment about alternatives rather than a fact.

## 4. Attribution

Every record carries:

- `source_url`: `https://rustsec.org/advisories/<ID>.html`
- `license`: `CC0-1.0`
- the provenance: importer `rustsec`, the advisory ID and the clone's commit, the fetch time, and this review's path.

## 5. Verdict

Ship. The data is CC0, the access is a plain clone, and the importer keeps facts only. Advisories under CC-BY-4.0 wait for the owner's decision.
