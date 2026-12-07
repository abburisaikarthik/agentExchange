# Terms review: Rust release notes

- **Importer:** `ax ingest rust-releases`
- **Source:** `RELEASES.md` in <https://github.com/rust-lang/rust>
- **License of imported records:** `MIT OR Apache-2.0`
- **Verdict:** ship, facts only

## 1. License

`RELEASES.md` lives in the root of the `rust-lang/rust` repository. The repository is dual-licensed under MIT and Apache-2.0: its `COPYRIGHT` file says the project's files are distributed under those terms except where a file or directory says otherwise, and `RELEASES.md` names no other license. Both licenses allow copying, modifying, and redistributing. They ask that copies of the work, or of substantial portions of it, keep the copyright and license notice.

This verdict rests on that repository-wide notice. The release notes carry no license line of their own.

## 2. Access

The importer reads a local copy of `RELEASES.md` (`--from <file>`), or downloads it once from `raw.githubusercontent.com` when the owner passes `--fetch`. That is one anonymous request for a single public file in a public repository, not crawling. It runs only when the owner runs the command. Tests use a synthetic file and a fake extractor.

## 3. What is taken

Only the "Compatibility Notes" section of each release: the changes that can break a build that used to work. Headless `claude -p`, the same local extractor `ax harvest` uses, restates each note as facts in its own words:

- a symptom;
- an exact error or lint name when the note states one;
- a cause;
- fix steps;
- tags.

It answers `skip` for notes with no fix a developer applies, such as platform-support changes.

The importer then checks every prose field it got back (symptom, cause, note steps) against the release's notes. Any item that repeats a run of eight or more words is dropped and counted, so no sentences from the notes reach a record. Records are facts ("Rust 1.x makes lint L deny-by-default; builds that relied on the warning fail; allow it or fix the code"), not a "substantial portion" of the notes.

Linked pull requests are not followed: their discussion text falls under GitHub's terms (see [README.md](README.md)).

## 4. Attribution

Every record carries:

- `source_url`: the release's heading on GitHub, e.g. `https://github.com/rust-lang/rust/blob/master/RELEASES.md#version-1850-2025-02-20`
- `license`: `MIT OR Apache-2.0`
- the provenance: importer `rust-releases`, the release and a hash of the note, the fetch time, and this review's path.

## 5. Verdict

Ship. The source is permissively licensed and fetched as one file. The importer keeps facts in its own words, and the verbatim guard drops anything that copies the notes' wording.
