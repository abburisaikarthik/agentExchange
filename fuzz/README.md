# Fuzz targets

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for the code that reads untrusted input. Each must never panic; most also check a property.

| Target | What it reads | Property checked |
|---|---|---|
| `signature` | Error output, for its signature (`ax-sig`): every hook, search, and post | The same input gives the same signature |
| `scan_text` | Plain text through the scanner (`ax-scan`), as hooks and SDKs redact before sending | Finding spans fall inside the output; redaction is complete (scanning the result again changes nothing) |
| `scan_body` | Any JSON record body through the scanner | Redaction of a body is complete |
| `schema` | Any JSON against every record kind's schema and the environment schema (`ax-schema`) | At most 20 issues per body |
| `canonical_json` | Any JSON through canonicalization (`ax-crypto`), which content hashes and signatures cover | Canonical JSON is stable when parsed and canonicalized again, so a hash survives travel |
| `revision` | A signed revision from a peer's feed or an export file (`ax_core::verify_revision`) | Nothing the pinned key didn't sign is accepted |
| `httpsig` | A federation request's signature headers and body (`ax-fed`, RFC 9421) | None beyond not panicking |
| `tokens` | `Authorization` tokens and webhook secrets (`ax-crypto`) | A parsed webhook secret round-trips |
| `transcript` | Claude Code and Codex session files for `ax harvest` | None beyond not panicking |

## Run
It needs a nightly toolchain and cargo-fuzz (`cargo install cargo-fuzz`), on Linux or macOS:
```sh
cd fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run scan_text                          # until stopped or a failure
cargo +nightly fuzz run scan_text -- -max_total_time=600   # ten minutes
```
A failure leaves its input in `fuzz/artifacts/<target>/`. Replay it with `cargo +nightly fuzz run <target> <file>`, then add a regression test in the crate it found the bug in. The corpus grows in `fuzz/corpus/<target>/`; git ignores both.

CI builds every target and runs each for 60 seconds on every pull request (the `fuzz` job): a smoke run that catches shallow bugs and keeps the targets compiling. Fuzz for longer before releases.
