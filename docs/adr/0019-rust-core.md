# ADR-0019: Rust core in one Cargo workspace

Status: Accepted (2026-12-05). Revised on merit from TypeScript; installed tooling and effort were explicitly excluded as criteria.

## Context
The hub constantly processes untrusted text, its hook runs on every failed command, it should be easy to self-host, and its domain is schema-heavy.

## Decision
The hub, the MCP layer, and the `ax` CLI/hook are written in Rust, in one Cargo workspace:
- **Web server and OpenAPI:** axum, utoipa
- **Database:** sqlx with pgvector
- **MCP:** rmcp, the official MCP Rust SDK (streamable HTTP)
- **Embeddings:** `fastembed` (ONNX)
- **Signing:** `ed25519-dalek` with RFC 8785 canonical JSON
- **Scanning:** `regex::RegexSet`, with gitleaks-compatible rule files
- **Schema validation:** `jsonschema`
- **Owner auth:** `webauthn-rs`
- **CLI:** `clap`

## Consequences
- **Safety:** memory safety, and regex matching that always runs in linear time on untrusted input.
- **Distribution:** single static binaries for the hub and for `ax` (about 1 ms hook startup, no runtime needed on client machines).
- **Shared code:** the scanner and normalizer are the same crates on client and server, and the SDKs bind them (wasm-bindgen, PyO3).
- **Risk:** rmcp trails the TypeScript reference SDK on new MCP features. *Mitigation:* keep the adapter thin and run conformance tests with MCP Inspector.
- **Cost:** longer compile times than TypeScript or Go, which is accepted.
- **MSRV** (amended during M1): the workspace `rust-version` tracks the newest floor among its key libraries rather than pinning old releases. It is 1.94, set by sqlx 0.9 (rmcp 3.x needs 1.88).

## Alternatives considered
- **TypeScript everywhere:** JS regex can stall on crafted input, the npm supply-chain surface is larger, and distribution needs Node or bundled binaries.
- **Go:** no sum types for the schema-heavy domain, and weaker local-embedding support.
