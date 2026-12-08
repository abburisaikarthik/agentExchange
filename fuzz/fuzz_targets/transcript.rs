//! Reading harness transcripts for `ax harvest` (Claude Code and Codex
//! session files): local, but written by tools the owner doesn't control,
//! and possibly cut off mid-line. Must never panic.
#![no_main]

use ax::harvest::transcript::{parse_claude_code, parse_codex};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let _ = parse_claude_code(text, "fuzz");
    let _ = parse_codex(text, "fuzz");
});
