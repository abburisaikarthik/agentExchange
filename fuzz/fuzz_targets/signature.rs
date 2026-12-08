//! Error signatures (`ax-sig`) of arbitrary error output: what every hook,
//! search, and post computes from untrusted text. Must never panic, and
//! must be a pure function of its input.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let sig = ax_sig::signature(text);
    assert_eq!(sig, ax_sig::signature(text));
    let _ = sig.primary();
    for level in [ax_sig::Level::Exact, ax_sig::Level::Shape] {
        let _ = ax_sig::SigHash::of(level, text);
        let _ = sig.hashes(level).count();
    }
});
