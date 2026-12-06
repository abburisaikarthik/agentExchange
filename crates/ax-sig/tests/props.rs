//! Properties that must hold for any input, including hostile output.

use ax_sig::{Level, MAX_KEYS, SIG_VERSION, signature};
use proptest::prelude::*;

fn errorish_text() -> impl Strategy<Value = String> {
    let line = prop_oneof![
        any::<String>(),
        "[A-Za-z]{1,12}(Error|Exception): [ -~]{0,80}",
        r"(/[a-z0-9_.-]{1,10}){1,6}(\.[a-z]{1,4})?:[0-9]{1,5}",
        r"error\[E[0-9]{4}\]: [ -~]{0,60}",
        "  File \"[ -~]{0,30}\", line [0-9]{1,4}, in [a-z]{1,8}",
        "[ -~]{0,120}",
    ];
    prop::collection::vec(line, 0..30).prop_map(|lines| lines.join("\n"))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn never_panics_and_is_deterministic(text in errorish_text()) {
        let a = signature(&text);
        let b = signature(&text);
        prop_assert_eq!(&a, &b);
        prop_assert_eq!(a.version, SIG_VERSION);
        prop_assert!(a.keys.len() <= MAX_KEYS);
        for k in &a.keys {
            prop_assert!(k.text.len() <= 400);
            prop_assert!(!k.text.trim().is_empty());
            prop_assert_eq!(k.text.to_lowercase(), k.text.clone());
        }
        if let Some(p) = a.primary() {
            prop_assert_eq!(p.level, Level::Exact);
        }
    }

    // The user name starts with "zq", which no fixed word of the text
    // contains: a name like "aile" (in "failed") would be found outside
    // any path.
    #[test]
    fn absolute_paths_never_reach_keys(user in "zq[a-z]{2,8}", tail in "[a-z]{1,8}") {
        let win = [r"C:", "Users", &user, &tail, "y.js:3:4"].join(r"\");
        let text = format!(
            "Error: EACCES: permission denied, open '/home/{user}/{tail}/x.txt'\n  at {win}\nfailed in /Users/{user}/{tail}"
        );
        for k in signature(&text).keys {
            prop_assert!(!k.text.contains(&format!("/{user}/")) && !k.text.contains(&user), "{:?}", k);
        }
    }
}
