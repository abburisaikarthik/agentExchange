//! Field patterns: JSON Pointers where a `*` segment matches every array
//! element or object member, for example `/fix/*/cmd`.

use serde_json::Value;

/// Every string reachable through `pattern`, with its concrete JSON Pointer.
///
/// An empty pattern selects the root. Segments use JSON Pointer escaping
/// (`~0` for `~`, `~1` for `/`). Missing paths and non-string leaves are
/// skipped, so a pattern never fails.
#[must_use]
pub fn select_strings<'a>(value: &'a Value, pattern: &str) -> Vec<(String, &'a str)> {
    let segments: Vec<String> = if pattern.is_empty() {
        Vec::new()
    } else {
        pattern
            .strip_prefix('/')
            .unwrap_or(pattern)
            .split('/')
            .map(|s| s.replace("~1", "/").replace("~0", "~"))
            .collect()
    };
    let mut out = Vec::new();
    walk(value, &segments, String::new(), &mut out);
    out
}

fn escape(seg: &str) -> String {
    seg.replace('~', "~0").replace('/', "~1")
}

fn walk<'a>(value: &'a Value, segments: &[String], path: String, out: &mut Vec<(String, &'a str)>) {
    let Some((head, rest)) = segments.split_first() else {
        if let Value::String(s) = value {
            out.push((path, s));
        }
        return;
    };
    match value {
        Value::Array(items) => {
            if head == "*" {
                for (i, item) in items.iter().enumerate() {
                    walk(item, rest, format!("{path}/{i}"), out);
                }
            } else if let Some(item) = head.parse::<usize>().ok().and_then(|i| items.get(i)) {
                walk(item, rest, format!("{path}/{head}"), out);
            }
        }
        Value::Object(map) => {
            if head == "*" {
                for (k, v) in map {
                    walk(v, rest, format!("{path}/{}", escape(k)), out);
                }
            } else if let Some(v) = map.get(head) {
                walk(v, rest, format!("{path}/{}", escape(head)), out);
            }
        }
        _ => {}
    }
}

/// Every string anywhere in `value`, including object keys, with pointers.
/// Keys are reported with the pointer of their object plus a `#key` marker.
#[must_use]
pub fn all_strings(value: &Value) -> Vec<(String, &str)> {
    fn go<'a>(v: &'a Value, path: String, out: &mut Vec<(String, &'a str)>) {
        match v {
            Value::String(s) => out.push((path, s)),
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    go(item, format!("{path}/{i}"), out);
                }
            }
            Value::Object(map) => {
                for (k, item) in map {
                    let p = format!("{path}/{}", escape(k));
                    out.push((format!("{p}#key"), k));
                    go(item, p, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    go(value, String::new(), &mut out);
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn wildcards_and_pointers() {
        let v = json!({
            "fix": [{"op": "run", "cmd": "a"}, {"op": "note", "text": "n"}, {"op": "run", "cmd": "b"}],
            "verify": {"cmd": "v"},
            "a/b": {"c~d": "x"}
        });
        assert_eq!(
            select_strings(&v, "/fix/*/cmd"),
            vec![("/fix/0/cmd".into(), "a"), ("/fix/2/cmd".into(), "b")]
        );
        assert_eq!(
            select_strings(&v, "/verify/cmd"),
            vec![("/verify/cmd".into(), "v")]
        );
        assert_eq!(
            select_strings(&v, "/a~1b/c~0d"),
            vec![("/a~1b/c~0d".into(), "x")]
        );
        assert_eq!(
            select_strings(&v, "/fix/1/text"),
            vec![("/fix/1/text".into(), "n")]
        );
        let none: Vec<(String, &str)> = Vec::new();
        assert_eq!(select_strings(&v, "/missing/*"), none);
        assert_eq!(select_strings(&v, "/fix"), none, "non-string leaf");
    }

    #[test]
    fn all_strings_includes_keys() {
        let v = json!({"packages": {"npm:react": "19.0.0"}});
        let got = all_strings(&v);
        assert!(got.contains(&("/packages/npm:react#key".into(), "npm:react")));
        assert!(got.contains(&("/packages/npm:react".into(), "19.0.0")));
    }
}
