//! Turn raw tool output into candidate error spans: strip terminal escapes
//! and invisible characters, drop stack frames and echoed source lines, pick
//! the lines that carry the error, rejoin hard-wrapped lines, and choose the
//! primary (innermost) error per ecosystem.

use std::sync::LazyLock;

use regex::Regex;

use crate::Ecosystem;

/// Only the tail of long output is read; errors are reported last.
const MAX_LINES: usize = 400;
/// Longer lines are cut (on a char boundary).
const MAX_LINE_BYTES: usize = 1000;

fn rx(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex compiles")
}

macro_rules! regex {
    ($name:ident, $pattern:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| rx($pattern));
    };
}

regex!(
    ANSI,
    r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]"
);

regex!(PY_TRACEBACK, r"^Traceback \(most recent call last\):?$");
regex!(
    PY_CHAIN,
    r"^(?:The above exception was the direct cause|During handling of the above exception)"
);
regex!(PY_FRAME, r#"^File "[^"]*", line \d+"#);
regex!(NODE_SOURCE, r"^(?:[A-Za-z]:)?[^\s:]+:\d+$");
regex!(CARET, r"^[\^~\s]*[\^~][\^~\s]*$");
regex!(AT_FRAME, r"^at\s");
regex!(JAVA_MORE, r"^\.\.\.\s*\d+\s+more$");
regex!(RUST_GUTTER, r"^(?:-->|\d*\s*\|)");
regex!(GO_FRAME, r"^(?:goroutine\s+\d+|\S+\.go:\d+)");

// An exception headline: `ModuleNotFoundError: ...`, `java.lang.X: ...`.
regex!(
    EXC_LINE,
    r"^(?:[A-Za-z_][\w$]*\.)*[A-Z][\w$]*(?:Error|Exception|Warning|Exit|Interrupt|Failure)\b(?::|$)"
);
regex!(CAUSED_BY, r"^Caused by:\s");

regex!(
    ERRORISH,
    r"(?i)error|exception|\bfatal\b|\bfail(?:ed|ure|s)?\b|denied|refused|not found|unsupported|\bcannot\b|can't|could not|couldn't|unable|warning|crash|panic|node down|too many|in use|required|err!|\berr_|invalid|unexpected|undefined|no such|not supported|timed out|timeout|segmentation fault|abort|\bkilled\b|conflict|missing|mismatch|incompatible|deprecated|does not exist|doesn't exist|not allowed|disabled|violation|overflow|out of memory|not recognized"
);

// A line that starts a new message rather than continuing a wrapped one.
regex!(
    STARTS_NEW,
    r"(?i)^(?:npm err!|err_|error|warning|note|help|hint|fatal|caused by|at |file |\[|\(|-->|=|\||[a-z_][\w.]*(?:error|exception)\b)"
);

regex!(
    ECO_PYTHON,
    r#"Traceback \(most recent call last\)|File "[^"]+", line \d+|\b(?:ModuleNotFoundError|ImportError|AttributeError|KeyError|IndentationError)\b|site-packages|\bpip\b|externally-managed-environment"#
);
regex!(
    ECO_RUST,
    r"error\[E\d{4}\]|\bcargo\b|\brustc\b|\.rs:\d+|crates\.io"
);
regex!(ECO_TYPESCRIPT, r"\berror TS\d+\b|\btsc\b");
regex!(
    ECO_NODE,
    r"\bERR_[A-Z_]+|node:internal|node_modules|npm ERR!|\bnpm\b|\bpnpm\b|\byarn\b|\.m?js:\d+|\bJest\b|\[vite\]"
);
regex!(
    ECO_JVM,
    r"Exception in thread|\bjava\.|\bCaused by:|\bgradle\b|\bmaven\b|class file (?:major )?version"
);
regex!(ECO_GO, r"(?m)^go: |\bgoroutine \d+|\.go:\d+|\bgo mod\b");
regex!(
    ECO_POSTGRES,
    r"(?m)^(?:ERROR|FATAL|PANIC):\s{2}|\bpsql\b|\bpostgres(?:ql)?\b|\bpg_"
);
regex!(
    ECO_DOCKER,
    r"(?i)\bdocker\b|failed to solve|\bbuildkit\b|exec format error"
);
regex!(
    ECO_GIT,
    r"(?m)^fatal: .*\b(?:merge|repository|remote|branch|commit|histories|ref)\b|\bgit\b|working copy"
);
regex!(
    ECO_POWERSHELL,
    r"(?i)\.ps1\b|running scripts is disabled|CommandNotFoundException|\bpowershell\b"
);

fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{00AD}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{2069}'
        | '\u{FEFF}'
        | '\u{E0000}'..='\u{E007F}')
        || (c.is_control() && c != '\n' && c != '\t')
}

fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Clean output into trimmed, non-empty lines (the last [`MAX_LINES`]).
pub(crate) fn clean_lines(text: &str) -> Vec<String> {
    let text = ANSI.replace_all(text, "");
    let mut lines: Vec<String> = text
        .split('\n')
        .map(|raw| {
            let raw = raw.strip_suffix('\r').unwrap_or(raw);
            // Progress output redraws the line after a carriage return.
            let raw = raw.rsplit('\r').next().unwrap_or(raw);
            let visible: String = raw
                .chars()
                .map(|c| if c == '\t' { ' ' } else { c })
                .filter(|c| !is_invisible(*c))
                .collect();
            truncate(visible.trim(), MAX_LINE_BYTES)
                .trim_end()
                .to_owned()
        })
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() > MAX_LINES {
        lines.drain(..lines.len() - MAX_LINES);
    }
    lines
}

/// Lines that carry content: frames, echoed source, and gutters removed.
fn content_lines(lines: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut skip_source = false;
    for line in lines {
        let l = line.as_str();
        let frame_like = PY_FRAME.is_match(l) || AT_FRAME.is_match(l);
        if skip_source {
            skip_source = false;
            if !EXC_LINE.is_match(l) && !frame_like && !NODE_SOURCE.is_match(l) {
                continue;
            }
        }
        if PY_FRAME.is_match(l) || NODE_SOURCE.is_match(l) {
            skip_source = true;
            continue;
        }
        if PY_TRACEBACK.is_match(l)
            || PY_CHAIN.is_match(l)
            || CARET.is_match(l)
            || AT_FRAME.is_match(l)
            || JAVA_MORE.is_match(l)
            || RUST_GUTTER.is_match(l)
            || GO_FRAME.is_match(l)
        {
            continue;
        }
        out.push(l);
    }
    out
}

fn ends_terminal(l: &str) -> bool {
    l.ends_with(['.', '!', '?', ':', ';'])
}

/// Best-effort ecosystem of the output.
pub(crate) fn ecosystem(text: &str) -> Ecosystem {
    let checks: [(&Regex, Ecosystem); 10] = [
        (&ECO_TYPESCRIPT, Ecosystem::Typescript),
        (&ECO_RUST, Ecosystem::Rust),
        (&ECO_PYTHON, Ecosystem::Python),
        (&ECO_JVM, Ecosystem::Jvm),
        (&ECO_GO, Ecosystem::Go),
        (&ECO_NODE, Ecosystem::Node),
        (&ECO_POSTGRES, Ecosystem::Postgres),
        (&ECO_DOCKER, Ecosystem::Docker),
        (&ECO_POWERSHELL, Ecosystem::Powershell),
        (&ECO_GIT, Ecosystem::Git),
    ];
    checks
        .into_iter()
        .find(|(re, _)| re.is_match(text))
        .map_or(Ecosystem::Other, |(_, e)| e)
}

/// Candidate spans, primary first.
pub(crate) fn spans(lines: &[String]) -> Vec<String> {
    let content = content_lines(lines);
    let python = lines.iter().any(|l| PY_TRACEBACK.is_match(l));
    let mut spans: Vec<(usize, String)> = Vec::new();
    for (i, l) in content.iter().enumerate() {
        if !ERRORISH.is_match(l) {
            continue;
        }
        spans.push((i, (*l).to_owned()));
        if let Some(next) = content.get(i + 1)
            && !ends_terminal(l)
            && !STARTS_NEW.is_match(next)
        {
            spans.push((i, format!("{l} {next}")));
        }
    }
    if spans.is_empty() {
        if let Some(first) = content.first() {
            spans.push((0, (*first).to_owned()));
        }
        return spans.into_iter().map(|(_, s)| s).collect();
    }
    // Innermost error: the last exception of a Python traceback, the last
    // `Caused by:` of a JVM trace, otherwise the first error line.
    let primary = if python {
        spans
            .iter()
            .rposition(|(i, s)| EXC_LINE.is_match(s) && s == content[*i])
    } else {
        spans.iter().rposition(|(_, s)| CAUSED_BY.is_match(s))
    };
    if let Some(p) = primary {
        let span = spans.remove(p);
        spans.insert(0, span);
    }
    spans.into_iter().map(|(_, s)| s).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(s: &str) -> Vec<String> {
        clean_lines(s)
    }

    #[test]
    fn strips_escapes_invisibles_and_progress() {
        let raw = "\u{1b}[31merror\u{1b}[0m: bad\u{200B}thing\r\n50%\r100% done\n";
        assert_eq!(lines(raw), vec!["error: badthing", "100% done"]);
    }

    #[test]
    fn python_frames_and_source_are_dropped() {
        let raw = "Traceback (most recent call last):\n  File \"/a/b.py\", line 3, in <module>\n    raise ValueError(\"error: inside source\")\nValueError: real one";
        assert_eq!(spans(&lines(raw)), vec!["ValueError: real one"]);
    }

    #[test]
    fn python_primary_is_the_last_exception() {
        let raw = "Traceback (most recent call last):\n  File \"a.py\", line 1\n    x()\nKeyError: 'k'\n\nDuring handling of the above exception, another exception occurred:\n\nTraceback (most recent call last):\n  File \"a.py\", line 3\n    y()\nRuntimeError: config failed";
        assert_eq!(spans(&lines(raw))[0], "RuntimeError: config failed");
    }

    #[test]
    fn node_source_echo_and_carets_are_dropped() {
        let raw = "/srv/a.js:1\nimport x from 'y';\n^^^^^^\n\nSyntaxError: Cannot use import statement outside a module\n    at wrapSafe (node:internal/modules/cjs/loader:1378:20)";
        assert_eq!(
            spans(&lines(raw)),
            vec!["SyntaxError: Cannot use import statement outside a module"]
        );
    }

    #[test]
    fn wrapped_lines_are_rejoined() {
        let raw = "Could not find directory of OpenSSL installation, and this `-sys` crate cannot\nproceed without this knowledge.";
        let s = spans(&lines(raw));
        assert!(s.contains(&"Could not find directory of OpenSSL installation, and this `-sys` crate cannot proceed without this knowledge.".to_owned()), "{s:?}");
    }

    #[test]
    fn jvm_primary_is_the_last_cause() {
        let raw = "Exception in thread \"main\" java.lang.RuntimeException: boom\n\tat a.b(C.java:1)\nCaused by: java.io.IOException: disk failed\n\t... 3 more";
        assert_eq!(
            spans(&lines(raw))[0],
            "Caused by: java.io.IOException: disk failed"
        );
    }

    #[test]
    fn ecosystems() {
        assert_eq!(
            ecosystem("src/a.ts:1:2 - error TS2307: x"),
            Ecosystem::Typescript
        );
        assert_eq!(ecosystem("error[E0658]: use of unstable"), Ecosystem::Rust);
        assert_eq!(
            ecosystem("ModuleNotFoundError: No module named 'x'"),
            Ecosystem::Python
        );
        assert_eq!(ecosystem("npm ERR! code ERESOLVE"), Ecosystem::Node);
        assert_eq!(
            ecosystem("ERROR:  type \"vector\" does not exist"),
            Ecosystem::Postgres
        );
        assert_eq!(
            ecosystem("fatal: refusing to merge unrelated histories"),
            Ecosystem::Git
        );
        assert_eq!(ecosystem("something odd"), Ecosystem::Other);
    }
}
