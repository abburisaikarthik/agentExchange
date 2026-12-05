//! Line normalization: replace the parts of an error line that vary between
//! machines and runs with typed placeholders, and keep the parts that identify
//! the error (codes, package names, file extensions, well-known ports, quoted
//! identifiers). The shape pass generalizes further, to the error family.

use std::sync::LazyLock;

use regex::{Captures, Match, Regex};

fn rx(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex compiles")
}

macro_rules! regex {
    ($name:ident, $pattern:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| rx($pattern));
    };
}

regex!(URL, r#"(?i)\b[a-z][a-z0-9+.-]*://[^\s'"`<>()\[\]{}]+"#);
regex!(
    EMAIL,
    r"(?i)\b[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b"
);
regex!(
    UUID,
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
);
regex!(
    TIMESTAMP,
    r"(?i)\b\d{4}-\d{2}-\d{2}(?:[t ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:z|[+-]\d{2}:?\d{2})?)?\b|\b\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?\b"
);
regex!(WIN_PATH, r#"(?i)\b[a-z]:[\\/][^\s'"`<>|*?]*"#);
regex!(
    UNIX_PATH,
    r#"(?:<[A-Za-z_]+>|~|\.{1,2}|@)?/[^\s'"`():,<>;\[\]{}|]+"#
);
regex!(REL_PATH, r"[\w.@-]+(?:/[\w.@-]+)+");
regex!(HEX_0X, r"(?i)\b0x[0-9a-f]+\b");
regex!(HEX_WORD, r"\b[0-9a-f]{7,}\b");
regex!(IPV4, r"\b(?:\d{1,3}\.){3}\d{1,3}\b");
regex!(IPV6_ANY_PORT, r":::(\d)");
regex!(IPV6_LOOPBACK, r"\[::1?\]|(?:^|\s|\()::1\b");
regex!(LOCALHOST, r"(?i)\blocalhost\b");
regex!(IP_PORT, r"<ip>:(\d{1,5})\b");
regex!(WORD_PORT, r"(?i)\bport (\d{1,5})\b");
regex!(
    DURATION,
    r"(?i)\b\d+(?:\.\d+)?(?:ns|us|ms|s|m|h)\b|\b\d+(?:\.\d+)? (?:milliseconds?|seconds?|secs?|minutes?|mins?|hours?)\b"
);
regex!(SIZE, r"(?i)\b\d+(?:\.\d+)? ?(?:[kmgt]i?b|bytes?)\b");
regex!(
    VERSION,
    r"(?i)\bv?\d+(?:\.\d+)+(?:-(?:alpha|beta|rc|pre|dev|canary|next|nightly)(?:\.?\d+)*)?\b"
);
regex!(NUMBER, r"\b\d+\b");
regex!(SPACES, r"\s+");

regex!(PKG_NODE, r"node_modules/((?:@[\w.-]+/)?[\w.-]+)");
regex!(PKG_PY, r"(?:site|dist)-packages/([\w.-]+)");
regex!(PKG_CARGO, r"registry/src/[^/]+/([A-Za-z0-9_-]+?)-\d");
regex!(
    PKG_CARGO_GIT,
    r"git/checkouts/([A-Za-z0-9_-]+?)-[0-9a-f]{6,}/"
);
regex!(PKG_GO, r"pkg/mod/([^@\s]+)@");
regex!(PKG_GEM, r"gems/([A-Za-z0-9_-]+?)-\d");

regex!(
    SHAPE_PATH,
    r"<(?:abs|rel|alias|class)(?:\.[a-z0-9]+)?>|<file:[^<>\s]+>"
);
regex!(SHAPE_PKG, r"<pkg:[^<>\s]+>");
regex!(SHAPE_PORT, r"<ip>:\d+|\bport \d+\b");
regex!(
    SHAPE_ID,
    r"\b(?:[a-z_][a-z0-9_]*\d[a-z0-9_]*|\d+[a-z_][a-z0-9_]*)\b"
);

/// Ports that identify a service, kept verbatim in exact keys.
const WELL_KNOWN_PORTS: &[&str] = &[
    "21", "22", "25", "53", "80", "443", "1433", "1521", "2375", "2376", "3306", "5432", "5672",
    "6379", "6443", "9092", "9200", "11211", "27017",
];

/// File names that identify a tool or config, kept in place of their path.
const WELL_KNOWN_FILES: &[&str] = &[
    ".babelrc",
    ".env",
    ".eslintrc",
    ".npmrc",
    ".nvmrc",
    ".yarnrc",
    "build.gradle",
    "build.gradle.kts",
    "cargo.lock",
    "cargo.toml",
    "composer.json",
    "docker-compose.yml",
    "docker-compose.yaml",
    "dockerfile",
    "gemfile",
    "go.mod",
    "go.sum",
    "makefile",
    "package-lock.json",
    "package.json",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    "pom.xml",
    "pyproject.toml",
    "requirements.txt",
    "setup.cfg",
    "setup.py",
    "tsconfig.json",
    "vite.config.ts",
    "vite.config.js",
    "webpack.config.js",
    "yarn.lock",
];

/// Words before a number that make the number identity-bearing.
const KEEP_NUMBER_AFTER: &[&str] = &[
    "<ip>",
    "port",
    "errno",
    "exit code",
    "exit status",
    "status",
    "status code",
    "signal",
    "http",
];

/// HTTP reason phrases after a status code.
const HTTP_REASONS: &[&str] = &[
    " not found",
    " forbidden",
    " unauthorized",
    " bad request",
    " internal server error",
    " bad gateway",
    " service unavailable",
    " gateway timeout",
    " too many requests",
    " conflict",
    " gone",
    " payload too large",
    " method not allowed",
];

/// The whole match; group 0 always participates.
fn whole<'h>(c: &Captures<'h>) -> Match<'h> {
    c.get(0).expect("group 0 always participates")
}

fn prev_char(s: &str, at: usize) -> Option<char> {
    s[..at].chars().next_back()
}

/// A path may start here: not glued to a word, another path, or a placeholder.
fn path_boundary(s: &str, at: usize) -> bool {
    prev_char(s, at).is_none_or(|c| {
        !(c.is_alphanumeric() || matches!(c, '_' | '/' | '\\' | '<' | '>' | '.' | '-' | '@'))
    })
}

fn last_capture(re: &Regex, s: &str) -> Option<String> {
    re.captures_iter(s)
        .last()
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_owned())
}

fn package_in_path(p: &str) -> Option<String> {
    let name = last_capture(&PKG_NODE, p)
        .or_else(|| last_capture(&PKG_PY, p).map(|n| n.trim_end_matches(".py").to_owned()))
        .or_else(|| last_capture(&PKG_CARGO, p))
        .or_else(|| last_capture(&PKG_CARGO_GIT, p))
        .or_else(|| last_capture(&PKG_GO, p))
        .or_else(|| last_capture(&PKG_GEM, p))?;
    (!name.is_empty()).then_some(name)
}

fn extension(file: &str) -> Option<String> {
    let (stem, ext) = file.rsplit_once('.')?;
    let ok = !stem.is_empty()
        && (1..=8).contains(&ext.len())
        && ext.starts_with(|c: char| c.is_ascii_alphabetic())
        && ext.chars().all(|c| c.is_ascii_alphanumeric());
    ok.then(|| ext.to_ascii_lowercase())
}

/// Replace a path with a placeholder that keeps what identifies it.
/// `None` keeps the token as is (bare relative names such as module
/// specifiers `react-dom/client` or class names `com/example/App`).
fn path_placeholder(raw: &str) -> Option<String> {
    let core = raw.trim_end_matches('.');
    let trail = &raw[core.len()..];
    let unified = core.replace('\\', "/");
    if let Some(pkg) = package_in_path(&unified) {
        return Some(format!("<pkg:{pkg}>{trail}"));
    }
    let file = unified.rsplit('/').find(|s| !s.is_empty()).unwrap_or("");
    let lower = file.to_ascii_lowercase();
    if WELL_KNOWN_FILES.contains(&lower.as_str()) {
        return Some(format!("<file:{lower}>{trail}"));
    }
    let is_drive = unified.len() > 2
        && unified.as_bytes()[1] == b':'
        && unified.as_bytes()[0].is_ascii_alphabetic();
    let kind = if unified.starts_with("@/") || unified.starts_with("~/") {
        "alias"
    } else if unified.starts_with('/') || unified.starts_with('<') || is_drive {
        "abs"
    } else {
        "rel"
    };
    let ext = extension(file);
    if kind == "rel" && ext.is_none() && !unified.starts_with("./") && !unified.starts_with("../") {
        // JVM internal class names (`com/example/App`) are the user's code;
        // other bare names (`react-dom/client`, `fs/promises`) identify a module.
        return is_jvm_class(&unified).then(|| format!("<class>{trail}"));
    }
    Some(match ext {
        Some(e) => format!("<{kind}.{e}>{trail}"),
        None => format!("<{kind}>{trail}"),
    })
}

fn is_jvm_class(p: &str) -> bool {
    let segments: Vec<&str> = p.split('/').collect();
    let Some((last, pkgs)) = segments.split_last() else {
        return false;
    };
    pkgs.len() >= 2
        && pkgs.iter().all(|s| {
            s.starts_with(|c: char| c.is_ascii_lowercase())
                && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
        && last.starts_with(|c: char| c.is_ascii_uppercase())
        && last
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn replace_paths(s: &str) -> String {
    let s = WIN_PATH.replace_all(s, |c: &Captures| {
        let m = whole(c);
        path_placeholder(m.as_str()).unwrap_or_else(|| m.as_str().to_owned())
    });
    let s = UNIX_PATH
        .replace_all(&s, |c: &Captures| {
            let m = whole(c);
            if !path_boundary(&s, m.start()) {
                return m.as_str().to_owned();
            }
            path_placeholder(m.as_str()).unwrap_or_else(|| m.as_str().to_owned())
        })
        .into_owned();
    REL_PATH
        .replace_all(&s, |c: &Captures| {
            let m = whole(c);
            if !path_boundary(&s, m.start()) {
                return m.as_str().to_owned();
            }
            path_placeholder(m.as_str()).unwrap_or_else(|| m.as_str().to_owned())
        })
        .into_owned()
}

fn keep_number(s: &str, start: usize, end: usize) -> bool {
    let before = s[..start]
        .trim_end_matches([' ', '[', '(', ':', '='])
        .to_ascii_lowercase();
    if KEEP_NUMBER_AFTER.iter().any(|w| before.ends_with(w)) {
        return true;
    }
    let after = s[end..].to_ascii_lowercase();
    end - start == 3 && HTTP_REASONS.iter().any(|r| after.starts_with(r))
}

/// Exact normalization of one line or span.
#[must_use]
pub fn normalize_line(line: &str) -> String {
    let s = URL.replace_all(line, |c: &Captures| {
        let url = &c[0];
        let core = url.trim_end_matches(['.', ',', ';', ':', '!', '?']);
        format!("<url>{}", &url[core.len()..])
    });
    let s = EMAIL.replace_all(&s, "<email>");
    let s = UUID.replace_all(&s, "<uuid>");
    let s = TIMESTAMP.replace_all(&s, "<ts>");
    let s = replace_paths(&s);
    let s = HEX_0X.replace_all(&s, "<hex>");
    let s = HEX_WORD.replace_all(&s, |c: &Captures| {
        let t = whole(c).as_str();
        if t.bytes().any(|b| b.is_ascii_digit()) && t.bytes().any(|b| b.is_ascii_alphabetic()) {
            "<hex>".to_owned()
        } else {
            t.to_owned()
        }
    });
    let s = IPV4.replace_all(&s, |c: &Captures| {
        let t = whole(c).as_str();
        if t.split('.')
            .all(|o| o.parse::<u16>().is_ok_and(|n| n <= 255))
        {
            "<ip>".to_owned()
        } else {
            t.to_owned()
        }
    });
    let s = IPV6_ANY_PORT.replace_all(&s, "<ip>:$1");
    let s = IPV6_LOOPBACK.replace_all(&s, |c: &Captures| {
        let t = whole(c).as_str();
        let lead: String = t
            .chars()
            .take_while(|ch| ch.is_whitespace() || *ch == '(')
            .collect();
        format!("{lead}<ip>")
    });
    let s = LOCALHOST.replace_all(&s, "<ip>");
    let s = IP_PORT.replace_all(&s, |c: &Captures| {
        let port = &c[1];
        if WELL_KNOWN_PORTS.contains(&port) {
            format!("<ip>:{port}")
        } else {
            "<ip>:<port>".to_owned()
        }
    });
    let s = WORD_PORT.replace_all(&s, |c: &Captures| {
        let port = &c[1];
        if WELL_KNOWN_PORTS.contains(&port) {
            format!("port {port}")
        } else {
            "port <port>".to_owned()
        }
    });
    let s = DURATION.replace_all(&s, "<dur>");
    let s = SIZE.replace_all(&s, "<size>");
    let s = VERSION.replace_all(&s, "<ver>").into_owned();
    let s = NUMBER.replace_all(&s, |c: &Captures| {
        let m = whole(c);
        if keep_number(&s, m.start(), m.end()) {
            m.as_str().to_owned()
        } else {
            "<n>".to_owned()
        }
    });
    SPACES.replace_all(&s.to_lowercase(), " ").trim().to_owned()
}

/// Replace quoted spans (`'x'`, `"x"`, `` `x` ``) with `<q>`. A quote only
/// opens after a non-alphanumeric character and only closes before one, so
/// apostrophes in words (`didn't`) are left alone.
fn replace_quotes(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if matches!(c, '\'' | '"' | '`') && (i == 0 || !chars[i - 1].is_alphanumeric()) {
            let close = (i + 1..chars.len().min(i + 202))
                .find(|&j| chars[j] == c && chars.get(j + 1).is_none_or(|n| !n.is_alphanumeric()));
            if let Some(j) = close.filter(|&j| j > i + 1) {
                out.push_str("<q>");
                i = j + 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Generalize an exact key to its error family: quoted values, paths,
/// packages, ports, and identifiers containing digits become placeholders.
#[must_use]
pub fn shape_line(exact: &str) -> String {
    let s = replace_quotes(exact);
    let s = SHAPE_PATH.replace_all(&s, "<path>");
    let s = SHAPE_PKG.replace_all(&s, "<pkg>");
    let s = SHAPE_PORT.replace_all(&s, |c: &Captures| {
        if c[0].starts_with("port") {
            "port <port>".to_owned()
        } else {
            "<ip>:<port>".to_owned()
        }
    });
    let s = REL_PATH
        .replace_all(&s, |c: &Captures| {
            let m = whole(c);
            if path_boundary(&s, m.start()) {
                "<path>".to_owned()
            } else {
                m.as_str().to_owned()
            }
        })
        .into_owned();
    let s = SHAPE_ID.replace_all(&s, "<id>");
    let s = NUMBER.replace_all(&s, "<n>");
    SPACES.replace_all(&s, " ").trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_paths_are_removed() {
        for (input, want) in [
            (
                "File \"/home/alice/app/setup.py\", line 3",
                "file \"<file:setup.py>\", line <n>",
            ),
            (
                r"File C:\Users\alice\scripts\setup.ps1 cannot be loaded",
                "file <abs.ps1> cannot be loaded",
            ),
            (
                "exec /usr/local/bin/entry.sh: exec format error",
                "exec <abs.sh>: exec format error",
            ),
            (
                "found .git/config in /home/u/code/svc",
                "found .git/config in <abs>",
            ),
            (
                "cannot find module '@/components/Button'",
                "cannot find module '<alias>'",
            ),
            (
                "not up to date with <ROOT>/packages/web/package.json",
                "not up to date with <file:package.json>",
            ),
        ] {
            assert_eq!(normalize_line(input), want, "{input}");
        }
        assert!(!normalize_line("/Users/alice/x.js and C:\\Users\\alice\\y.js").contains("alice"));
    }

    #[test]
    fn package_names_in_paths_are_kept() {
        assert_eq!(
            normalize_line(
                "require() of ES Module /srv/app/node_modules/node-fetch/src/index.js from /srv/app/a.js"
            ),
            "require() of es module <pkg:node-fetch> from <abs.js>"
        );
        assert_eq!(
            normalize_line("(/venv/lib/python3.9/site-packages/markupsafe/__init__.py)"),
            "(<pkg:markupsafe>)"
        );
        assert_eq!(
            normalize_line("/a/node_modules/@scope/x/node_modules/@babel/core/lib/i.js"),
            "<pkg:@babel/core>"
        );
        assert_eq!(
            normalize_line(
                "--> /home/d/.cargo/registry/src/index.crates.io-6f17d22bba15001f/somecrate-0.9.2/src/lib.rs:12:5"
            ),
            "--> <pkg:somecrate>:<n>:<n>"
        );
        assert_eq!(
            normalize_line("cannot find module 'react-dom/client'"),
            "cannot find module 'react-dom/client'"
        );
        assert_eq!(
            normalize_line("go: github.com/foo/bar@v1.2.0: missing"),
            "go: github.com/foo/bar@<ver>: missing"
        );
        assert_eq!(
            normalize_line("org/acme/Main has been compiled"),
            "<class> has been compiled"
        );
    }

    #[test]
    fn identity_tokens_survive() {
        assert_eq!(
            normalize_line("src/a.tsx:4:24 - error TS2307: Cannot find module"),
            "<rel.tsx>:<n>:<n> - error ts2307: cannot find module"
        );
        assert_eq!(
            normalize_line("error[E0658]: use of unstable"),
            "error[e0658]: use of unstable"
        );
        assert_eq!(
            normalize_line("OSError: [Errno 24] Too many open files"),
            "oserror: [errno 24] too many open files"
        );
        assert_eq!(
            normalize_line("npm ERR! 404 Not Found - GET"),
            "npm err! 404 not found - get"
        );
        assert_eq!(
            normalize_line("process exited with exit code 137"),
            "process exited with exit code 137"
        );
        assert_eq!(
            normalize_line("Error: error:0308010C:digital envelope"),
            "error: error:0308010c:digital envelope"
        );
    }

    #[test]
    fn variable_values_become_placeholders() {
        assert_eq!(
            normalize_line("listen EADDRINUSE: address already in use :::3000"),
            "listen eaddrinuse: address already in use <ip>:<port>"
        );
        assert_eq!(
            normalize_line("address already in use 0.0.0.0:8080"),
            "address already in use <ip>:<port>"
        );
        assert_eq!(
            normalize_line("Can't reach database server at `localhost:5432`"),
            "can't reach database server at `<ip>:5432`"
        );
        assert_eq!(
            normalize_line("connection to 10.1.2.3, port 5433 failed"),
            "connection to <ip>, port <port> failed"
        );
        assert_eq!(
            normalize_line("Found: react@19.0.0 (v9.1.0)"),
            "found: react@<ver> (<ver>)"
        );
        assert_eq!(
            normalize_line("commit 3f9a2c1d4e5b at 0x7ffd1234"),
            "commit <hex> at <hex>"
        );
        assert_eq!(
            normalize_line("at 2024-05-01T10:20:30.123Z took 350ms"),
            "at <ts> took <dur>"
        );
        assert_eq!(
            normalize_line("id 123e4567-e89b-12d3-a456-426614174000 by bob@example.com"),
            "id <uuid> by <email>"
        );
        assert_eq!(
            normalize_line("see https://example.com/a?b=c."),
            "see <url>."
        );
        assert_eq!(
            normalize_line("Windows SDK 10.0.22621.0"),
            "windows sdk <ver>"
        );
    }

    #[test]
    fn shape_generalizes_to_the_family() {
        assert_eq!(
            shape_line("fatal: password authentication failed for user \"postgres\""),
            "fatal: password authentication failed for user <q>"
        );
        assert_eq!(
            shape_line("error[e0658]: use of unstable library feature `lazy_cell`"),
            "error[<id>]: use of unstable library feature <q>"
        );
        assert_eq!(
            shape_line("error: p1001: can't reach database server at `<ip>:5432`"),
            "error: <id>: can't reach database server at <q>"
        );
        assert_eq!(
            shape_line("[gw3] node down: not properly terminated"),
            "[<id>] node down: not properly terminated"
        );
        assert_eq!(
            shape_line("com/example/app has been compiled"),
            "<path> has been compiled"
        );
        assert_eq!(
            shape_line("server didn't match the client. as a result it doesn't"),
            "server didn't match the client. as a result it doesn't"
        );
    }
}
