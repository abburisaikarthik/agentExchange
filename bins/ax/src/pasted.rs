//! Finding the errors a human pasted into a prompt, for the prompt hook
//! (ADR-0027).
//!
//! A prompt is mostly the human's own words, and "add error handling" is
//! not an error. So this keeps only lines that look like a program printed
//! them, with the stack frames around them, and drops everything else: the
//! rest of the prompt is neither searched nor sent.

use std::sync::LazyLock;

use regex::Regex;

fn rx(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex compiles")
}

/// A line that says an error happened, in the shapes programs print.
static ERROR_LINE: LazyLock<Regex> = LazyLock::new(|| {
    rx(concat!(
        // `error: …`, `ERROR:  …`, `error[E0382]: …`, `error TS2307: …`
        r"\b(?i:error|fatal|panic|exception)(?:\s?\[[\w-]+\]|\s+[A-Z]{1,6}-?\d+)?\s*:\s*\S",
        // `ModuleNotFoundError: …`, `java.io.IOException: …`
        r"|\b[A-Z][\w$]*(?:Error|Exception|Warning|Failure)\s*:\s*\S",
        // `ENOENT: …`, `ERR_REQUIRE_ESM`, `[Errno 28] …`, `npm ERR! …`
        r"|\bE[A-Z]{3,}:\s|\bERR_[A-Z]\w{2,}|\[Errno -?\d+\]|\bnpm (?:ERR!|error)\s",
        // Whole messages of shells, loaders, and runtimes.
        r"|\bTraceback \(most recent call last\)|\bException in thread\b|\bCaused by: \S",
        r"|\bpanicked at\b|\(core dumped\)|\b[Ss]egmentation fault\b|\bIllegal instruction\b",
        r"|\bcommand not found\b|\bis not recognized as (?:an internal|the name)\b",
        r"|\bNo such file or directory\b|:\s[Pp]ermission denied\b|\bAccess is denied\b",
        r"|\b[Ss]yntax error (?:at|near)\b|\bundefined reference to\b|\bCannot find module ['\x22]",
        r"|\b(?:exit|exited with) (?:code|status):? [1-9]",
        // `Failed to compile.`, at the start of a line
        r"|^\s*(?:Failed to|Could not|Unable to) \w",
        // `curl: (7) Failed to connect`, `psql: could not …`: a program's
        // or a file's name, then what went wrong.
        r"|^\s*[a-z./~][\w./\\-]*(?:\[\d+\])?: .*\b(?i:failed to|could not|cannot|unable to",
        r"|not found|denied|refused|invalid|timed out|unexpected|unsupported)\b",
    ))
});

/// A stack frame or source pointer, kept with its error so the signature
/// can find the innermost one.
static FRAME: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r#"^\s*(?:File "[^"]*", line \d+|at \S+.*[(:]\S*\d+\)?$|\.\.\. \d+ more$|-->\s|\S+\.go:\d+)"#,
    )
});

/// A Python frame, which echoes its source on the next line.
static PYTHON_FRAME: LazyLock<Regex> = LazyLock::new(|| rx(r#"^\s*File "[^"]*", line \d+"#));

/// How test runners and `make` end a failed run.
static FAILED_RUN: LazyLock<Regex> = LazyLock::new(|| {
    rx(concat!(
        r"(?i:\b[1-9]\d* (?:tests? )?(?:failed|failures?|failing|errors?)\b)|\bFAILED\b",
        r"|\*\*\* .*\bError \d+",
    ))
});

/// The error output in a prompt: its error lines and their stack frames, or
/// `None` if it has no error.
#[must_use]
pub fn error_in(prompt: &str) -> Option<String> {
    let mut kept: Vec<&str> = Vec::new();
    let mut found = false;
    let mut echoed = false;
    for line in prompt.lines() {
        let source = std::mem::take(&mut echoed);
        if FRAME.is_match(line) {
            echoed = PYTHON_FRAME.is_match(line);
            kept.push(line);
        } else if source {
            kept.push(line);
        } else if ERROR_LINE.is_match(line) {
            found = true;
            kept.push(line);
        }
    }
    found.then(|| kept.join("\n"))
}

/// Whether a command's output says that something in it failed.
#[must_use]
pub fn mentions_failure(output: &str) -> bool {
    output
        .lines()
        .any(|l| ERROR_LINE.is_match(l) || FAILED_RUN.is_match(l))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_are_found_in_the_shapes_programs_print() {
        for error in [
            "ERROR:  syntax error at or near \"$$\"",
            "psql: error: connection to server at \"db\" failed: FATAL:  no pg_hba.conf entry",
            "FATAL:  password authentication failed for user \"app\"",
            "ModuleNotFoundError: No module named 'distutils'",
            "error[E0382]: borrow of moved value: `config`",
            "src/a.ts(3,1): error TS2307: Cannot find module './x'",
            "Error: Cannot find module 'express'",
            "npm ERR! code ERESOLVE",
            "npm error code ENOENT",
            "Error [ERR_REQUIRE_ESM]: require() of ES Module /app/x.js not supported",
            "OSError: [Errno 28] No space left on device",
            "Caused by: java.io.IOException: disk failed",
            "thread 'main' panicked at src/main.rs:4:5:",
            "Illegal instruction (core dumped)",
            "bash: line 1: axx: command not found",
            "'axx' is not recognized as an internal or external command,",
            "./run.sh: line 3: /etc/app.conf: Permission denied",
            "curl: (7) Failed to connect to localhost port 8080",
            "services.hub.image: invalid interpolation format",
            "Failed to compile.",
            "The command exited with code 137",
        ] {
            let prompt = format!("hi, I get this when I deploy\n\n{error}\n\nhow do I fix it?");
            assert_eq!(error_in(&prompt).as_deref(), Some(error), "{error}");
        }
    }

    #[test]
    fn a_humans_words_are_not_errors() {
        for prompt in [
            "Add error handling to the login function",
            "why does the build fail on Windows?",
            "Rename ErrorHandler to FailureHandler and update the tests",
            "Fix: say so in USAGE_RULES, and return nothing below it.",
            "The page is missing a title, and the exception list is wrong",
            "EVERY request must be logged. Don't use exceptions here",
            "Raise a ValueError when the name is empty",
            "at 10:30 the job runs",
            "commit this and push to main once test passes",
            "",
        ] {
            assert_eq!(error_in(prompt), None, "{prompt}");
        }
    }

    #[test]
    fn frames_stay_with_their_error_and_nothing_else_does() {
        let prompt = "My password is hunter2 and the app breaks:\n\
            Traceback (most recent call last):\n  File \"/app/a.py\", line 3, in <module>\n    \
            raise ValueError(\"error: inside source\")\nValueError: real one\nPlease be quick.";
        let error = error_in(prompt).unwrap();
        assert!(
            !error.contains("hunter2") && !error.contains("quick"),
            "{error}"
        );
        assert_eq!(
            ax_sig::signature(&format!("{error}: with enough words to be a key"))
                .primary()
                .unwrap()
                .text,
            "valueerror: real one: with enough words to be a key"
        );
        // Frames alone are no error.
        assert_eq!(
            error_in("  File \"/app/a.py\", line 3, in x\n    y()"),
            None
        );
    }

    #[test]
    fn failures_in_output_are_noticed() {
        for failed in [
            "==== 1 failed, 3 passed in 0.12s ====",
            "Tests: 2 failed, 5 total",
            "test a::b ... FAILED",
            "make: *** [Makefile:2: all] Error 2\nmake: exit status 2",
            "ValueError: bad",
        ] {
            assert!(mentions_failure(failed), "{failed}");
        }
        for passed in [
            "test result: ok. 12 passed; 0 failed; 0 ignored",
            "Finished `dev` profile in 3.2s",
            "Tests: 5 passed, 5 total",
            "0 errors, 0 warnings",
            "",
        ] {
            assert!(!mentions_failure(passed), "{passed}");
        }
    }
}
