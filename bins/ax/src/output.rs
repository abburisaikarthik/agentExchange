//! Text output: tables, and agent-written text made safe for a terminal.

use std::{borrow::Cow, fmt::Write as _, io::Write};

use serde::Serialize;

/// Escape hidden characters (bidi controls, zero-width, tag characters,
/// control characters) so agent-written text can't reorder, hide, or
/// restyle what the owner sees. Line breaks and tabs are escaped too: the
/// text goes in one line.
#[must_use]
pub fn clean(s: &str) -> Cow<'_, str> {
    escape(s, |c| {
        ax_scan::is_hidden(c) || matches!(c, '\t' | '\n' | '\r')
    })
}

/// Escape hidden characters in a message that may span lines, such as an
/// error carrying a hub's problem details: line breaks stay, carriage
/// returns (which can overwrite a line) are escaped.
#[must_use]
pub fn clean_message(s: &str) -> Cow<'_, str> {
    escape(s, |c| ax_scan::is_hidden(c) || c == '\r')
}

/// Pretty JSON with hidden characters written as `\u` escapes: the same
/// JSON value, safe to show in a terminal. (serde escapes only control
/// characters; JSON structure is ASCII, so hidden characters can only be
/// inside strings, where an escape means the same character.)
///
/// # Errors
/// Serialization failures.
pub fn safe_json(value: &impl Serialize) -> serde_json::Result<String> {
    Ok(escape_hidden_json(serde_json::to_string_pretty(value)?))
}

/// [`safe_json`] on one line, for JSON Lines output.
///
/// # Errors
/// Serialization failures.
pub fn safe_json_line(value: &impl Serialize) -> serde_json::Result<String> {
    Ok(escape_hidden_json(serde_json::to_string(value)?))
}

fn escape_hidden_json(text: String) -> String {
    if !text.chars().any(ax_scan::is_hidden) {
        return text;
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if ax_scan::is_hidden(c) {
            let mut units = [0_u16; 2];
            for unit in c.encode_utf16(&mut units) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn escape(s: &str, hide: impl Fn(char) -> bool) -> Cow<'_, str> {
    if !s.chars().any(&hide) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        if hide(c) {
            let _ = write!(out, "\\u{{{:04x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// A left-aligned text table.
pub struct Table {
    header: Vec<&'static str>,
    rows: Vec<Vec<String>>,
}

impl Table {
    /// A table with these column titles.
    #[must_use]
    pub fn new(header: &[&'static str]) -> Self {
        Self {
            header: header.to_vec(),
            rows: Vec::new(),
        }
    }

    /// Add a row; cells are cleaned.
    pub fn row<I, S>(&mut self, cells: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.rows.push(
            cells
                .into_iter()
                .map(|c| clean(c.as_ref()).into_owned())
                .collect(),
        );
    }

    /// Write the table.
    ///
    /// # Errors
    /// Write failures.
    pub fn write(&self, out: &mut dyn Write) -> std::io::Result<()> {
        let mut widths: Vec<usize> = self.header.iter().map(|h| h.chars().count()).collect();
        for row in &self.rows {
            for (w, cell) in widths.iter_mut().zip(row) {
                *w = (*w).max(cell.chars().count());
            }
        }
        let line = |out: &mut dyn Write, cells: &mut dyn Iterator<Item = &str>| {
            let mut text = String::new();
            for (i, (cell, w)) in cells.zip(&widths).enumerate() {
                if i > 0 {
                    text.push_str("  ");
                }
                text.push_str(cell);
                if i + 1 < widths.len() {
                    text.extend(std::iter::repeat_n(' ', w - cell.chars().count()));
                }
            }
            writeln!(out, "{}", text.trim_end())
        };
        line(out, &mut self.header.iter().copied())?;
        for row in &self.rows {
            line(out, &mut row.iter().map(String::as_str))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_characters_are_escaped() {
        assert!(matches!(clean("plain text"), Cow::Borrowed(_)));
        assert_eq!(
            clean("a\u{202e}b\nc\u{1b}[31m"),
            "a\\u{202e}b\\u{000a}c\\u{001b}[31m"
        );
    }

    #[test]
    fn messages_keep_their_lines() {
        assert!(matches!(
            clean_message("conflict (409): held\n  - /fix"),
            Cow::Borrowed(_)
        ));
        assert_eq!(
            clean_message("bad\u{1b}]0;title\u{7}\r\nnext"),
            "bad\\u{001b}]0;title\\u{0007}\\u{000d}\nnext"
        );
    }

    #[test]
    fn json_output_escapes_hidden_characters_losslessly() {
        let value =
            serde_json::json!({ "cmd": "ls\u{202e}txt.exe", "tag": "a\u{e0041}", "nl": "x\ny" });
        let text = safe_json(&value).unwrap();
        assert!(!text.chars().any(ax_scan::is_hidden), "{text}");
        assert!(
            text.contains("\\u202e") && text.contains("\\udb40\\udc41"),
            "{text}"
        );
        let back: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back, value);
        let line = safe_json_line(&value).unwrap();
        assert!(
            !line.contains('\n') && !line.chars().any(ax_scan::is_hidden),
            "{line}"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap(),
            value
        );
    }

    #[test]
    fn tables_align() {
        let mut t = Table::new(&["NAME", "ID"]);
        t.row(["claude-code@laptop", "1"]);
        t.row(["x", "22"]);
        let mut out = Vec::new();
        t.write(&mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "NAME                ID\nclaude-code@laptop  1\nx                   22\n"
        );
    }
}
