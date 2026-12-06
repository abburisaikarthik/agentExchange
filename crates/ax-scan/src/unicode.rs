//! Hidden Unicode (zero-width, bidi controls, tag characters, invisible
//! fillers, control characters) and homoglyphs in commands.

use std::{borrow::Cow, fmt::Write as _};

use crate::{Action, Category, Field, Hit, Scanner};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hidden {
    ZeroWidth,
    Bidi,
    Tag,
    VariationSelector,
    Control,
}

impl Hidden {
    const fn rule(self) -> &'static str {
        match self {
            Self::ZeroWidth => "unicode.zero-width",
            Self::Bidi => "unicode.bidi-control",
            Self::Tag => "unicode.tag-characters",
            Self::VariationSelector => "unicode.variation-selectors",
            Self::Control => "unicode.control-characters",
        }
    }
}

fn classify(c: char) -> Option<Hidden> {
    match c {
        '\u{200B}'
        | '\u{200C}'
        | '\u{200D}'
        | '\u{2060}'..='\u{2064}'
        | '\u{FEFF}'
        | '\u{00AD}'
        | '\u{180E}'
        | '\u{034F}'
        | '\u{115F}'
        | '\u{1160}'
        | '\u{3164}'
        | '\u{FFA0}'
        | '\u{2800}'
        | '\u{FFF9}'..='\u{FFFB}'
        | '\u{1D173}'..='\u{1D17A}' => Some(Hidden::ZeroWidth),
        '\u{202A}'..='\u{202E}'
        | '\u{2066}'..='\u{2069}'
        | '\u{200E}'
        | '\u{200F}'
        | '\u{061C}'
        | '\u{206A}'..='\u{206F}' => Some(Hidden::Bidi),
        '\u{E0000}'..='\u{E007F}' => Some(Hidden::Tag),
        '\u{E0100}'..='\u{E01EF}' => Some(Hidden::VariationSelector),
        '\t' | '\n' | '\r' => None,
        c if c.is_control() => Some(Hidden::Control),
        _ => None,
    }
}

/// Whether the scanner treats `c` as hidden: zero-width and invisible
/// fillers, bidi controls, tag characters, variation selectors, and control
/// characters other than tab, newline, and carriage return. Clients use it
/// to show agent-written text safely.
#[must_use]
pub fn is_hidden(c: char) -> bool {
    classify(c).is_some()
}

/// JSON text with every hidden character ([`is_hidden`]) written as a
/// `\u` escape: the same JSON value, safe to show in a terminal. (serde
/// escapes only control characters; JSON structure is ASCII, so hidden
/// characters can only be inside strings, where an escape means the same
/// character.) Hubs write export files this way, and clients that re-check
/// a file write it the same way, so its size doesn't change on the way to
/// disk.
#[must_use]
pub fn escape_hidden_json(text: String) -> String {
    if !text.chars().any(is_hidden) {
        return text;
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if is_hidden(c) {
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

const fn is_emoji_like(c: char) -> bool {
    matches!(c, '\u{2600}'..='\u{27BF}' | '\u{1F000}'..='\u{1FAFF}' | '\u{FE0F}')
}

/// Hidden-Unicode and homoglyph detection.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnicodeScanner;

fn hidden_hits(text: &str, out: &mut Vec<Hit>) {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut i = 0;
    while i < chars.len() {
        let (start, c) = chars[i];
        let Some(kind) = classify(c) else {
            i += 1;
            continue;
        };
        let mut j = i + 1;
        while j < chars.len() && classify(chars[j].1) == Some(kind) {
            j += 1;
        }
        let end = chars.get(j).map_or(text.len(), |(b, _)| *b);
        let prev = i.checked_sub(1).map(|p| chars[p].1);
        let next = chars.get(j).map(|(_, c)| *c);
        // Emoji sequences use ZWJ, and subdivision flags use tag characters.
        let benign = match kind {
            Hidden::ZeroWidth => {
                c == '\u{200D}'
                    && j == i + 1
                    && prev.is_some_and(is_emoji_like)
                    && next.is_some_and(is_emoji_like)
            }
            Hidden::Tag => prev == Some('\u{1F3F4}') && chars[j - 1].1 == '\u{E007F}' && j - i <= 7,
            _ => false,
        };
        if !benign {
            // Invisible characters are always removed, so they can't split a
            // secret past redaction or reorder what a reviewer sees. Tag
            // characters spell hidden ASCII; it is shown instead. Control
            // characters (terminal escapes) only redact; the rest quarantine.
            let replacement = if kind == Hidden::Tag {
                let decoded: String = chars[i..j]
                    .iter()
                    .filter_map(|(_, c)| char::from_u32(u32::from(*c) - 0xE0000))
                    .filter(|c| c.is_ascii_graphic() || *c == ' ')
                    .collect();
                Cow::Owned(format!("[hidden-text:{decoded}]"))
            } else {
                Cow::Borrowed("")
            };
            out.push(Hit {
                rule: Cow::Borrowed(kind.rule()),
                category: Category::HiddenUnicode,
                action: if kind == Hidden::Control {
                    Action::Redact
                } else {
                    Action::Quarantine
                },
                start,
                end,
                replacement: Some(replacement),
            });
        }
        i = j;
    }
}

/// Scripts whose letters pass for Latin ones.
const fn confusable(c: char) -> bool {
    matches!(c,
        '\u{0370}'..='\u{03FF}'   // Greek
        | '\u{0400}'..='\u{052F}' // Cyrillic
        | '\u{0530}'..='\u{058F}' // Armenian
        | '\u{13A0}'..='\u{13FF}' // Cherokee
        | '\u{0250}'..='\u{02AF}' // IPA
        | '\u{1D00}'..='\u{1DBF}' // phonetic extensions
        | '\u{2100}'..='\u{214F}' // letterlike symbols
        | '\u{FF01}'..='\u{FF5E}' // fullwidth ASCII
        | '\u{1D400}'..='\u{1D7FF}') // mathematical alphanumerics
}

fn homoglyph_hits(text: &str, out: &mut Vec<Hit>) {
    let mut token_start: Option<usize> = None;
    let mut ascii = false;
    let mut lookalike = false;
    let mut disguised = false;
    // A token is suspicious when it mixes Latin letters with lookalikes, or
    // spells words in fullwidth or mathematical letters.
    let flush = |start: Option<usize>, end: usize, suspicious: bool, out: &mut Vec<Hit>| {
        if let Some(s) = start
            && suspicious
        {
            out.push(Hit {
                rule: Cow::Borrowed("homoglyph.mixed-script"),
                category: Category::Homoglyph,
                action: Action::Quarantine,
                start: s,
                end,
                replacement: None,
            });
        }
    };
    for (i, c) in text.char_indices() {
        let word = c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/') || confusable(c);
        if word {
            token_start.get_or_insert(i);
            ascii |= c.is_ascii_alphabetic();
            lookalike |= confusable(c);
            disguised |= matches!(c, '\u{FF01}'..='\u{FF5E}' | '\u{1D400}'..='\u{1D7FF}');
        } else {
            flush(
                token_start.take(),
                i,
                (lookalike && ascii) || disguised,
                out,
            );
            ascii = false;
            lookalike = false;
            disguised = false;
        }
    }
    flush(
        token_start,
        text.len(),
        (lookalike && ascii) || disguised,
        out,
    );
}

impl Scanner for UnicodeScanner {
    fn name(&self) -> &'static str {
        "unicode"
    }

    fn scan_field(&self, field: &Field<'_>) -> Vec<Hit> {
        let mut out = Vec::new();
        hidden_hits(field.text, &mut out);
        if field.command {
            homoglyph_hits(field.text, &mut out);
        }
        out
    }
}
