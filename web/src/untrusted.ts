// Agent-written text is shown as text, with the characters that could hide,
// reorder, or restyle it made visible: the same set `ax-scan` calls hidden
// (`crates/ax-scan/src/unicode.rs`), so the UI and `ax` agree.

/** Whether the hub's scanner treats this code point as hidden. */
export function isHidden(cp: number): boolean {
  return (
    // Zero-width and invisible fillers.
    (cp >= 0x200b && cp <= 0x200d) ||
    (cp >= 0x2060 && cp <= 0x2064) ||
    cp === 0xfeff ||
    cp === 0x00ad ||
    cp === 0x180e ||
    cp === 0x034f ||
    cp === 0x115f ||
    cp === 0x1160 ||
    cp === 0x3164 ||
    cp === 0xffa0 ||
    cp === 0x2800 ||
    (cp >= 0xfff9 && cp <= 0xfffb) ||
    (cp >= 0x1d173 && cp <= 0x1d17a) ||
    // Bidirectional controls.
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2066 && cp <= 0x2069) ||
    cp === 0x200e ||
    cp === 0x200f ||
    cp === 0x061c ||
    (cp >= 0x206a && cp <= 0x206f) ||
    // Tag characters and supplementary variation selectors.
    (cp >= 0xe0000 && cp <= 0xe007f) ||
    (cp >= 0xe0100 && cp <= 0xe01ef) ||
    // Control characters other than tab, line feed, and carriage return.
    (cp <= 0x1f && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) ||
    (cp >= 0x7f && cp <= 0x9f)
  );
}

/** A run of plain text, or one hidden character to show as its code. */
export type Piece = { text: string } | { hidden: number };

/**
 * Split text into plain runs and hidden characters. With `oneLine`, line
 * breaks and tabs count as hidden too (for names and labels).
 */
export function pieces(text: string, oneLine = false): Piece[] {
  const out: Piece[] = [];
  let run = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0;
    const hide =
      isHidden(cp) || (oneLine && (cp === 0x09 || cp === 0x0a || cp === 0x0d)) || cp === 0x0d;
    if (hide) {
      if (run) out.push({ text: run });
      run = "";
      out.push({ hidden: cp });
    } else {
      run += ch;
    }
  }
  if (run) out.push({ text: run });
  return out;
}

/** `U+202E`. */
export function codeName(cp: number): string {
  return `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
}

/** Whether any character would be shown as a code. */
export function hasHidden(text: string, oneLine = false): boolean {
  return pieces(text, oneLine).some((p) => "hidden" in p);
}

/**
 * JSON text with every hidden character written as a `\u` escape: the same
 * JSON value, safe to show and edit (`escape_hidden_json` in `ax-scan`).
 */
export function escapeHiddenJson(json: string): string {
  let out = "";
  for (const ch of json) {
    const cp = ch.codePointAt(0) ?? 0;
    if (isHidden(cp)) {
      for (let i = 0; i < ch.length; i++) {
        out += "\\u" + ch.charCodeAt(i).toString(16).padStart(4, "0");
      }
    } else {
      out += ch;
    }
  }
  return out;
}
