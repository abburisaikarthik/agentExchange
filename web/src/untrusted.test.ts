import { describe, expect, it } from "vitest";
import { codeName, escapeHiddenJson, hasHidden, isHidden, pieces } from "./untrusted";

describe("hidden characters", () => {
  it("match the scanner's set", () => {
    for (const cp of [0x200b, 0x202e, 0x2066, 0x200f, 0xfeff, 0xe0041, 0xe0100, 0x07, 0x1b, 0x85]) {
      expect(isHidden(cp), codeName(cp)).toBe(true);
    }
    for (const cp of [0x41, 0x09, 0x0a, 0x0d, 0xe9, 0x4e2d, 0x1f600]) {
      expect(isHidden(cp), codeName(cp)).toBe(false);
    }
  });

  it("are split out of the text", () => {
    expect(pieces("rm‮-rf")).toEqual([{ text: "rm" }, { hidden: 0x202e }, { text: "-rf" }]);
    expect(pieces("plain text")).toEqual([{ text: "plain text" }]);
    // Tag characters are outside the BMP: one piece each, not two halves.
    expect(pieces("a\u{E0041}b")).toEqual([{ text: "a" }, { hidden: 0xe0041 }, { text: "b" }]);
  });

  it("keep line breaks in bodies but not in one-line labels", () => {
    expect(hasHidden("two\nlines")).toBe(false);
    expect(hasHidden("two\nlines", true)).toBe(true);
    // A carriage return could overwrite what came before it: always shown.
    expect(hasHidden("a\rb")).toBe(true);
  });

  it("are escaped in JSON without changing its value", () => {
    const value = { cmd: "echo ‮hi​", tag: "\u{E0041}" };
    const text = escapeHiddenJson(JSON.stringify(value));
    expect(hasHidden(text)).toBe(false);
    expect(text).toContain("\\u202e");
    expect(text).toContain("\\udb40\\udc41");
    expect(JSON.parse(text)).toEqual(value);
  });
});
