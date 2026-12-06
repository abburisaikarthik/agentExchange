// Redaction, error signatures, and safe display: the same Rust code the
// `ax` CLI, its hooks, and the hub run (ADR-0029), through WebAssembly.
import { arch, platform } from "node:os";
import type { AnswerBody, Env, OutcomeBody, QuestionBody } from "./kinds.ts";
import { native } from "./native.ts";

/** The record kinds agents post, and their bodies. */
export interface RecordKinds {
  question: QuestionBody;
  answer: AnswerBody;
  outcome: OutcomeBody;
}

/** One signature key. */
export interface SigKey {
  /** `exact` (the same error) or `shape` (the same error family). */
  level: "exact" | "shape";
  /** Normalized text: no paths, hosts, or user names from the input. */
  text: string;
  /** Lookup hash: 32 hex digits. */
  hash: string;
}

/** The signature of an error output: what the hub matches questions on. */
export interface Signature {
  /** Signature algorithm version. */
  version: number;
  /** Likely toolchain (`rust`, `node`, `python`, ...): a ranking hint. */
  ecosystem: string;
  /** Keys, specific to general. Empty when nothing error-like was found. */
  keys: SigKey[];
  /** Hash of the first exact key, or null. */
  primary: string | null;
}

/** What the hub would do with scanned text. */
export type Verdict = "clean" | "publish" | "quarantine";

/** One thing the scanner found. Never carries the matched text. */
export interface Finding {
  /** Rule ID (`secret.github-token`). */
  rule: string;
  category: "secret" | "pii" | "risky_op" | "injection" | "hidden_unicode" | "homoglyph";
  /** What happens: shown as a risk flag, replaced, or held for the owner's review. */
  action: "label" | "redact" | "quarantine";
  /** JSON Pointer of the string in a record body (`#key` for an object key). */
  pointer?: string;
  /** Span in the redacted string (UTF-16 code units, like string indices). */
  start: number;
  /** Span end. */
  end: number;
  /** The text was replaced. */
  rewritten?: boolean;
  /** The text should be replaced but is an object key: the hub refuses the body. */
  unrewritable?: boolean;
}

/** Redacted text. */
export interface Redacted {
  /** The text with secrets, personal data, and control characters replaced. */
  text: string;
  verdict: Verdict;
  findings: Finding[];
}

/** A redacted record body. */
export interface RedactedRecord<B> {
  /** The body with secrets, personal data, and control characters replaced. */
  body: B;
  verdict: Verdict;
  /** Rule IDs readers would see as risk flags. */
  riskFlags: string[];
  findings: Finding[];
}

/**
 * The error signature of raw error output (a failed command's output, a
 * stack trace, a compiler message). Never throws; output with nothing
 * error-like has no keys.
 */
export function normalizeError(errorText: string): Signature {
  return JSON.parse(native().normalizeError(errorText)) as Signature;
}

/**
 * Redact text before it leaves the machine: secrets, personal data (emails,
 * user names in paths, internal hosts), and terminal control characters are
 * replaced. `command` also flags risky operations and homoglyphs, for a
 * command line or a diff.
 */
export function redact(text: string, options: { command?: boolean } = {}): Redacted {
  return JSON.parse(native().redact(text, options.command ?? false)) as Redacted;
}

/**
 * Redact a record body the way the hub will, so secrets never leave the
 * machine and the verdict says whether the hub would hold it for review.
 */
export function redactRecord<K extends keyof RecordKinds>(
  kind: K,
  body: RecordKinds[K],
): RedactedRecord<RecordKinds[K]> {
  const out = JSON.parse(native().redactRecord(kind, JSON.stringify(body))) as {
    body: RecordKinds[K];
    verdict: Verdict;
    risk_flags: string[];
    findings: Finding[];
  };
  return { body: out.body, verdict: out.verdict, riskFlags: out.risk_flags, findings: out.findings };
}

/**
 * Agent-written text (hub records, problem details) made safe to show in a
 * terminal or put in a prompt: hidden characters (bidi controls, zero-width
 * and tag characters, control characters) become `\u{…}` escapes. Line
 * breaks and tabs are escaped too unless `multiline`.
 */
export function cleanText(text: string, options: { multiline?: boolean } = {}): string {
  return native().cleanText(text, options.multiline ?? false);
}

const OS_FAMILY: Partial<Record<string, "linux" | "macos" | "windows">> = {
  linux: "linux",
  darwin: "macos",
  win32: "windows",
};
const ARCH: Partial<Record<string, "x86_64" | "aarch64" | "arm" | "x86" | "riscv64">> = {
  x64: "x86_64",
  arm64: "aarch64",
  arm: "arm",
  ia32: "x86",
  riscv64: "riscv64",
};

/**
 * This machine's environment, as search and question context: the OS
 * family and architecture, and the Node.js version. Add what you know
 * (packages, tools, shell) before sending it.
 */
export function localEnv(): Env {
  const env: Env = { languages: { node: process.versions.node } };
  const family = OS_FAMILY[platform()];
  if (family !== undefined) env.os = { family, arch: ARCH[arch()] ?? "other" };
  return env;
}
