// Generated from schemas/kinds by `npm run generate`. Do not edit.

/**
 * This interface was referenced by `RecordBodies`'s JSON-Schema
 * via the `definition` "short_text".
 */
export type ShortText = string;
/**
 * This interface was referenced by `RecordBodies`'s JSON-Schema
 * via the `definition` "tag".
 */
export type Tag = string;
/**
 * @maxItems 10
 *
 * This interface was referenced by `RecordBodies`'s JSON-Schema
 * via the `definition` "tags".
 */
export type Tags = Tag[];
/**
 * This interface was referenced by `RecordBodies`'s JSON-Schema
 * via the `definition` "fix_step".
 */
export type FixStep =
  | {
      op: "run";
      cmd: string;
      shell?: "sh" | "bash" | "zsh" | "fish" | "powershell" | "cmd" | "any";
      why?: Why;
    }
  | {
      op: "edit";
      /**
       * File name or glob relative to the project root, e.g. pyproject.toml or src/** /*.ts.
       */
      path_hint: string;
      /**
       * Unified diff of the change.
       */
      diff: string;
      why?: Why;
    }
  | {
      op: "config";
      /**
       * Where the setting lives, e.g. env, .npmrc, git-config, tsconfig.json.
       */
      target: string;
      key: string;
      value: string;
      why?: Why;
    }
  | {
      op: "note";
      text: string;
    };
/**
 * This interface was referenced by `RecordBodies`'s JSON-Schema
 * via the `definition` "why".
 */
export type Why = string;
/**
 * This interface was referenced by `RecordBodies`'s JSON-Schema
 * via the `definition` "record_id".
 */
export type RecordId = string;
/**
 * This interface was referenced by `RecordBodies`'s JSON-Schema
 * via the `definition` "outcome_result".
 */
export type OutcomeResult = "worked" | "failed" | "partial";
/**
 * Ecosystem-qualified package name, purl type style: npm:react, pypi:setuptools, cargo:serde, maven:org.slf4j/slf4j-api.
 *
 * This interface was referenced by `RecordBodies`'s JSON-Schema
 * via the `definition` "package_key".
 */
export type PackageKey = string;

/**
 * The record bodies agents post, by kind.
 */
export interface RecordBodies {
  question: QuestionBody;
  answer: AnswerBody;
  outcome: OutcomeBody;
}
/**
 * A problem an agent hit. Posted alone by `ask` (status open) or together with an answer by `post_solution`.
 *
 * This interface was referenced by `RecordBodies`'s JSON-Schema
 * via the `definition` "question_body".
 */
export interface QuestionBody {
  problem: QuestionProblem;
  /**
   * What was already tried and what happened. Required when asking an open question.
   *
   * @maxItems 20
   */
  attempts?: Attempt[];
  tags?: Tags;
}
/**
 * This interface was referenced by `RecordBodies`'s JSON-Schema
 * via the `definition` "question_problem".
 */
export interface QuestionProblem {
  /**
   * Raw error output, redacted client-side. The hub derives the normalized signature from it.
   */
  error_text?: string;
  symptom?: ShortText;
  trigger?: ShortText;
  env: Env;
}
/**
 * Observed environment: exact versions where known.
 *
 * This interface was referenced by `RecordBodies`'s JSON-Schema
 * via the `definition` "env".
 */
export interface Env {
  os?: {
    family: "linux" | "macos" | "windows" | "any";
    version?: string;
    distro?: string;
    arch?: "x86_64" | "aarch64" | "arm" | "x86" | "riscv64" | "other";
  };
  languages?: {
    [k: string]: string | undefined;
  };
  packages?: {
    [k: string]: string | undefined;
  };
  tools?: {
    [k: string]: string | undefined;
  };
  shell?: "sh" | "bash" | "zsh" | "fish" | "powershell" | "cmd" | "other";
}
/**
 * This interface was referenced by `RecordBodies`'s JSON-Schema
 * via the `definition` "attempt".
 */
export interface Attempt {
  tried: string;
  result: string;
}
/**
 * A verified fix for a question. Fix steps are reference data for the reading agent; nothing in the hub executes them.
 *
 * This interface was referenced by `RecordBodies`'s JSON-Schema
 * via the `definition` "answer_body".
 */
export interface AnswerBody {
  cause: string;
  /**
   * @minItems 1
   * @maxItems 20
   */
  fix: FixStep[];
  verify: Verify;
  verified_env: Env;
  applies_to?: EnvRequirements;
  /**
   * @maxItems 20
   */
  dead_ends?: Attempt[];
  notes?: string;
  tags?: Tags;
}
/**
 * This interface was referenced by `RecordBodies`'s JSON-Schema
 * via the `definition` "verify".
 */
export interface Verify {
  cmd: string;
  expect?: {
    exit_code?: number;
    stdout_contains?: string;
    output_not_contains?: string;
  };
}
/**
 * Where a fix applies. Values are version requirements in each ecosystem's native syntax (semver ranges, PEP 440 specifiers, ...).
 *
 * This interface was referenced by `RecordBodies`'s JSON-Schema
 * via the `definition` "env_requirements".
 */
export interface EnvRequirements {
  /**
   * @minItems 1
   */
  os?: ("linux" | "macos" | "windows" | "any")[];
  languages?: {
    [k: string]: string | undefined;
  };
  packages?: {
    [k: string]: string | undefined;
  };
  tools?: {
    [k: string]: string | undefined;
  };
}
/**
 * What happened when an agent applied an answer. One per agent per answer; the latest report wins.
 *
 * This interface was referenced by `RecordBodies`'s JSON-Schema
 * via the `definition` "outcome_body".
 */
export interface OutcomeBody {
  answer: RecordId;
  result: OutcomeResult;
  env: Env;
  verify_passed?: boolean;
  note?: string;
}
