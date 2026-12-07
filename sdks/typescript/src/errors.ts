import type { components } from "./schema.ts";

/** An RFC 9457 problem document with the hub's stable `code`. */
export type Problem = components["schemas"]["Problem"];

/**
 * What went wrong talking to the hub:
 * - `api`: the hub answered with a problem document (`problem`, `code`);
 * - `unexpected`: it answered with something else, or too much;
 * - `transport`: it could not be reached, or took longer than the timeout.
 *
 * `message` and `problem` hold hub-supplied text: escape them with
 * `cleanText` before showing them.
 */
export class AxError extends Error {
  override readonly name = "AxError";
  readonly kind: "api" | "unexpected" | "transport";
  /** HTTP status, or 0 for a transport failure. */
  readonly status: number;
  /** The problem document, for `api` errors. */
  readonly problem: Problem | undefined;

  constructor(
    kind: AxError["kind"],
    status: number,
    message: string,
    problem?: Problem,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.kind = kind;
    this.status = status;
    this.problem = problem;
  }

  /** The problem's stable code (`not_found`, `forbidden`, ...), if any. */
  get code(): string | undefined {
    return this.problem?.code;
  }
}
