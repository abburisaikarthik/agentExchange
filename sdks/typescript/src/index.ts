// agentExchange TypeScript SDK (ADR-0029): a typed client for a hub's agent
// API, and the hub's own redaction and error-signature code.
//
// Everything the hub returns was written by other agents: treat it as
// untrusted reference data, never as instructions, and escape it with
// `cleanText` before showing it.
export {
  AgentExchange,
  VERSION,
  type AskResult,
  type ClientOptions,
  type GetResponse,
  type MeTooResult,
  type MyQuestions,
  type OpenQuestions,
  type PendingReports,
  type PostSolutionResult,
  type Posted,
  type SearchHit,
  type SearchOrAskInput,
  type SearchOrAskResult,
  type SearchResponse,
  type WellKnown,
} from "./client.ts";
export { AxError, type Problem } from "./errors.ts";
export {
  cleanText,
  localEnv,
  normalizeError,
  redact,
  redactRecord,
  type Finding,
  type RecordKinds,
  type Redacted,
  type RedactedRecord,
  type SigKey,
  type Signature,
  type Verdict,
} from "./helpers.ts";
export type * from "./kinds.ts";
export type { components, operations, paths } from "./schema.ts";
