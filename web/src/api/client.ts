import createClient from "openapi-fetch";
import type { components, paths } from "./schema";

export type Schemas = components["schemas"];

/** The hub's API on this origin; the session cookie rides along. */
export const api = createClient<paths>({
  baseUrl: globalThis.location.origin,
  credentials: "same-origin",
  // Looked up per call, so tests can stub it.
  fetch: (request) => globalThis.fetch(request),
});

/** A problem document (RFC 9457) from the hub, or a transport failure. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly detail: string | undefined;

  constructor(status: number, code: string, message: string, detail?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.detail = detail;
  }

  static from(status: number, body: unknown): ApiError {
    if (body && typeof body === "object" && "code" in body) {
      const p = body as Partial<Schemas["Problem"]>;
      const message = p.detail ?? p.title ?? `request failed (${status})`;
      return new ApiError(status, p.code ?? "unknown", message, p.detail);
    }
    return new ApiError(status, "unknown", `request failed (${status})`);
  }
}

/** Whether an error is the hub asking for a fresh passkey assertion. */
export function needsReauth(e: unknown): boolean {
  return e instanceof ApiError && e.code === "reauth_required";
}

/** Await an `openapi-fetch` call: its data, or an [`ApiError`]. */
export async function call<T>(
  request: Promise<{ data?: T; error?: unknown; response: Response }>,
): Promise<T> {
  let result: { data?: T; error?: unknown; response: Response };
  try {
    result = await request;
  } catch (e) {
    throw new ApiError(0, "network", `could not reach the hub: ${String(e)}`);
  }
  const { data, error, response } = result;
  if (error !== undefined || !response.ok) {
    throw ApiError.from(response.status, error);
  }
  return data as T;
}

/** A user-facing message for any error. */
export function message(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof DOMException && e.name === "NotAllowedError") {
    return "The passkey prompt was cancelled or timed out.";
  }
  if (e instanceof Error) return e.message;
  return String(e);
}
