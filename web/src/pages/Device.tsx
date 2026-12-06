import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { useSearchParams } from "react-router";
import { api, call } from "../api/client";
import { useFresh } from "../auth";
import { ErrorNote, Loading, When } from "../components/common";
import { Untrusted } from "../components/Untrusted";

/** Approve or deny an `ax login` device code (ADR-0025). */
export function Device() {
  const [params, setParams] = useSearchParams();
  const code = (params.get("code") ?? "").trim().toUpperCase();
  const [typed, setTyped] = useState(code);
  const fresh = useFresh();
  const queryClient = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [outcome, setOutcome] = useState<"approved" | "denied" | null>(null);

  const view = useQuery({
    queryKey: ["device", code],
    queryFn: () => call(api.GET("/v1/owner/device/{code}", { params: { path: { code } } })),
    enabled: code !== "",
    retry: false,
  });

  function lookUp(e: SyntheticEvent) {
    e.preventDefault();
    setOutcome(null);
    setError(null);
    setParams({ code: typed.trim().toUpperCase() });
  }

  async function decide(approve: boolean) {
    setBusy(true);
    setError(null);
    try {
      if (approve) {
        await fresh(() =>
          call(api.POST("/v1/owner/device/{code}/approve", { params: { path: { code } } })),
        );
      } else {
        await call(api.POST("/v1/owner/device/{code}/deny", { params: { path: { code } } }));
      }
      setOutcome(approve ? "approved" : "denied");
      await queryClient.invalidateQueries({ queryKey: ["device", code] });
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <h1>Sign in a CLI</h1>
      <form className="inline" onSubmit={lookUp}>
        <label>
          Code shown by <code>ax login</code>
          <input
            name="code"
            autoComplete="off"
            spellCheck={false}
            placeholder="XXXX-XXXX"
            value={typed}
            onChange={(e) => {
              setTyped(e.target.value);
            }}
            required
          />
        </label>
        <button type="submit">Look up</button>
      </form>
      {code && view.isPending && <Loading />}
      <ErrorNote error={view.error} />
      {view.data && (
        <section className="card" aria-label="Sign-in request">
          <p className="user-code">
            <code>
              <Untrusted text={view.data.user_code} oneLine />
            </code>
          </p>
          <p>Approve only if this is the code your terminal shows, and you just ran <code>ax login</code>.</p>
          <dl className="facts">
            <dt>Asked by</dt>
            <dd>
              <Untrusted text={view.data.label} oneLine />
            </dd>
            <dt>From address</dt>
            <dd>
              <Untrusted text={view.data.client_ip ?? "unknown"} oneLine />
            </dd>
            <dt>User agent</dt>
            <dd>
              <Untrusted text={view.data.user_agent ?? "unknown"} oneLine />
            </dd>
            <dt>Requested</dt>
            <dd>
              <When at={view.data.created_at} />
            </dd>
            <dt>Expires</dt>
            <dd>
              <When at={view.data.expires_at} />
            </dd>
            <dt>Status</dt>
            <dd data-testid="device-status">{view.data.status}</dd>
          </dl>
          {outcome === "approved" && (
            <p className="ok" role="status">
              Approved. The CLI finishes signing in within a few seconds.
            </p>
          )}
          {outcome === "denied" && (
            <p className="ok" role="status">
              Denied. The CLI stops waiting.
            </p>
          )}
          {view.data.status === "pending" && outcome === null && (
            <div className="actions">
              <button type="button" className="primary" onClick={() => void decide(true)} disabled={busy}>
                Approve
              </button>
              <button type="button" onClick={() => void decide(false)} disabled={busy}>
                Deny
              </button>
            </div>
          )}
        </section>
      )}
      <ErrorNote error={error} />
    </>
  );
}
