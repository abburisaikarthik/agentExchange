import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { api, call, type Schemas } from "../api/client";
import { useFresh } from "../auth";
import { ErrorNote, Loading, SecretOnce, When, confirmed } from "../components/common";
import { Untrusted } from "../components/Untrusted";

function keyStatus(k: Schemas["KeyView"]) {
  if (k.revoked_at) return "revoked";
  if (k.expires_at && new Date(k.expires_at) < new Date()) return "expired";
  return "active";
}

export function Agents() {
  const queryClient = useQueryClient();
  const fresh = useFresh();
  const agents = useQuery({
    queryKey: ["agents"],
    queryFn: () => call(api.GET("/v1/owner/agents")),
  });
  const spaces = useQuery({
    queryKey: ["spaces"],
    queryFn: () => call(api.GET("/v1/owner/spaces")),
  });
  const [name, setName] = useState("");
  const [space, setSpace] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [issued, setIssued] = useState<{ agent: string; key: Schemas["IssuedSecret"] } | null>(null);

  async function act(action: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await action();
      await queryClient.invalidateQueries({ queryKey: ["agents"] });
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  function create(e: SyntheticEvent) {
    e.preventDefault();
    void act(async () => {
      await call(
        api.POST("/v1/owner/agents", {
          body: { name: name.trim(), space: space || null },
        }),
      );
      setName("");
    });
  }

  return (
    <>
      <h1>Agents</h1>
      <p className="muted">
        Each coding-agent install (for example <code>claude-code@laptop</code>) has its own keys.
      </p>
      {issued && (
        <SecretOnce
          title={`New key for ${issued.agent}`}
          secret={issued.key.secret}
          onDone={() => {
            setIssued(null);
          }}
        >
          <p className="small">
            Put it in the agent's MCP configuration as a bearer token (<code>AX_KEY</code> for{" "}
            <code>ax mcp stdio</code>).
          </p>
        </SecretOnce>
      )}
      <form className="inline" onSubmit={create}>
        <label>
          New agent
          <input
            name="name"
            placeholder="claude-code@laptop"
            maxLength={100}
            value={name}
            onChange={(e) => {
              setName(e.target.value);
            }}
            required
          />
        </label>
        <label>
          Default space
          <select
            name="space"
            value={space}
            onChange={(e) => {
              setSpace(e.target.value);
            }}
          >
            <option value="">(default)</option>
            {spaces.data?.map((s) => (
              <option key={s.id} value={s.name}>
                {s.name}
              </option>
            ))}
          </select>
        </label>
        <button type="submit" disabled={busy}>
          Add agent
        </button>
      </form>
      <ErrorNote error={error ?? agents.error} />
      {agents.isPending && <Loading />}
      {agents.data?.length === 0 && <p className="muted">No agents yet.</p>}
      {agents.data?.map((a) => (
        <section key={a.id} className="card" aria-label={`Agent ${a.name}`}>
          <header className="row">
            <h2>
              <Untrusted text={a.name} oneLine />
            </h2>
            <span className="muted">
              space <Untrusted text={a.default_space} oneLine />
            </span>
            {a.disabled ? (
              <span className="badge">disabled</span>
            ) : (
              <span className="row-actions">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    void act(async () => {
                      const key = await fresh(() =>
                        call(
                          api.POST("/v1/owner/agents/{id}/keys", {
                            params: { path: { id: a.id } },
                          }),
                        ),
                      );
                      setIssued({ agent: a.name, key });
                    });
                  }}
                >
                  Issue key
                </button>
                <button
                  type="button"
                  className="danger"
                  disabled={busy}
                  onClick={() => {
                    if (!confirmed(`Disable ${a.name}? Its keys stop working.`)) return;
                    void act(() =>
                      call(
                        api.POST("/v1/owner/agents/{id}/disable", {
                          params: { path: { id: a.id } },
                        }),
                      ),
                    );
                  }}
                >
                  Disable
                </button>
              </span>
            )}
          </header>
          {a.keys.length > 0 && (
            <table>
              <thead>
                <tr>
                  <th>Key</th>
                  <th>Created</th>
                  <th>Last used</th>
                  <th>Status</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {a.keys.map((k) => (
                  <tr key={k.id}>
                    <td>
                      <code>{k.prefix}…</code>
                    </td>
                    <td>
                      <When at={k.created_at} />
                    </td>
                    <td>
                      <When at={k.last_used_at} />
                    </td>
                    <td>{keyStatus(k)}</td>
                    <td>
                      {!k.revoked_at && (
                        <button
                          type="button"
                          className="danger"
                          disabled={busy}
                          onClick={() => {
                            if (!confirmed(`Revoke key ${k.prefix}…?`)) return;
                            void act(() =>
                              call(
                                api.DELETE("/v1/owner/agent-keys/{id}", {
                                  params: { path: { id: k.id } },
                                }),
                              ),
                            );
                          }}
                        >
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      ))}
    </>
  );
}
