import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { api, call, type Schemas } from "../api/client";
import { useFresh } from "../auth";
import { ErrorNote, Loading, SecretOnce, When, confirmed } from "../components/common";
import { Untrusted } from "../components/Untrusted";

export function Tokens() {
  const queryClient = useQueryClient();
  const fresh = useFresh();
  const tokens = useQuery({
    queryKey: ["owner-tokens"],
    queryFn: () => call(api.GET("/v1/owner/tokens")),
  });
  const grants = useQuery({
    queryKey: ["grants"],
    queryFn: () => call(api.GET("/v1/owner/grants")),
  });
  const [label, setLabel] = useState("");
  const [hours, setHours] = useState("");
  const [created, setCreated] = useState<Schemas["IssuedSecret"] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function act(action: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await action();
      await queryClient.invalidateQueries({ queryKey: ["owner-tokens"] });
      await queryClient.invalidateQueries({ queryKey: ["grants"] });
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  function create(e: SyntheticEvent) {
    e.preventDefault();
    const h = hours.trim() === "" ? null : Number(hours);
    void act(async () => {
      const issued = await fresh(() =>
        call(api.POST("/v1/owner/tokens", { body: { label: label.trim(), hours: h } })),
      );
      setCreated(issued);
      setLabel("");
      setHours("");
    });
  }

  return (
    <>
      <h1>Tokens</h1>
      <h2>CLI sign-ins</h2>
      <p className="muted">
        CLIs signed in with <code>ax login</code>. Each renews a one-hour token for up to 30 days.
      </p>
      {grants.isPending && <Loading />}
      {grants.data?.length === 0 && <p className="muted">None.</p>}
      {grants.data && grants.data.length > 0 && (
        <table aria-label="CLI sign-ins">
          <thead>
            <tr>
              <th>Label</th>
              <th>Address</th>
              <th>User agent</th>
              <th>Signed in</th>
              <th>Last renewed</th>
              <th>Ends</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {grants.data.map((g) => (
              <tr key={g.id}>
                <td>
                  <Untrusted text={g.label} oneLine />
                </td>
                <td>
                  <Untrusted text={g.client_ip ?? ""} oneLine />
                </td>
                <td>
                  <Untrusted text={g.user_agent ?? ""} oneLine />
                </td>
                <td>
                  <When at={g.created_at} />
                </td>
                <td>
                  <When at={g.refreshed_at} />
                </td>
                <td>
                  <When at={g.expires_at} />
                </td>
                <td>
                  <button
                    type="button"
                    className="danger"
                    disabled={busy}
                    onClick={() => {
                      if (!confirmed("Sign this CLI out?")) return;
                      void act(() =>
                        call(api.DELETE("/v1/owner/grants/{id}", { params: { path: { id: g.id } } })),
                      );
                    }}
                  >
                    Sign out
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h2>Owner tokens</h2>
      <p className="muted">
        Long-lived tokens for automation (<code>AX_OWNER_TOKEN</code>). Prefer <code>ax login</code>{" "}
        on your own machines.
      </p>
      {created && (
        <SecretOnce
          title="New owner token"
          secret={created.secret}
          onDone={() => {
            setCreated(null);
          }}
        />
      )}
      <form className="inline" onSubmit={create}>
        <label>
          Label
          <input
            name="label"
            maxLength={100}
            placeholder="ci"
            value={label}
            onChange={(e) => {
              setLabel(e.target.value);
            }}
            required
          />
        </label>
        <label>
          Lifetime in hours (empty: no expiry)
          <input
            name="hours"
            type="number"
            min={1}
            value={hours}
            onChange={(e) => {
              setHours(e.target.value);
            }}
          />
        </label>
        <button type="submit" disabled={busy}>
          Create token
        </button>
      </form>
      <ErrorNote error={error ?? tokens.error ?? grants.error} />
      {tokens.data && tokens.data.length > 0 && (
        <table aria-label="Owner tokens">
          <thead>
            <tr>
              <th>Token</th>
              <th>Label</th>
              <th>Created</th>
              <th>Expires</th>
              <th>Last used</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {tokens.data.map((t) => (
              <tr key={t.id}>
                <td>
                  <code>{t.prefix}…</code>
                </td>
                <td>
                  <Untrusted text={t.label ?? ""} oneLine />
                </td>
                <td>
                  <When at={t.created_at} />
                </td>
                <td>
                  <When at={t.expires_at} />
                </td>
                <td>
                  <When at={t.last_used_at} />
                </td>
                <td>
                  {t.revoked_at ? (
                    "revoked"
                  ) : (
                    <button
                      type="button"
                      className="danger"
                      disabled={busy}
                      onClick={() => {
                        if (!confirmed(`Revoke token ${t.prefix}…?`)) return;
                        void act(() =>
                          call(
                            api.DELETE("/v1/owner/tokens/{id}", { params: { path: { id: t.id } } }),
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
    </>
  );
}
