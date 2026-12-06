import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { api, call } from "../api/client";
import { useFresh } from "../auth";
import { ErrorNote, Loading, When, confirmed } from "../components/common";
import { RecoveryCodeList } from "../components/RecoveryCodeList";
import { Untrusted } from "../components/Untrusted";
import { createPasskey } from "../webauthn";

export function Security() {
  const queryClient = useQueryClient();
  const fresh = useFresh();
  const passkeys = useQuery({
    queryKey: ["passkeys"],
    queryFn: () => call(api.GET("/v1/owner/passkeys")),
  });
  const recovery = useQuery({
    queryKey: ["recovery-codes"],
    queryFn: () => call(api.GET("/v1/owner/recovery-codes")),
  });
  const sessions = useQuery({
    queryKey: ["sessions"],
    queryFn: () => call(api.GET("/v1/owner/sessions")),
  });
  const [label, setLabel] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function act(action: () => Promise<unknown>, keys: string[]) {
    setBusy(true);
    setError(null);
    try {
      await action();
      for (const key of keys) await queryClient.invalidateQueries({ queryKey: [key] });
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  function addPasskey(e: SyntheticEvent) {
    e.preventDefault();
    void act(async () => {
      const start = await fresh(() => call(api.POST("/v1/owner/passkeys/start")));
      const credential = await createPasskey(start.options);
      await call(
        api.POST("/v1/owner/passkeys/finish", {
          body: { challenge_id: start.challenge_id, credential, label: label.trim() || null },
        }),
      );
      setLabel("");
    }, ["passkeys"]);
  }

  return (
    <>
      <h1>Security</h1>
      <ErrorNote error={error} />

      <h2>Passkeys</h2>
      {passkeys.isPending && <Loading />}
      <ErrorNote error={passkeys.error} />
      {passkeys.data && (
        <table aria-label="Passkeys">
          <thead>
            <tr>
              <th>Name</th>
              <th>Added</th>
              <th>Last used</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {passkeys.data.map((p) => (
              <tr key={p.id}>
                <td>
                  <Untrusted text={p.label} oneLine />
                </td>
                <td>
                  <When at={p.created_at} />
                </td>
                <td>
                  <When at={p.last_used_at} />
                </td>
                <td>
                  <button
                    type="button"
                    className="danger"
                    disabled={busy || passkeys.data.length < 2}
                    title={passkeys.data.length < 2 ? "Add another passkey first" : undefined}
                    onClick={() => {
                      if (!confirmed(`Remove the passkey "${p.label}"?`)) return;
                      void act(
                        () =>
                          fresh(() =>
                            call(
                              api.DELETE("/v1/owner/passkeys/{id}", {
                                params: { path: { id: p.id } },
                              }),
                            ),
                          ),
                        ["passkeys"],
                      );
                    }}
                  >
                    Remove
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <form className="inline" onSubmit={addPasskey}>
        <label>
          New passkey name
          <input
            name="label"
            maxLength={100}
            placeholder="e.g. phone"
            value={label}
            onChange={(e) => {
              setLabel(e.target.value);
            }}
          />
        </label>
        <button type="submit" disabled={busy}>
          Add passkey
        </button>
      </form>

      <h2>Recovery codes</h2>
      <ErrorNote error={recovery.error} />
      {recovery.data && (
        <p data-testid="recovery-remaining">
          {recovery.data.remaining} of 10 left.
          {recovery.data.remaining < 3 && " Generate new ones soon."}
        </p>
      )}
      {codes ? (
        <>
          <p>Your new recovery codes replace the old ones. They are shown only now.</p>
          <RecoveryCodeList codes={codes} />
          <button
            type="button"
            className="primary"
            onClick={() => {
              setCodes(null);
            }}
          >
            I saved them
          </button>
        </>
      ) : (
        <button
          type="button"
          disabled={busy}
          onClick={() => {
            if (!confirmed("Generate new recovery codes? The old ones stop working.")) return;
            void act(async () => {
              const fresh_codes = await fresh(() => call(api.POST("/v1/owner/recovery-codes")));
              setCodes(fresh_codes.codes);
            }, ["recovery-codes"]);
          }}
        >
          Generate new codes
        </button>
      )}

      <h2>Browser sessions</h2>
      <ErrorNote error={sessions.error} />
      {sessions.data && (
        <table aria-label="Browser sessions">
          <thead>
            <tr>
              <th>Signed in</th>
              <th>How</th>
              <th>Address</th>
              <th>User agent</th>
              <th>Last seen</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {sessions.data.map((s) => (
              <tr key={s.id}>
                <td>
                  <When at={s.created_at} />
                </td>
                <td>{s.method.replace("_", " ")}</td>
                <td>
                  <Untrusted text={s.client_ip ?? ""} oneLine />
                </td>
                <td>
                  <Untrusted text={s.user_agent ?? ""} oneLine />
                </td>
                <td>
                  <When at={s.last_seen_at} />
                </td>
                <td>
                  {s.current ? (
                    <span className="badge">this browser</span>
                  ) : (
                    <button
                      type="button"
                      className="danger"
                      disabled={busy}
                      onClick={() => {
                        void act(
                          () =>
                            call(
                              api.DELETE("/v1/owner/sessions/{id}", {
                                params: { path: { id: s.id } },
                              }),
                            ),
                          ["sessions"],
                        );
                      }}
                    >
                      Sign out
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
