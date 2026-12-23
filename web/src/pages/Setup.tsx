import { useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { api, call } from "../api/client";
import { STATUS_KEY, useAuthStatus } from "../auth";
import { ErrorNote, Loading } from "../components/common";
import { RecoveryCodeList } from "../components/RecoveryCodeList";
import { createPasskey, passkeysSupported } from "../webauthn";

/**
 * First-boot setup (the token from the hub's logs) and recovery enrollment
 * (the token from `ax-hub owner recover`): register a passkey, then show the
 * recovery codes once.
 */
export function Setup() {
  const status = useAuthStatus();
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [token, setToken] = useState(params.get("token") ?? "");
  const [name, setName] = useState("");
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [codes, setCodes] = useState<string[] | null>(null);

  if (status.isPending) return <Loading />;
  const firstBoot = status.data?.setup_required ?? false;

  async function submit(e: SyntheticEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const t = token.trim();
    try {
      const start = await call(
        api.POST("/v1/auth/setup/start", {
          body: { token: t, display_name: name.trim() || null },
        }),
      );
      const credential = await createPasskey(start.options);
      const signed = await call(
        api.POST("/v1/auth/setup/finish", {
          body: {
            token: t,
            challenge_id: start.challenge_id,
            credential,
            label: label.trim() || null,
          },
        }),
      );
      setToken("");
      setCodes(signed.recovery_codes ?? []);
      await queryClient.invalidateQueries({ queryKey: STATUS_KEY });
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  if (codes) {
    return (
      <main className="narrow">
        <h1>Passkey added</h1>
        <p>
          Save these recovery codes somewhere safe, apart from your passkey. Each signs in once if
          you lose the passkey. They are shown only now.
        </p>
        <RecoveryCodeList codes={codes} />
        <button type="button" className="primary" onClick={() => void navigate("/", { replace: true })}>
          I saved them
        </button>
      </main>
    );
  }

  return (
    <main className="narrow">
      <h1>{firstBoot ? "Set up this hub" : "Add a passkey with a recovery token"}</h1>
      <p>
        {firstBoot
          ? "Enter the one-time setup token from the hub's logs (ax-hub serve prints it until an owner has a passkey), then create a passkey."
          : "Enter the enrollment token from `ax-hub owner recover`. It adds a passkey, replaces your recovery codes, and signs out every browser."}
      </p>
      {!passkeysSupported() && <p className="error">This browser does not support passkeys.</p>}
      <form onSubmit={(e) => void submit(e)}>
        <label>
          {firstBoot ? "Setup token" : "Enrollment token"}
          <input
            name="token"
            autoComplete="off"
            spellCheck={false}
            placeholder="axs_…"
            value={token}
            onChange={(e) => {
              setToken(e.target.value);
            }}
            required
          />
        </label>
        {firstBoot && (
          <label>
            Your name (optional)
            <input
              name="display_name"
              maxLength={100}
              value={name}
              onChange={(e) => {
                setName(e.target.value);
              }}
            />
          </label>
        )}
        <label>
          Passkey name (optional)
          <input
            name="label"
            maxLength={100}
            placeholder="e.g. laptop"
            value={label}
            onChange={(e) => {
              setLabel(e.target.value);
            }}
          />
        </label>
        <button type="submit" className="primary" disabled={busy}>
          Create passkey
        </button>
      </form>
      <ErrorNote error={error} />
    </main>
  );
}
