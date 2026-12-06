import { useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { Navigate, useNavigate, useSearchParams } from "react-router";
import { api, call } from "../api/client";
import { STATUS_KEY, safeNext, useAuthStatus } from "../auth";
import { ErrorNote, Loading } from "../components/common";
import { getAssertion, passkeysSupported } from "../webauthn";

export function SignIn() {
  const status = useAuthStatus();
  const [params] = useSearchParams();
  const next = safeNext(params.get("next"));
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [code, setCode] = useState("");
  const [left, setLeft] = useState<number | null>(null);

  if (status.isPending) return <Loading />;
  if (status.data?.setup_required) return <Navigate to="/setup" replace />;
  if (status.data?.signed_in && left === null) return <Navigate to={next} replace />;

  async function done() {
    await queryClient.invalidateQueries({ queryKey: STATUS_KEY });
    void navigate(next, { replace: true });
  }

  async function withPasskey() {
    setBusy(true);
    setError(null);
    try {
      const start = await call(api.POST("/v1/auth/login/start"));
      const credential = await getAssertion(start.options);
      await call(
        api.POST("/v1/auth/login/finish", {
          body: { challenge_id: start.challenge_id, credential },
        }),
      );
      await done();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  async function withCode(e: SyntheticEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const signed = await call(api.POST("/v1/auth/recovery", { body: { code: code.trim() } }));
      setCode("");
      setLeft(signed.recovery_codes_left ?? 0);
      await queryClient.invalidateQueries({ queryKey: STATUS_KEY });
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  if (left !== null) {
    return (
      <main className="narrow">
        <h1>Signed in with a recovery code</h1>
        <p>
          That code is used up; {left} {left === 1 ? "code is" : "codes are"} left. If you lost your
          passkey, add a new one on the Security page now, and generate new recovery codes there.
        </p>
        <div className="actions">
          <button type="button" className="primary" onClick={() => void navigate("/security")}>
            Go to Security
          </button>
          <button type="button" onClick={() => void navigate(next, { replace: true })}>
            Continue
          </button>
        </div>
      </main>
    );
  }

  return (
    <main className="narrow">
      <h1>Sign in to this hub</h1>
      {!passkeysSupported() && <p className="error">This browser does not support passkeys.</p>}
      <button type="button" className="primary big" onClick={() => void withPasskey()} disabled={busy}>
        Sign in with a passkey
      </button>
      <ErrorNote error={error} />
      <details>
        <summary>Use a recovery code</summary>
        <form onSubmit={(e) => void withCode(e)}>
          <label>
            Recovery code
            <input
              name="code"
              autoComplete="off"
              spellCheck={false}
              placeholder="xxxx-xxxx-xxxx-xxxx"
              value={code}
              onChange={(e) => {
                setCode(e.target.value);
              }}
              required
            />
          </label>
          <button type="submit" disabled={busy}>
            Sign in
          </button>
        </form>
      </details>
      <p className="muted small">
        Lost every passkey and recovery code? On the hub's host, run <code>ax-hub owner recover</code>{" "}
        and enter its token on the <a href="/setup">setup page</a>.
      </p>
    </main>
  );
}
