import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useState, type ReactNode } from "react";
import { api, call, message, needsReauth } from "./api/client";
import { getAssertion } from "./webauthn";

export const STATUS_KEY = ["auth-status"] as const;

/** Whether the hub needs setup, and who is signed in. */
export function useAuthStatus() {
  return useQuery({
    queryKey: STATUS_KEY,
    queryFn: () => call(api.GET("/v1/auth/status")),
    staleTime: 30_000,
  });
}

type Fresh = <T>(action: () => Promise<T>) => Promise<T>;

const FreshContext = createContext<Fresh | null>(null);

/**
 * `fresh(action)` runs an action that may need a recent passkey assertion
 * (ADR-0025): when the hub answers `reauth_required`, it asks for the
 * passkey and runs the action again.
 */
export function useFresh(): Fresh {
  const fresh = useContext(FreshContext);
  if (!fresh) throw new Error("useFresh outside ReauthProvider");
  return fresh;
}

interface Pending {
  resolve: () => void;
  reject: (e: Error) => void;
}

export function ReauthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [pending, setPending] = useState<Pending | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const fresh = useCallback<Fresh>(async (action) => {
    try {
      return await action();
    } catch (e) {
      if (!needsReauth(e)) throw e;
      await new Promise<void>((resolve, reject) => {
        setError(null);
        setPending({ resolve, reject });
      });
      return await action();
    }
  }, []);

  async function confirm() {
    if (!pending) return;
    setBusy(true);
    setError(null);
    try {
      const start = await call(api.POST("/v1/auth/reauth/start"));
      const credential = await getAssertion(start.options);
      await call(
        api.POST("/v1/auth/reauth/finish", {
          body: { challenge_id: start.challenge_id, credential },
        }),
      );
      await queryClient.invalidateQueries({ queryKey: STATUS_KEY });
      pending.resolve();
      setPending(null);
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }

  function cancel() {
    pending?.reject(new Error("Cancelled: this needs your passkey."));
    setPending(null);
  }

  return (
    <FreshContext.Provider value={fresh}>
      {children}
      {pending && (
        <div className="overlay">
          <div className="dialog" role="dialog" aria-modal="true" aria-labelledby="reauth-title">
            <h2 id="reauth-title">Confirm it's you</h2>
            <p>This action needs your passkey again (you last used it more than 5 minutes ago).</p>
            {error && (
              <p className="error" role="alert">
                {error}
              </p>
            )}
            <div className="actions">
              <button type="button" className="primary" onClick={() => void confirm()} disabled={busy}>
                Use passkey
              </button>
              <button type="button" onClick={cancel} disabled={busy}>
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}
    </FreshContext.Provider>
  );
}

/** Only relative paths on this origin, so `?next=` can't send the owner elsewhere. */
export function safeNext(next: string | null): string {
  if (!next?.startsWith("/") || next.startsWith("//") || next.startsWith("/\\")) return "/";
  return next;
}
