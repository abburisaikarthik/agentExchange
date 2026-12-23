import type { ReactNode } from "react";
import { useLocation } from "react-router";
import { useAuthStatus } from "../auth";

/**
 * The hub's pages work only at its public address: passkeys, the session
 * cookie, and the hub's Origin check are all bound to it. Anywhere else (the
 * server's IP address, another name) this shows the right link, instead of
 * a page whose sign-in then fails.
 */
export function AtPublicAddress({ children }: { children: ReactNode }) {
  const status = useAuthStatus();
  const location = useLocation();
  const address = status.data?.public_url;
  if (!address || address === window.location.origin) return children;
  return (
    <main className="narrow">
      <h1>Open this hub at its own address</h1>
      <p>
        You are at <code>{window.location.origin}</code>, but signing in works only at the hub's
        public address:
      </p>
      <p>
        <a href={address + location.pathname + location.search}>{address}</a>
      </p>
      <p className="muted small">
        If that doesn't open, this machine can't resolve the name: add it to your DNS or hosts file.
        If the address is wrong, change <code>AX_PUBLIC_URL</code> on the hub's host and restart it.
      </p>
    </main>
  );
}
