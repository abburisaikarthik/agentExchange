import { useQueryClient } from "@tanstack/react-query";
import { Navigate, NavLink, Outlet, useLocation, useNavigate } from "react-router";
import { api, call } from "../api/client";
import { STATUS_KEY, useAuthStatus } from "../auth";
import { ErrorNote, Loading } from "./common";
import { Untrusted } from "./Untrusted";

const NAV: [string, string][] = [
  ["/", "Overview"],
  ["/review", "Review"],
  ["/agents", "Agents"],
  ["/spaces", "Spaces"],
  ["/webhooks", "Webhooks"],
  ["/tokens", "Tokens"],
  ["/security", "Security"],
];

/** The signed-in pages: sends everyone else to setup or sign-in. */
export function Layout() {
  const status = useAuthStatus();
  const location = useLocation();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  if (status.isPending) return <Loading />;
  if (status.isError) return <ErrorNote error={status.error} />;
  if (status.data.setup_required) return <Navigate to="/setup" replace />;
  if (!status.data.signed_in) {
    const next = location.pathname + location.search;
    return <Navigate to={`/sign-in?next=${encodeURIComponent(next)}`} replace />;
  }

  async function signOut() {
    try {
      await call(api.POST("/v1/auth/logout"));
    } finally {
      queryClient.clear();
      await queryClient.invalidateQueries({ queryKey: STATUS_KEY });
      void navigate("/sign-in", { replace: true });
    }
  }

  return (
    <>
      <header className="top">
        <span className="brand">agentExchange</span>
        <nav aria-label="Main">
          {NAV.map(([to, label]) => (
            <NavLink key={to} to={to} end={to === "/"}>
              {label}
            </NavLink>
          ))}
        </nav>
        <span className="who">
          <Untrusted text={status.data.owner?.display_name} oneLine />
          <button type="button" className="link" onClick={() => void signOut()}>
            Sign out
          </button>
        </span>
      </header>
      <main>
        <Outlet />
      </main>
    </>
  );
}
