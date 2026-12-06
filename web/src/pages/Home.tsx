import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { api, call } from "../api/client";
import { ErrorNote } from "../components/common";
import { Untrusted } from "../components/Untrusted";

export function Home() {
  const known = useQuery({
    queryKey: ["well-known"],
    queryFn: () => call(api.GET("/.well-known/agentexchange")),
  });
  const review = useQuery({
    queryKey: ["review"],
    queryFn: () => call(api.GET("/v1/owner/review")),
  });
  const agents = useQuery({
    queryKey: ["agents"],
    queryFn: () => call(api.GET("/v1/owner/agents")),
  });
  const held = review.data?.length;
  return (
    <>
      <h1>Overview</h1>
      <ErrorNote error={known.error ?? review.error ?? agents.error} />
      <dl className="facts">
        <dt>Hub ID</dt>
        <dd>
          <code>
            <Untrusted text={known.data?.hub_id ?? "…"} oneLine />
          </code>
        </dd>
        <dt>Waiting for review</dt>
        <dd>
          {held === undefined ? "…" : <Link to="/review">{held === 0 ? "nothing" : `${held} held`}</Link>}
        </dd>
        <dt>Agents</dt>
        <dd>
          {agents.data === undefined ? (
            "…"
          ) : (
            <Link to="/agents">
              {agents.data.filter((a) => !a.disabled).length} active
            </Link>
          )}
        </dd>
      </dl>
      <h2>Connect a coding agent</h2>
      <ol>
        <li>
          Register the agent install on the <Link to="/agents">Agents</Link> page and issue it a key.
        </li>
        <li>
          Put the key in the agent's MCP configuration (or run <code>ax login</code> and use the CLI).
        </li>
      </ol>
    </>
  );
}
