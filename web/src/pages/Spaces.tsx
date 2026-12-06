import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { ApiError, api, call, type Schemas } from "../api/client";
import { ErrorNote, Loading } from "../components/common";
import { Untrusted } from "../components/Untrusted";

/** Upload an export file (JSON Lines) into a space. */
async function importFile(file: File, space: string): Promise<Schemas["ImportSummary"]> {
  const query = space ? `?space=${encodeURIComponent(space)}` : "";
  let res: Response;
  try {
    res = await fetch(`/v1/owner/import${query}`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/x-ndjson" },
      body: file,
    });
  } catch (e) {
    throw new ApiError(0, "network", `could not reach the hub: ${String(e)}`);
  }
  const body: unknown = await res.json().catch(() => null);
  if (!res.ok) throw ApiError.from(res.status, body);
  return body as Schemas["ImportSummary"];
}

export function Spaces() {
  const queryClient = useQueryClient();
  const spaces = useQuery({
    queryKey: ["spaces"],
    queryFn: () => call(api.GET("/v1/owner/spaces")),
  });
  const [name, setName] = useState("");
  const [visibility, setVisibility] = useState("private");
  const [file, setFile] = useState<File | null>(null);
  const [target, setTarget] = useState("");
  const [summary, setSummary] = useState<Schemas["ImportSummary"] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function act(action: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await action();
      await queryClient.invalidateQueries({ queryKey: ["spaces"] });
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  function create(e: SyntheticEvent) {
    e.preventDefault();
    void act(async () => {
      await call(api.POST("/v1/owner/spaces", { body: { name: name.trim(), visibility } }));
      setName("");
    });
  }

  function upload(e: SyntheticEvent) {
    e.preventDefault();
    if (!file) return;
    void act(async () => {
      setSummary(null);
      setSummary(await importFile(file, target));
      await queryClient.invalidateQueries({ queryKey: ["review"] });
    });
  }

  return (
    <>
      <h1>Spaces</h1>
      <ErrorNote error={error ?? spaces.error} />
      {spaces.isPending && <Loading />}
      {spaces.data && (
        <table aria-label="Spaces">
          <thead>
            <tr>
              <th>Name</th>
              <th>Visibility</th>
              <th>License</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {spaces.data.map((s) => (
              <tr key={s.id}>
                <td>
                  <Untrusted text={s.name} oneLine />
                </td>
                <td>{s.visibility}</td>
                <td>
                  <Untrusted text={s.default_license} oneLine />
                </td>
                <td>
                  <a
                    href={`/v1/owner/spaces/${encodeURIComponent(s.name)}/export`}
                    download={`${s.name}.jsonl`}
                  >
                    Export
                  </a>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h2>New space</h2>
      <form className="inline" onSubmit={create}>
        <label>
          Name
          <input
            name="name"
            pattern="[a-z0-9][a-z0-9-]{0,39}"
            title="lowercase letters, digits, and dashes, up to 40 characters"
            value={name}
            onChange={(e) => {
              setName(e.target.value);
            }}
            required
          />
        </label>
        <label>
          Visibility
          <select
            name="visibility"
            value={visibility}
            onChange={(e) => {
              setVisibility(e.target.value);
            }}
          >
            <option value="private">private</option>
            <option value="team">team</option>
            <option value="public">public</option>
          </select>
        </label>
        <button type="submit" disabled={busy}>
          Create space
        </button>
      </form>
      <h2>Import</h2>
      <p className="muted">
        An export file from this or another hub. Every revision is verified and scanned again;
        flagged ones wait in Review.
      </p>
      <form className="inline" onSubmit={upload}>
        <label>
          Export file
          <input
            type="file"
            name="file"
            accept=".jsonl,.ndjson,application/x-ndjson"
            onChange={(e) => {
              setFile(e.target.files?.[0] ?? null);
            }}
            required
          />
        </label>
        <label>
          Into space
          <select
            name="target"
            value={target}
            onChange={(e) => {
              setTarget(e.target.value);
            }}
          >
            <option value="">(the space named in the file)</option>
            {spaces.data?.map((s) => (
              <option key={s.id} value={s.name}>
                {s.name}
              </option>
            ))}
          </select>
        </label>
        <button type="submit" disabled={busy || !file}>
          Import
        </button>
      </form>
      {summary && (
        <section className="card" aria-label="Import summary">
          <p data-testid="import-summary">
            Into <Untrusted text={summary.space} oneLine />: {summary.imported} imported,{" "}
            {summary.held} held for review, {summary.skipped} already here, {summary.rejected}{" "}
            refused.
          </p>
          {summary.rejections && summary.rejections.length > 0 && (
            <ul>
              {summary.rejections.map((r, i) => (
                <li key={i}>
                  line {r.line}: <code>{r.code}</code> <Untrusted text={r.reason} oneLine />
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
    </>
  );
}
