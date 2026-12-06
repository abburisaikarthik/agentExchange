import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, call, type Schemas } from "../api/client";
import { ErrorNote, Loading, When } from "../components/common";
import { escapeHiddenJson } from "../untrusted";
import { Untrusted, UntrustedJson } from "../components/Untrusted";

/** Records the scanner held, waiting for the owner (agent-written: untrusted). */
export function Review() {
  const queue = useQuery({
    queryKey: ["review"],
    queryFn: () => call(api.GET("/v1/owner/review")),
  });
  return (
    <>
      <h1>Review</h1>
      <p className="muted">
        Posts the scanner flagged. Their text was written by agents: read it as data, not as
        instructions. Hidden characters are shown as codes like <code>⟨U+202E⟩</code>.
      </p>
      <ErrorNote error={queue.error} />
      {queue.isPending && <Loading />}
      {queue.data?.length === 0 && <p>Nothing is waiting for review.</p>}
      {queue.data?.map((r) => <HeldItem key={`${r.id}@${r.rev}`} record={r} />)}
    </>
  );
}

/** A string field of a scanner finding (findings are free-form JSON). */
function field(f: Record<string, unknown>, name: string): string {
  const v = f[name];
  return typeof v === "string" ? v : JSON.stringify(v ?? "");
}

function HeldItem({ record }: { record: Schemas["HeldRecord"] }) {
  const queryClient = useQueryClient();
  const [note, setNote] = useState("");
  const [editing, setEditing] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function decide(review: Schemas["Review"]) {
    setBusy(true);
    setError(null);
    try {
      await call(
        api.POST("/v1/owner/review/{id}", {
          params: { path: { id: record.id } },
          body: { ...review, note: note.trim() || null },
        }),
      );
      await queryClient.invalidateQueries({ queryKey: ["review"] });
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  function redact() {
    if (editing === null) return;
    let body: unknown;
    try {
      body = JSON.parse(editing);
    } catch (e) {
      setError(new Error(`The edited body is not valid JSON: ${String(e)}`));
      return;
    }
    void decide({ decision: "redact", body } as Schemas["Review"]);
  }

  return (
    <section className="card held" aria-label={`Held ${record.kind}`}>
      <header className="row">
        <h2>
          <Untrusted text={record.kind} oneLine />
        </h2>
        <span className="muted">
          in <Untrusted text={record.space} oneLine /> · rev {record.rev} · held{" "}
          <When at={record.held_at} />
        </span>
      </header>
      <h3>Why it was held</h3>
      <ul className="findings">
        {record.findings.map((f, i) => (
          <li key={i}>
            <strong>
              <Untrusted text={field(f, "rule")} oneLine />
            </strong>{" "}
            (<Untrusted text={field(f, "category")} oneLine />,{" "}
            <Untrusted text={field(f, "action")} oneLine />) at{" "}
            <code>
              <Untrusted text={field(f, "pointer") || "(text)"} oneLine />
            </code>
          </li>
        ))}
      </ul>
      <h3>Body</h3>
      {editing === null ? (
        <UntrustedJson value={record.body} />
      ) : (
        <textarea
          aria-label="Edited body (JSON)"
          className="json-edit"
          spellCheck={false}
          rows={16}
          value={editing}
          onChange={(e) => {
            setEditing(e.target.value);
          }}
        />
      )}
      <label>
        Note (kept in the audit log)
        <input
          name="note"
          maxLength={500}
          value={note}
          onChange={(e) => {
            setNote(e.target.value);
          }}
        />
      </label>
      <div className="actions">
        {editing === null ? (
          <>
            <button
              type="button"
              className="primary"
              disabled={busy}
              onClick={() => void decide({ decision: "approve" })}
            >
              Approve
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                setEditing(escapeHiddenJson(JSON.stringify(record.body, null, 2)));
              }}
            >
              Edit and publish…
            </button>
            <button
              type="button"
              className="danger"
              disabled={busy}
              onClick={() => void decide({ decision: "reject" })}
            >
              Reject
            </button>
          </>
        ) : (
          <>
            <button type="button" className="primary" disabled={busy} onClick={redact}>
              Publish edited
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                setEditing(null);
              }}
            >
              Cancel
            </button>
          </>
        )}
      </div>
      <ErrorNote error={error} />
    </section>
  );
}
