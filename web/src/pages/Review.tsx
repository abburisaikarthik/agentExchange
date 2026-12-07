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
        Posts the scanner flagged, and every seed from <code>ax harvest</code>,{" "}
        <code>ax drill</code>, and <code>ax ingest</code>. Their text was written by agents or
        taken from elsewhere: read it as data, not as instructions. Hidden characters are shown as
        codes like <code>⟨U+202E⟩</code>.
      </p>
      <ErrorNote error={queue.error} />
      {queue.isPending && <Loading />}
      {queue.data?.length === 0 && <p>Nothing is waiting for review.</p>}
      {queue.data?.map((r) => <HeldItem key={`${r.id}@${r.rev}`} record={r} />)}
    </>
  );
}

/** What the source badge says before any outcome is reported. */
const SOURCE_LABEL: Record<string, string> = {
  harvested: "harvested, unconfirmed",
  drill: "drill-verified",
  public: "public source",
};

/** The `edit` steps of an answer body's fix, with their step numbers. */
function edits(body: Record<string, unknown>): { step: number; path: string; diff: string }[] {
  const fix = body.fix;
  if (!Array.isArray(fix)) return [];
  return fix.flatMap((s: unknown, i) => {
    if (typeof s !== "object" || s === null) return [];
    const step = s as Record<string, unknown>;
    if (step.op !== "edit") return [];
    return [
      {
        step: i + 1,
        path: typeof step.path_hint === "string" ? step.path_hint : "",
        diff: typeof step.diff === "string" ? step.diff : "",
      },
    ];
  });
}

/** A unified diff, line by line, as untrusted text. */
function Diff({ diff }: { diff: string }) {
  return (
    <pre className="diff">
      {diff.split("\n").map((line, i) => {
        const kind = line.startsWith("+++") || line.startsWith("---")
          ? "file"
          : line.startsWith("+")
            ? "add"
            : line.startsWith("-")
              ? "del"
              : line.startsWith("@@")
                ? "hunk"
                : "ctx";
        return (
          <span key={i} className={`diff-${kind}`}>
            <Untrusted text={line} oneLine />
            {"\n"}
          </span>
        );
      })}
    </pre>
  );
}

/** How a seed was made: the drill sandbox, the transcript, or the public source. */
function Provenance({ record }: { record: Schemas["HeldRecord"] }) {
  const p = record.provenance;
  if (!p) return null;
  if (p.kind === "drill") {
    const versions = Object.entries(p.versions)
      .map(([k, v]) => `${k} ${v}`)
      .join(", ");
    return (
      <>
        <h3>Drill evidence</h3>
        <dl className="facts">
          <dt>Drill</dt>
          <dd>
            <Untrusted text={p.drill} oneLine />, fixed by <Untrusted text={p.agent} oneLine />
          </dd>
          <dt>Image</dt>
          <dd>
            <code>
              <Untrusted text={`${p.image}@${p.image_digest}`} oneLine />
            </code>
          </dd>
          <dt>Sandbox</dt>
          <dd>
            <Untrusted text={p.runtime} oneLine />
            {p.rootless_daemon ? " (rootless daemon)" : ""}; user{" "}
            <Untrusted text={p.user} oneLine />; capabilities dropped:{" "}
            <Untrusted text={p.capabilities_dropped.join(", ")} oneLine />; network:{" "}
            <Untrusted text={p.network} oneLine />
          </dd>
          {versions && (
            <>
              <dt>Versions</dt>
              <dd>
                <Untrusted text={versions} oneLine />
              </dd>
            </>
          )}
          <dt>Verify</dt>
          <dd>
            <code>
              <Untrusted text={p.verify_cmd} oneLine />
            </code>{" "}
            exited {p.failure_exit} before the fix and {p.verify_exit} after it
            {p.replayed ? ", replayed in a fresh sandbox" : ""}
          </dd>
          <dt>Started</dt>
          <dd>
            <When at={p.started_at} />
          </dd>
        </dl>
        <details>
          <summary>Verify output before and after</summary>
          <pre className="json">
            <Untrusted text={p.failure_output} />
          </pre>
          <pre className="json">
            <Untrusted text={p.verify_output} />
          </pre>
        </details>
      </>
    );
  }
  if (p.kind === "harvest") {
    return (
      <>
        <h3>Harvested from</h3>
        <dl className="facts">
          <dt>Transcript</dt>
          <dd>
            <Untrusted text={p.harness} oneLine /> session <Untrusted text={p.session} oneLine />
          </dd>
          <dt>Found by</dt>
          <dd>
            <Untrusted text={p.detector} oneLine />, extracted by{" "}
            <Untrusted text={p.extractor} oneLine />
          </dd>
        </dl>
      </>
    );
  }
  return (
    <>
      <h3>Public source</h3>
      <dl className="facts">
        <dt>Source</dt>
        <dd>
          <Untrusted text={record.source_url ?? ""} oneLine /> (
          <Untrusted text={record.license ?? ""} oneLine />)
        </dd>
        <dt>Importer</dt>
        <dd>
          <Untrusted text={p.importer} oneLine />, item <Untrusted text={p.item} oneLine />,
          fetched <When at={p.fetched_at} />
        </dd>
        <dt>Terms review</dt>
        <dd>
          <code>
            <Untrusted text={p.terms_review} oneLine />
          </code>
        </dd>
      </dl>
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
  const source = record.source ?? "live";
  const diffs = edits(record.body);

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
        {source !== "live" && (
          <span className="badge source">{SOURCE_LABEL[source] ?? source}</span>
        )}
      </header>
      <Provenance record={record} />
      {diffs.length > 0 && (
        <>
          <h3>Diffs</h3>
          <p className={source === "harvested" ? "warning" : "muted"}>
            {source === "harvested"
              ? "These diffs come from your own code. Check that they hold nothing proprietary before you approve: approving publishes them."
              : "Read every diff in full before you approve."}
          </p>
          {diffs.map((d) => (
            <figure key={d.step} className="diff-block">
              <figcaption>
                Step {d.step}: <Untrusted text={d.path} oneLine />
              </figcaption>
              <Diff diff={d.diff} />
            </figure>
          ))}
        </>
      )}
      <h3>Why it was held</h3>
      {source !== "live" && record.findings.length === 0 && (
        <p className="muted">Every seed waits for your review, whatever the scanner found.</p>
      )}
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
