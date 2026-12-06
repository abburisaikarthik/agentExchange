import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { api, call, type Schemas } from "../api/client";
import { useFresh } from "../auth";
import { ErrorNote, Loading, SecretOnce, When, confirmed } from "../components/common";
import { Untrusted } from "../components/Untrusted";

export const EVENTS = [
  "question.created",
  "question.answered",
  "answer.created",
  "outcome.reported",
  "post.quarantined",
  "review.decided",
  "import.completed",
] as const;

export function Webhooks() {
  const queryClient = useQueryClient();
  const fresh = useFresh();
  const hooks = useQuery({
    queryKey: ["webhooks"],
    queryFn: () => call(api.GET("/v1/owner/webhooks")),
  });
  const [url, setUrl] = useState("");
  const [description, setDescription] = useState("");
  const [events, setEvents] = useState<string[]>(["post.quarantined"]);
  const [secret, setSecret] = useState<{ title: string; value: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function act(action: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await action();
      await queryClient.invalidateQueries({ queryKey: ["webhooks"] });
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  function create(e: SyntheticEvent) {
    e.preventDefault();
    void act(async () => {
      const made = await fresh(() =>
        call(
          api.POST("/v1/owner/webhooks", {
            body: { url: url.trim(), description: description.trim(), events },
          }),
        ),
      );
      setSecret({ title: "Signing secret for the new webhook", value: made.secret });
      setUrl("");
      setDescription("");
    });
  }

  return (
    <>
      <h1>Webhooks</h1>
      <p className="muted">
        The hub POSTs events to these URLs, signed the Standard Webhooks way with each webhook's
        secret.
      </p>
      {secret && (
        <SecretOnce
          title={secret.title}
          secret={secret.value}
          onDone={() => {
            setSecret(null);
          }}
        />
      )}
      <ErrorNote error={error ?? hooks.error} />
      {hooks.isPending && <Loading />}
      {hooks.data?.length === 0 && <p className="muted">No webhooks yet.</p>}
      {hooks.data?.map((h) => (
        <WebhookCard
          key={h.id}
          hook={h}
          busy={busy}
          act={act}
          onSecret={(value) => {
            setSecret({ title: "New signing secret", value });
          }}
        />
      ))}
      <h2>New webhook</h2>
      <form onSubmit={create}>
        <label>
          URL
          <input
            name="url"
            type="url"
            placeholder="https://example.com/hooks/agentexchange"
            maxLength={2048}
            value={url}
            onChange={(e) => {
              setUrl(e.target.value);
            }}
            required
          />
        </label>
        <label>
          Description
          <input
            name="description"
            maxLength={200}
            value={description}
            onChange={(e) => {
              setDescription(e.target.value);
            }}
          />
        </label>
        <fieldset>
          <legend>Events</legend>
          {EVENTS.map((ev) => (
            <label key={ev} className="check">
              <input
                type="checkbox"
                checked={events.includes(ev)}
                onChange={(e) => {
                  setEvents(e.target.checked ? [...events, ev] : events.filter((x) => x !== ev));
                }}
              />
              <code>{ev}</code>
            </label>
          ))}
        </fieldset>
        <button type="submit" className="primary" disabled={busy || events.length === 0}>
          Add webhook
        </button>
      </form>
    </>
  );
}

function WebhookCard({
  hook,
  busy,
  act,
  onSecret,
}: {
  hook: Schemas["WebhookView"];
  busy: boolean;
  act: (action: () => Promise<unknown>) => Promise<void>;
  onSecret: (secret: string) => void;
}) {
  const fresh = useFresh();
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const id = hook.id;
  const deliveries = useQuery({
    queryKey: ["deliveries", id],
    queryFn: () =>
      call(api.GET("/v1/owner/webhooks/{id}/deliveries", { params: { path: { id } } })),
    enabled: open,
  });
  const refreshDeliveries = () => queryClient.invalidateQueries({ queryKey: ["deliveries", id] });

  return (
    <section className="card" aria-label={`Webhook ${hook.url}`}>
      <header className="row">
        <h2 className="url">
          <Untrusted text={hook.url} oneLine />
        </h2>
        <span className="badge">{hook.enabled ? "enabled" : "disabled"}</span>
      </header>
      {hook.description && (
        <p>
          <Untrusted text={hook.description} />
        </p>
      )}
      <p className="small">
        {hook.events.map((e) => (
          <code key={e} className="tag">
            {e}
          </code>
        ))}
      </p>
      {hook.disabled_reason && (
        <p className="error">
          Disabled: <Untrusted text={hook.disabled_reason} oneLine />
        </p>
      )}
      {(hook.consecutive_failures ?? 0) > 0 && (
        <p className="error">
          {hook.consecutive_failures} failures in a row since <When at={hook.failing_since} />.
        </p>
      )}
      <div className="actions">
        <button
          type="button"
          disabled={busy}
          onClick={() =>
            void act(() =>
              call(
                api.PATCH("/v1/owner/webhooks/{id}", {
                  params: { path: { id } },
                  body: { enabled: !hook.enabled },
                }),
              ),
            )
          }
        >
          {hook.enabled ? "Disable" : "Enable"}
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() =>
            void act(async () => {
              await call(api.POST("/v1/owner/webhooks/{id}/test", { params: { path: { id } } }));
              setOpen(true);
              await refreshDeliveries();
            })
          }
        >
          Send test event
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => {
            if (!confirmed("Rotate the signing secret? The old one keeps working for 24 hours.")) return;
            void act(async () => {
              const r = await fresh(() =>
                call(api.POST("/v1/owner/webhooks/{id}/rotate-secret", { params: { path: { id } } })),
              );
              onSecret(r.secret);
            });
          }}
        >
          Rotate secret
        </button>
        <button
          type="button"
          className="danger"
          disabled={busy}
          onClick={() => {
            if (!confirmed("Delete this webhook?")) return;
            void act(() =>
              call(api.DELETE("/v1/owner/webhooks/{id}", { params: { path: { id } } })),
            );
          }}
        >
          Delete
        </button>
        <button
          type="button"
          className="link"
          onClick={() => {
            setOpen(!open);
          }}
        >
          {open ? "Hide deliveries" : "Deliveries"}
        </button>
      </div>
      {open && (
        <>
          <ErrorNote error={deliveries.error} />
          {deliveries.isPending && <Loading />}
          {deliveries.data?.length === 0 && <p className="muted">No deliveries yet.</p>}
          {deliveries.data && deliveries.data.length > 0 && (
            <table aria-label="Deliveries">
              <thead>
                <tr>
                  <th>Event</th>
                  <th>State</th>
                  <th>Attempts</th>
                  <th>Last status</th>
                  <th>Created</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {deliveries.data.map((d) => (
                  <tr key={d.id}>
                    <td>
                      <code>{d.event_type}</code>
                    </td>
                    <td data-testid="delivery-state">{d.state}</td>
                    <td>{d.attempts}</td>
                    <td>
                      {d.last_status ?? ""}{" "}
                      {d.last_error && <Untrusted text={d.last_error} oneLine className="muted" />}
                    </td>
                    <td>
                      <When at={d.created_at} />
                    </td>
                    <td>
                      {d.state === "failed" && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() =>
                            void act(async () => {
                              await call(
                                api.POST("/v1/owner/webhooks/{id}/deliveries/{delivery}/retry", {
                                  params: { path: { id, delivery: d.id } },
                                }),
                              );
                              await refreshDeliveries();
                            })
                          }
                        >
                          Retry
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </section>
  );
}
