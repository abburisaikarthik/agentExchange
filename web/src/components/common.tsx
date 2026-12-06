import { useState, type ReactNode } from "react";
import { message } from "../api/client";

export function ErrorNote({ error }: { error: unknown }) {
  if (error === null || error === undefined) return null;
  return (
    <p className="error" role="alert">
      {message(error)}
    </p>
  );
}

export function Loading({ what = "Loading" }: { what?: string }) {
  return <p className="muted">{what}…</p>;
}

/** A secret the hub shows once (agent keys, owner tokens, webhook secrets). */
export function SecretOnce({
  title,
  secret,
  onDone,
  children,
}: {
  title: string;
  secret: string;
  onDone: () => void;
  children?: ReactNode;
}) {
  const [copied, setCopied] = useState(false);
  return (
    <section className="secret" aria-label={title}>
      <h3>{title}</h3>
      <p>It is shown once: store it now.</p>
      <code className="secret-value" data-testid="secret">
        {secret}
      </code>
      {children}
      <div className="actions">
        <button
          type="button"
          onClick={() => {
            void navigator.clipboard.writeText(secret).then(() => {
              setCopied(true);
            });
          }}
        >
          {copied ? "Copied" : "Copy"}
        </button>
        <button type="button" className="primary" onClick={onDone}>
          Done
        </button>
      </div>
    </section>
  );
}

/** A timestamp, shown in the browser's locale with the exact value on hover. */
export function When({ at, never = "never" }: { at: string | null | undefined; never?: string }) {
  if (!at) return <span className="muted">{never}</span>;
  const d = new Date(at);
  return (
    <time dateTime={at} title={at}>
      {Number.isNaN(d.getTime()) ? at : d.toLocaleString()}
    </time>
  );
}

/** Ask before a destructive action. */
export function confirmed(question: string): boolean {
  return window.confirm(question);
}
