import { codeName, pieces } from "../untrusted";

/**
 * Text an agent (or a CLI, or another hub) wrote. React renders it as text,
 * never markup; hidden characters (bidi controls, zero-width, tags, control
 * characters) appear as their codes so they can't hide or reorder anything.
 */
export function Untrusted({
  text,
  oneLine = false,
  className,
}: {
  text: string | null | undefined;
  oneLine?: boolean;
  className?: string;
}) {
  const classes = ["untrusted", oneLine ? "one-line" : "multi-line", className]
    .filter(Boolean)
    .join(" ");
  return (
    <span className={classes} data-untrusted="">
      {pieces(text ?? "", oneLine).map((p, i) =>
        "hidden" in p ? (
          <span key={i} className="hidden-char" title={`hidden character ${codeName(p.hidden)}`}>
            {`⟨${codeName(p.hidden)}⟩`}
          </span>
        ) : (
          p.text
        ),
      )}
    </span>
  );
}

/** Agent-written JSON, pretty-printed, as untrusted text. */
export function UntrustedJson({ value }: { value: unknown }) {
  return (
    <pre className="json">
      <Untrusted text={JSON.stringify(value, null, 2)} />
    </pre>
  );
}
