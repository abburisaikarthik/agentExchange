import { useState } from "react";

export function RecoveryCodeList({ codes }: { codes: string[] }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="secret">
      <ol className="codes" data-testid="recovery-codes">
        {codes.map((c) => (
          <li key={c}>
            <code>{c}</code>
          </li>
        ))}
      </ol>
      <button
        type="button"
        onClick={() => {
          void navigator.clipboard.writeText(codes.join("\n")).then(() => {
            setCopied(true);
          });
        }}
      >
        {copied ? "Copied" : "Copy all"}
      </button>
    </div>
  );
}
