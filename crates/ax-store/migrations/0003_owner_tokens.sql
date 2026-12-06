-- Owner bearer tokens (`axo_…`), stored only as a BLAKE3 hash (ADR-0013,
-- ADR-0014). Minted on the hub host (`ax-hub owner token`) until the
-- passkey device flow (M4) issues short-lived ones.
CREATE TABLE owner_tokens (
    id           uuid PRIMARY KEY,
    owner_id     uuid NOT NULL REFERENCES owners (id),
    prefix       text NOT NULL UNIQUE,
    token_hash   bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    label        text NOT NULL CHECK (length(label) BETWEEN 1 AND 100),
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz,
    last_used_at timestamptz,
    revoked_at   timestamptz,
    CHECK (expires_at IS NULL OR expires_at > created_at)
);
CREATE INDEX owner_tokens_owner ON owner_tokens (owner_id);
