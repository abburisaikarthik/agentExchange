-- Owner sign-in (ADR-0014, ADR-0025): passkeys, recovery codes, setup and
-- recovery enrollment, WebAuthn ceremony state, browser sessions, and the
-- CLI device flow with its refreshable grants. Every secret is stored only
-- as a BLAKE3 hash.

-- The owner's passkeys. `passkey` is webauthn-rs's serialized credential
-- (public key, sign counter, backup state); `credential_id` is unique so a
-- sign-in finds its passkey without scanning.
CREATE TABLE owner_passkeys (
    id            uuid PRIMARY KEY,
    owner_id      uuid NOT NULL REFERENCES owners (id),
    credential_id bytea NOT NULL UNIQUE,
    passkey       jsonb NOT NULL,
    label         text NOT NULL CHECK (length(label) BETWEEN 1 AND 100),
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz
);
CREATE INDEX owner_passkeys_owner ON owner_passkeys (owner_id);

-- One-time recovery codes; a set is replaced whole.
CREATE TABLE owner_recovery_codes (
    id         uuid PRIMARY KEY,
    owner_id   uuid NOT NULL REFERENCES owners (id),
    code_hash  bytea NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    used_at    timestamptz
);
CREATE INDEX owner_recovery_codes_owner ON owner_recovery_codes (owner_id);

-- Setup (no owner yet: owner_id NULL) and recovery enrollment tokens.
CREATE TABLE owner_enrollments (
    id         uuid PRIMARY KEY,
    owner_id   uuid REFERENCES owners (id),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    CHECK (expires_at > created_at)
);

-- WebAuthn ceremony state between start and finish; deleted when used.
CREATE TABLE webauthn_challenges (
    id         uuid PRIMARY KEY,
    purpose    text NOT NULL CHECK (purpose IN ('register', 'login', 'reauth')),
    owner_id   uuid REFERENCES owners (id),
    state      jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX webauthn_challenges_expiry ON webauthn_challenges (expires_at);

-- Browser sessions (cookie `__Host-ax_session`).
CREATE TABLE owner_sessions (
    id              uuid PRIMARY KEY,
    owner_id        uuid NOT NULL REFERENCES owners (id),
    token_hash      bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    method          text NOT NULL CHECK (method IN ('passkey', 'recovery_code', 'setup')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    idle_expires_at timestamptz NOT NULL,
    last_seen_at    timestamptz NOT NULL DEFAULT now(),
    reauth_at       timestamptz NOT NULL,
    revoked_at      timestamptz,
    client_ip       text,
    user_agent      text
);
CREATE INDEX owner_sessions_owner ON owner_sessions (owner_id);
CREATE INDEX owner_sessions_expiry ON owner_sessions (expires_at);

-- Device grants: what an approved `ax login` holds. The refresh token
-- rotates on every use; the one it replaced is kept to detect reuse.
CREATE TABLE owner_grants (
    id                     uuid PRIMARY KEY,
    owner_id               uuid NOT NULL REFERENCES owners (id),
    label                  text NOT NULL CHECK (length(label) BETWEEN 1 AND 100),
    client_ip              text,
    user_agent             text,
    refresh_hash           bytea NOT NULL UNIQUE CHECK (octet_length(refresh_hash) = 32),
    previous_refresh_hash  bytea UNIQUE CHECK (octet_length(previous_refresh_hash) = 32),
    created_at             timestamptz NOT NULL DEFAULT now(),
    refreshed_at           timestamptz,
    expires_at             timestamptz NOT NULL,
    revoked_at             timestamptz,
    CHECK (expires_at > created_at)
);
CREATE INDEX owner_grants_owner ON owner_grants (owner_id);

-- A device grant's access tokens are owner tokens that end with it.
ALTER TABLE owner_tokens ADD COLUMN grant_id uuid REFERENCES owner_grants (id);
CREATE INDEX owner_tokens_grant ON owner_tokens (grant_id) WHERE grant_id IS NOT NULL;

-- Device-flow codes (RFC 8628). `user_code` is unique only among codes
-- still pending, so a short code can be reused once its predecessor ends.
CREATE TABLE device_codes (
    id               uuid PRIMARY KEY,
    device_hash      bytea NOT NULL UNIQUE CHECK (octet_length(device_hash) = 32),
    user_code        text NOT NULL CHECK (user_code ~ '^[BCDFGHJKLMNPQRSTVWXZ]{8}$'),
    label            text NOT NULL CHECK (length(label) BETWEEN 1 AND 100),
    client_ip        text,
    user_agent       text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    expires_at       timestamptz NOT NULL,
    poll_interval    integer NOT NULL CHECK (poll_interval BETWEEN 1 AND 300),
    last_polled_at   timestamptz,
    owner_id         uuid REFERENCES owners (id),
    approved_at      timestamptz,
    denied_at        timestamptz,
    consumed_at      timestamptz,
    CHECK (approved_at IS NULL OR denied_at IS NULL)
);
CREATE UNIQUE INDEX device_codes_pending_user_code ON device_codes (user_code)
    WHERE consumed_at IS NULL AND denied_at IS NULL;
CREATE INDEX device_codes_expiry ON device_codes (expires_at);
