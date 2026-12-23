-- How often a search reminded an agent of something it left unfinished
-- (ADR-0005): an answer it opened without reporting an outcome, or an open
-- question it asked. After a few reminders nobody could act on, the hub
-- stops. Opening the answer again starts over.
CREATE TABLE unfinished_reminders (
    agent_id  uuid NOT NULL REFERENCES agents (id),
    record_id text NOT NULL REFERENCES records (id),
    shown     integer NOT NULL CHECK (shown > 0),
    shown_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, record_id)
);
