-- Records deleted on their origin hub before this hub had any of their
-- revisions (ADR-0023). An import keeps the tombstone's identity here, so a
-- later, older copy of the record (an old export, a backup, a federation
-- delivery out of order) can't bring it back.
CREATE TABLE deleted_records (
    id           text PRIMARY KEY,
    origin       text NOT NULL,
    space_id     uuid NOT NULL REFERENCES spaces (id),
    rev          integer NOT NULL CHECK (rev >= 2),
    content_hash text NOT NULL CHECK (content_hash ~ '^sha256:[0-9a-f]{64}$'),
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER deleted_records_append_only BEFORE UPDATE OR DELETE ON deleted_records
    FOR EACH ROW EXECUTE FUNCTION ax_append_only();
CREATE TRIGGER deleted_records_no_truncate BEFORE TRUNCATE ON deleted_records
    FOR EACH STATEMENT EXECUTE FUNCTION ax_append_only();
