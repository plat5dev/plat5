-- One row per audited request (docs/concepts/audit.md). Monthly partitions on
-- occurred_at are created by the service (events.EnsurePartitions), not by
-- migrations.
--
-- The event as the gateway sent it, with no checks between fields: audit
-- stores what it's sent. root_id is nodes[0].id, null on a user route.
CREATE SEQUENCE export_seq;

CREATE TABLE audit_events (
    id                TEXT        NOT NULL,  -- lowercase ULID on occurred_at
    occurred_at       TIMESTAMPTZ NOT NULL,
    request_id        TEXT        NOT NULL,
    root_id           TEXT,
    nodes             JSONB       NOT NULL DEFAULT '[]'::jsonb,  -- [{kind, id}], root first
    actor_member_id   TEXT,
    actor_user_id     TEXT,
    actor_auth_type   TEXT,
    actor_key_id      TEXT,
    service           TEXT        NOT NULL,
    method            TEXT,
    route             TEXT,
    params            JSONB       NOT NULL DEFAULT '{}'::jsonb,
    ip                TEXT,
    user_agent        TEXT,
    outcome           TEXT        NOT NULL DEFAULT 'pending',
    status            INTEGER,
    details           JSONB,
    created_id        TEXT,
    named_node_ids    TEXT[]      NOT NULL DEFAULT '{}',
    named_member_id   TEXT,
    finalized_seq     BIGINT,
    PRIMARY KEY (id, occurred_at),
    -- The partition key must be in a unique constraint. A retried intent sends
    -- the same body, so this is the request_id dedupe; the insert also checks
    -- request_id within a ±1 day occurred_at window to prune monthly partitions.
    UNIQUE (request_id, occurred_at)
) PARTITION BY RANGE (occurred_at);

CREATE INDEX audit_events_params ON audit_events USING GIN (params jsonb_path_ops);

CREATE INDEX audit_events_finalized_seq
    ON audit_events (finalized_seq)
    WHERE finalized_seq IS NOT NULL;

-- One row per log an event is in. log is a node id (each node in nodes, each
-- in named_node_ids, and created_id) or 'user:' and a user id. Every read is one
-- range on (log, event_id DESC). Partitioned with the events.
CREATE TABLE audit_log_keys (
    log          TEXT        NOT NULL,
    event_id     TEXT        NOT NULL,
    occurred_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (log, event_id, occurred_at)
) PARTITION BY RANGE (occurred_at);

-- Append-only, except one pending -> final transition that sets outcome,
-- status, details, created_id, named nodes/member, and finalized_seq. Nothing
-- else ever changes. Dropping a partition (retention) is not a row delete and
-- does not fire this.
CREATE FUNCTION audit_events_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'audit events are not deleted';
    END IF;
    IF OLD.outcome <> 'pending' THEN
        RAISE EXCEPTION 'audit event % already has an outcome', OLD.request_id;
    END IF;
    IF NEW.outcome = 'pending'
        OR NEW.finalized_seq IS NULL
        OR (NEW.id, NEW.occurred_at, NEW.request_id, NEW.root_id, NEW.nodes,
            NEW.actor_member_id, NEW.actor_user_id, NEW.actor_auth_type, NEW.actor_key_id,
            NEW.service, NEW.method, NEW.route, NEW.params, NEW.ip, NEW.user_agent)
           IS DISTINCT FROM
           (OLD.id, OLD.occurred_at, OLD.request_id, OLD.root_id, OLD.nodes,
            OLD.actor_member_id, OLD.actor_user_id, OLD.actor_auth_type, OLD.actor_key_id,
            OLD.service, OLD.method, OLD.route, OLD.params, OLD.ip, OLD.user_agent)
    THEN
        RAISE EXCEPTION 'audit event % may only gain an outcome', OLD.request_id;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER audit_events_guard
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_guard();

-- Keys are only added: by the intent, and by the outcome for the nodes it
-- names.
CREATE FUNCTION audit_log_keys_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit log keys are only added';
END;
$$;

CREATE TRIGGER audit_log_keys_guard
    BEFORE UPDATE OR DELETE ON audit_log_keys
    FOR EACH ROW EXECUTE FUNCTION audit_log_keys_guard();

-- Creates both monthly partitions (audit_events and audit_log_keys) for p_at.
-- Created dynamically against current_schema() with a locked-down search_path
-- so both the production 'audit' schema and isolated test schemas work safely.
DO $$
DECLARE
    s text := current_schema();
BEGIN
    EXECUTE format($fmt$
        CREATE OR REPLACE FUNCTION %I.ensure_partitions(p_at timestamptz) RETURNS void
        LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = %I, pg_temp
        SET timezone = 'UTC'
        AS $fn$
        DECLARE
            month_start timestamptz := date_trunc('month', p_at);
            suffix text := '_y' || to_char(month_start, 'YYYY') || 'm' || to_char(month_start, 'MM');
            events_part text := 'audit_events' || suffix;
            keys_part text := 'audit_log_keys' || suffix;
        BEGIN
            PERFORM pg_advisory_xact_lock(hashtext('audit.audit_events.partitions'));
            EXECUTE format(
                'CREATE TABLE IF NOT EXISTS %I.%%I PARTITION OF %I.audit_events FOR VALUES FROM (%%L) TO (%%L)',
                events_part, month_start, month_start + interval '1 month');
            EXECUTE format(
                'CREATE TABLE IF NOT EXISTS %I.%%I PARTITION OF %I.audit_log_keys FOR VALUES FROM (%%L) TO (%%L)',
                keys_part, month_start, month_start + interval '1 month');
        END;
        $fn$;
    $fmt$, s, s, s, s, s, s);
    EXECUTE format('REVOKE ALL ON FUNCTION %I.ensure_partitions(timestamptz) FROM PUBLIC', s);
END;
$$;
