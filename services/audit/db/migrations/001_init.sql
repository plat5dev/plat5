-- One row per audited request or opt-in service outbox event
-- (docs/concepts/audit.md). Monthly partitions on occurred_at are created by
-- the service (events.EnsurePartitions), not by migrations.
--
-- root_id is nodes[0].id, null on a user route or a service event without a
-- node chain.
CREATE SEQUENCE export_seq;

CREATE TABLE audit_events (
    id                TEXT        NOT NULL,  -- lowercase ULID on occurred_at
    occurred_at       TIMESTAMPTZ NOT NULL,
    source            TEXT        NOT NULL DEFAULT 'gateway' CHECK (source IN ('gateway', 'service')),
    request_id        TEXT,
    idempotency_key   TEXT,
    action            TEXT,
    root_id           TEXT,
    nodes             JSONB       NOT NULL DEFAULT '[]'::jsonb,  -- [{kind, id}], root first
    actor_type        TEXT        NOT NULL DEFAULT 'member' CHECK (actor_type IN ('member', 'user', 'system', 'support')),
    actor_member_id   TEXT,
    actor_user_id     TEXT,
    actor_auth_type   TEXT,
    actor_key_id      TEXT,
    actor_ref         TEXT,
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
    CHECK (
        (source = 'gateway' AND request_id IS NOT NULL)
        OR (source = 'service' AND idempotency_key IS NOT NULL)
    )
) PARTITION BY RANGE (occurred_at);

-- Partition key must be in a unique index. Gateway intents dedupe on request_id
-- within a ±1 day occurred_at window; service outbox events dedupe on
-- idempotency_key within a ±1 day occurred_at window without colliding with a
-- gateway event that shares the same request_id.
CREATE UNIQUE INDEX audit_events_gateway_request_id
    ON audit_events (request_id, occurred_at)
    WHERE source = 'gateway';

CREATE UNIQUE INDEX audit_events_service_idempotency_key
    ON audit_events (idempotency_key, occurred_at)
    WHERE source = 'service';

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
-- else ever changes. Service events arrive final ('recorded') and can never be
-- updated. Dropping a partition (retention) is not a row delete and does not
-- fire this.
CREATE FUNCTION audit_events_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'audit events are not deleted';
    END IF;
    IF OLD.outcome <> 'pending' THEN
        RAISE EXCEPTION 'audit event % already has an outcome', COALESCE(OLD.request_id, OLD.id);
    END IF;
    IF NEW.outcome = 'pending'
        OR NEW.finalized_seq IS NULL
        OR (NEW.id, NEW.occurred_at, NEW.source, NEW.request_id, NEW.idempotency_key, NEW.action,
            NEW.root_id, NEW.nodes, NEW.actor_type, NEW.actor_member_id, NEW.actor_user_id,
            NEW.actor_auth_type, NEW.actor_key_id, NEW.actor_ref,
            NEW.service, NEW.method, NEW.route, NEW.params, NEW.ip, NEW.user_agent)
           IS DISTINCT FROM
           (OLD.id, OLD.occurred_at, OLD.source, OLD.request_id, OLD.idempotency_key, OLD.action,
            OLD.root_id, OLD.nodes, OLD.actor_type, OLD.actor_member_id, OLD.actor_user_id,
            OLD.actor_auth_type, OLD.actor_key_id, OLD.actor_ref,
            OLD.service, OLD.method, OLD.route, OLD.params, OLD.ip, OLD.user_agent)
    THEN
        RAISE EXCEPTION 'audit event % may only gain an outcome', COALESCE(OLD.request_id, OLD.id);
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER audit_events_guard
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_guard();

-- Keys are only added: by the intent/service write, and by the outcome for the
-- nodes it names.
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
