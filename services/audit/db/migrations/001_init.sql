-- One row per audited request or opt-in service outbox event
-- (docs/concepts/audit.md). Monthly partitions on occurred_at are created by
-- the service (events.EnsurePartitions), not by migrations.
--
-- Lock-free Postgres 17 commit-visibility export (P4-1, B-2):
-- Every finalization assigns (finalized_xid, finalized_seq) inside a
-- SECURITY DEFINER trigger and appends a slim pointer to audit_export_index.
-- Readers order by (finalized_xid, finalized_seq) gated by
-- finalized_xid < pg_snapshot_xmin(pg_current_snapshot()), guaranteeing zero
-- skipped concurrent transactions with zero global advisory locks.
CREATE SEQUENCE export_seq;

-- Singleton export metadata row: DB-generated timeline_id (for deterministic
-- PITR fork detection) and pruned_through retention watermark.
CREATE TABLE audit_export_state (
    id             BOOLEAN     PRIMARY KEY DEFAULT true CHECK (id),
    timeline_id    TEXT        NOT NULL DEFAULT replace(gen_random_uuid()::text, '-', ''),
    pruned_through TIMESTAMPTZ,
    pruned_xid     XID8,
    pruned_seq     BIGINT
);

INSERT INTO audit_export_state (id) VALUES (true) ON CONFLICT (id) DO NOTHING;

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
    outcome           TEXT        NOT NULL DEFAULT 'pending' CHECK (outcome IN ('pending', 'rejected', 'responded', 'no_response', 'recorded')),
    status            INTEGER,
    details           JSONB,
    created_id        TEXT,
    named_node_ids    TEXT[]      NOT NULL DEFAULT '{}',
    named_member_id   TEXT,
    finalized_xid     XID8,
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

-- Fast scan for the stale-pending WORM sweeper (P4-2).
CREATE INDEX audit_events_pending_occurred_at
    ON audit_events (occurred_at)
    WHERE outcome = 'pending';

-- Slim unpartitioned export index populated strictly by SECURITY DEFINER
-- trigger on finalization, avoiding scanning N monthly partitions on export.
CREATE TABLE audit_export_index (
    finalized_xid XID8        NOT NULL,
    finalized_seq BIGINT      NOT NULL,
    event_id      TEXT        NOT NULL,
    occurred_at   TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (finalized_xid, finalized_seq)
);

-- Covers retention pruning watermark lookup (WHERE occurred_at < $1 ORDER BY
-- finalized_xid DESC, finalized_seq DESC LIMIT 1) and index cleanup DELETEs.
CREATE INDEX audit_export_index_occurred_at
    ON audit_export_index (occurred_at, finalized_xid DESC, finalized_seq DESC);

-- One row per log an event is in. log is namespaced: 'node:' || node_id (each
-- node in nodes, each in named_node_ids, and the node created by an identity
-- node-create route) or 'user:' || user_id. Every read is one range on
-- (log, event_id DESC). Partitioned with the events.
CREATE TABLE audit_log_keys (
    log          TEXT        NOT NULL,
    event_id     TEXT        NOT NULL,
    occurred_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (log, event_id, occurred_at)
) PARTITION BY RANGE (occurred_at);

-- Schema-scoped SECURITY DEFINER functions and triggers so both production
-- 'audit' and isolated test schemas work identically without exposing
-- export_seq or audit_export_index write privileges to audit_writer.
DO $$
DECLARE
    s text := current_schema();
BEGIN
    -- Keys are only added: by the intent/service write, and by the outcome for
    -- the nodes it names.
    EXECUTE format($fmt$
        CREATE OR REPLACE FUNCTION %I.audit_log_keys_guard() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = %I, pg_temp
        AS $fn$
        BEGIN
            RAISE EXCEPTION 'audit log keys are only added';
        END;
        $fn$;
    $fmt$, s, s);

    EXECUTE format(
        'CREATE TRIGGER audit_log_keys_guard BEFORE UPDATE OR DELETE ON %I.audit_log_keys FOR EACH ROW EXECUTE FUNCTION %I.audit_log_keys_guard()',
        s, s);
    EXECUTE format($fmt$
        CREATE OR REPLACE FUNCTION %I.audit_events_guard() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = %I, pg_temp
        AS $fn$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'audit events are not deleted';
            END IF;

            IF TG_OP = 'INSERT' THEN
                IF NEW.finalized_xid IS NOT NULL OR NEW.finalized_seq IS NOT NULL THEN
                    RAISE EXCEPTION 'finalized_xid and finalized_seq are trigger-assigned';
                END IF;
                IF NEW.outcome <> 'pending' THEN
                    NEW.finalized_xid := pg_current_xact_id();
                    NEW.finalized_seq := nextval('export_seq');
                END IF;
                RETURN NEW;
            END IF;

            -- UPDATE: only a single pending -> final transition is permitted.
            IF OLD.outcome <> 'pending' THEN
                RAISE EXCEPTION 'audit event %% already has an outcome', COALESCE(OLD.request_id, OLD.id);
            END IF;
            IF NEW.finalized_xid IS DISTINCT FROM OLD.finalized_xid
                OR NEW.finalized_seq IS DISTINCT FROM OLD.finalized_seq
            THEN
                RAISE EXCEPTION 'finalized_xid and finalized_seq are trigger-assigned';
            END IF;
            IF NEW.outcome = 'pending'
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
                RAISE EXCEPTION 'audit event %% may only gain an outcome', COALESCE(OLD.request_id, OLD.id);
            END IF;

            NEW.finalized_xid := pg_current_xact_id();
            NEW.finalized_seq := nextval('export_seq');
            RETURN NEW;
        END;
        $fn$;
    $fmt$, s, s);

    EXECUTE format($fmt$
        CREATE OR REPLACE FUNCTION %I.audit_events_index_sync() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = %I, pg_temp
        AS $fn$
        BEGIN
            INSERT INTO audit_export_index (finalized_xid, finalized_seq, event_id, occurred_at)
            VALUES (NEW.finalized_xid, NEW.finalized_seq, NEW.id, NEW.occurred_at);
            RETURN NULL;
        END;
        $fn$;
    $fmt$, s, s);

    EXECUTE format(
        'CREATE TRIGGER audit_events_guard BEFORE INSERT OR UPDATE OR DELETE ON %I.audit_events FOR EACH ROW EXECUTE FUNCTION %I.audit_events_guard()',
        s, s);
    EXECUTE format(
        'CREATE TRIGGER audit_events_index_sync AFTER INSERT OR UPDATE ON %I.audit_events FOR EACH ROW WHEN (NEW.finalized_xid IS NOT NULL) EXECUTE FUNCTION %I.audit_events_index_sync()',
        s, s);

    EXECUTE format($fmt$
        CREATE OR REPLACE FUNCTION %I.ensure_partitions(p_at timestamptz) RETURNS void
        LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = %I, pg_temp
        SET timezone = 'UTC'
        AS $fn$
        DECLARE
            month_start timestamptz := date_trunc('month', p_at);
            now_month   timestamptz := date_trunc('month', now());
            pruned_at   timestamptz;
            suffix text := '_y' || to_char(month_start, 'YYYY') || 'm' || to_char(month_start, 'MM');
            events_part text := 'audit_events' || suffix;
            keys_part text := 'audit_log_keys' || suffix;
        BEGIN
            IF month_start < now_month - interval '10 years'
                OR month_start > now_month + interval '1 year'
            THEN
                RAISE EXCEPTION 'occurred_at %% is outside allowed partition window', p_at
                    USING ERRCODE = '22008';
            END IF;
            PERFORM pg_advisory_xact_lock(1886151024, hashtext(current_schema() || '.partitions'));
            SELECT pruned_through INTO pruned_at FROM audit_export_state WHERE id = true;
            IF pruned_at IS NOT NULL AND month_start < date_trunc('month', pruned_at) THEN
                RAISE EXCEPTION 'cannot create partition for already-pruned month'
                    USING ERRCODE = '22008';
            END IF;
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
    EXECUTE format('REVOKE ALL ON FUNCTION %I.audit_events_guard() FROM PUBLIC', s);
    EXECUTE format('REVOKE ALL ON FUNCTION %I.audit_events_index_sync() FROM PUBLIC', s);
    EXECUTE format('REVOKE ALL ON FUNCTION %I.audit_log_keys_guard() FROM PUBLIC', s);
END;
$$;
