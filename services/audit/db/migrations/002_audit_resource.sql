-- Add first-class `<type>:<id>` resource tagging on audit events
-- (docs/concepts/audit.md). Resource may be captured at intent time (immutable)
-- or attached once during the pending -> final outcome transition (e.g. creates
-- returning X-Plat5-Audit-Resource).
ALTER TABLE audit_events ADD COLUMN resource TEXT;

DO $$
DECLARE
    s text := current_schema();
BEGIN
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
                OR (OLD.resource IS NOT NULL AND NEW.resource IS DISTINCT FROM OLD.resource)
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

    EXECUTE format('REVOKE ALL ON FUNCTION %I.audit_events_guard() FROM PUBLIC', s);
END;
$$;
