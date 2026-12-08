-- Lock-free Postgres 17 commit-visibility WORM export & PITR timeline state (O4-1, P4-1, B-2).
-- Every finalization assigns (finalized_xid, finalized_seq) inside a SECURITY DEFINER
-- trigger and appends a slim pointer to audit_export_index. Export readers order by
-- (finalized_xid, finalized_seq) gated by finalized_xid < pg_snapshot_xmin(pg_current_snapshot()),
-- guaranteeing zero skipped concurrent transactions with zero global advisory locks.

CREATE TABLE IF NOT EXISTS audit_export_state (
    id             BOOLEAN     PRIMARY KEY DEFAULT true CHECK (id),
    timeline_id    TEXT        NOT NULL DEFAULT replace(gen_random_uuid()::text, '-', ''),
    pruned_through TIMESTAMPTZ,
    pruned_xid     XID8,
    pruned_seq     BIGINT
);

INSERT INTO audit_export_state (id) VALUES (true) ON CONFLICT (id) DO NOTHING;

ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS finalized_xid XID8;

CREATE TABLE IF NOT EXISTS audit_export_index (
    finalized_xid XID8        NOT NULL,
    finalized_seq BIGINT      NOT NULL,
    event_id      TEXT        NOT NULL,
    occurred_at   TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (finalized_xid, finalized_seq)
);

CREATE INDEX IF NOT EXISTS audit_export_index_occurred_at ON audit_export_index (occurred_at);

-- Backfill finalized_xid and audit_export_index for any pre-existing finalized events.
ALTER TABLE audit_events DISABLE TRIGGER audit_events_guard;
UPDATE audit_events
SET finalized_xid = pg_current_xact_id(),
    finalized_seq = COALESCE(finalized_seq, nextval('export_seq'))
WHERE outcome <> 'pending' AND finalized_xid IS NULL;
ALTER TABLE audit_events ENABLE TRIGGER audit_events_guard;

INSERT INTO audit_export_index (finalized_xid, finalized_seq, event_id, occurred_at)
SELECT finalized_xid, finalized_seq, id, occurred_at
FROM audit_events
WHERE finalized_xid IS NOT NULL AND finalized_seq IS NOT NULL
ON CONFLICT (finalized_xid, finalized_seq) DO NOTHING;

-- Replace audit_events_guard with a SECURITY DEFINER BEFORE INSERT/UPDATE/DELETE trigger
-- that rejects caller-supplied finalized_xid/finalized_seq and assigns them strictly
-- on finalization, plus an AFTER trigger keeping audit_export_index in sync.
DROP TRIGGER IF EXISTS audit_events_guard ON audit_events;
DROP TRIGGER IF EXISTS audit_events_index_sync ON audit_events;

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
                RAISE EXCEPTION 'audit event %% already has an outcome', OLD.request_id;
            END IF;
            IF NEW.finalized_xid IS DISTINCT FROM OLD.finalized_xid
                OR NEW.finalized_seq IS DISTINCT FROM OLD.finalized_seq
            THEN
                RAISE EXCEPTION 'finalized_xid and finalized_seq are trigger-assigned';
            END IF;
            IF NEW.outcome = 'pending'
                OR (NEW.id, NEW.occurred_at, NEW.request_id, NEW.actor_issuer, NEW.actor_operator_id,
                    NEW.actor_email, NEW.actor_client_id, NEW.acting_as_member_id, NEW.acting_as_type,
                    NEW.reason, NEW.root_id, NEW.nodes, NEW.node_ids, NEW.service, NEW.method, NEW.route,
                    NEW.params, NEW.path, NEW.ip, NEW.user_agent)
                   IS DISTINCT FROM
                   (OLD.id, OLD.occurred_at, OLD.request_id, OLD.actor_issuer, OLD.actor_operator_id,
                    OLD.actor_email, OLD.actor_client_id, OLD.acting_as_member_id, OLD.acting_as_type,
                    OLD.reason, OLD.root_id, OLD.nodes, OLD.node_ids, OLD.service, OLD.method, OLD.route,
                    OLD.params, OLD.path, OLD.ip, OLD.user_agent)
            THEN
                RAISE EXCEPTION 'audit event %% may only gain an outcome', OLD.request_id;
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
        CREATE OR REPLACE FUNCTION %I.ensure_partition(p_at timestamptz) RETURNS void
        LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = %I, pg_temp
        SET timezone = 'UTC'
        AS $fn$
        DECLARE
            month_start timestamptz := date_trunc('month', p_at);
            now_month   timestamptz := date_trunc('month', now());
            pruned_at   timestamptz;
            partition_name text := 'audit_events_y' || to_char(month_start, 'YYYY') || 'm' || to_char(month_start, 'MM');
        BEGIN
            IF month_start < now_month - interval '10 years'
                OR month_start > now_month + interval '1 year'
            THEN
                RAISE EXCEPTION 'occurred_at %% is outside allowed partition window', p_at
                    USING ERRCODE = '22008';
            END IF;
            PERFORM pg_advisory_xact_lock(1869638768, hashtext(current_schema() || '.partitions'));
            SELECT pruned_through INTO pruned_at FROM audit_export_state WHERE id = true;
            IF pruned_at IS NOT NULL AND month_start < date_trunc('month', pruned_at) THEN
                RAISE EXCEPTION 'occurred_at %% is older than pruned_through %%', p_at, pruned_at
                    USING ERRCODE = '22008';
            END IF;
            EXECUTE format(
                'CREATE TABLE IF NOT EXISTS %I.%%I PARTITION OF %I.audit_events FOR VALUES FROM (%%L) TO (%%L)',
                partition_name, month_start, month_start + interval '1 month');
        END;
        $fn$;
    $fmt$, s, s, s, s);

    EXECUTE format('REVOKE ALL ON FUNCTION %I.ensure_partition(timestamptz) FROM PUBLIC', s);
    EXECUTE format('REVOKE ALL ON FUNCTION %I.audit_events_guard() FROM PUBLIC', s);
    EXECUTE format('REVOKE ALL ON FUNCTION %I.audit_events_index_sync() FROM PUBLIC', s);
END;
$$;
