-- Migration 7: job start grants, cancellation tracking, request idempotency, restore reconciliation,
-- and FOR NO KEY UPDATE sweep locking (P1.4c).
--
-- Built from docs/spec/protocol.md (PR-75, PR-82 to PR-84, PR-136, PR-139, PR-144 to PR-148, PR-153 to
-- PR-158) and docs/spec/multi-tenancy.md (MT-41, MT-42, MT-93, MT-95, MT-99). docs/schema.md explains
-- every column, index and function.
--
-- Never edit this file once it has been applied anywhere: add a new migration (AGENTS.md, section 8).

ALTER TABLE app.jobs
    DROP CONSTRAINT jobs_state,
    ADD COLUMN start_nonce_sha256 bytea,
    ADD COLUMN granted_at timestamptz,
    ADD COLUMN cancelled_by uuid REFERENCES app.operators (id),
    ADD COLUMN cancelled_at timestamptz,
    ADD COLUMN cancel_resolved_at timestamptz,
    ADD COLUMN request_id uuid,
    ADD COLUMN request_fingerprint bytea,
    ADD COLUMN result_received_at timestamptz,
    ADD COLUMN restore_lost_at timestamptz,
    ADD COLUMN restore_reconcile_needed boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT jobs_state CHECK (
        state IN (
            'queued', 'sent', 'acknowledged', 'granted', 'running',
            'finished', 'timed_out', 'cancelled', 'failed_to_start', 'interrupted', 'expired',
            'refused', 'lost', 'revoked'
        )
    ),
    ADD CONSTRAINT jobs_grant_record CHECK (
        (start_nonce_sha256 IS NULL) = (granted_at IS NULL)
        AND (start_nonce_sha256 IS NULL OR octet_length(start_nonce_sha256) = 32)
        AND (state <> 'granted' OR start_nonce_sha256 IS NOT NULL)
    ),
    ADD CONSTRAINT jobs_cancel_record CHECK (
        (cancelled_by IS NULL) = (cancelled_at IS NULL)
        AND (cancel_resolved_at IS NULL OR cancelled_at IS NOT NULL)
    ),
    ADD CONSTRAINT jobs_request_id_record CHECK (
        (request_id IS NULL) = (request_fingerprint IS NULL)
        AND (request_fingerprint IS NULL OR octet_length(request_fingerprint) = 32)
    ),
    ADD CONSTRAINT jobs_restore_reconcile_record CHECK (
        NOT restore_reconcile_needed OR restore_lost_at IS NOT NULL
    );

-- Replace the old queued/sent expiry index with an ungranted expiry index (queued, sent, acknowledged
-- without a recorded start grant; PR-84, PR-156) and a tiny partial index for 30-day granted/running
-- reconciliation (PR-139, PR-148).
DROP INDEX app.jobs_unacknowledged_expiry;
CREATE INDEX jobs_ungranted_expiry
    ON app.jobs (expires_at)
    WHERE state IN ('queued', 'sent', 'acknowledged') AND start_nonce_sha256 IS NULL;
CREATE INDEX jobs_granted_reconcile
    ON app.jobs (expires_at)
    WHERE state IN ('granted', 'running');

-- Occupied slots per device: sent, acknowledged, granted and running together count against four
-- (MT-42, PR-145, PR-155).
CREATE INDEX jobs_device_active
    ON app.jobs (tenant_id, device_id)
    WHERE state IN ('sent', 'acknowledged', 'granted', 'running');

-- Owed cancels, reminders and sent re-offers after hello (PR-82, PR-136, PR-148, PR-156).
CREATE INDEX jobs_device_reconnect
    ON app.jobs (tenant_id, device_id, created_at, id)
    WHERE state IN ('sent', 'acknowledged', 'granted', 'running')
       OR (cancelled_at IS NOT NULL AND cancel_resolved_at IS NULL)
       OR restore_reconcile_needed;

-- Operator request idempotency: begins with (tenant_id, author_operator_id, request_id) and allows one
-- request to create one job per target device (PR-158).
CREATE UNIQUE INDEX jobs_tenant_author_request
    ON app.jobs (tenant_id, author_operator_id, request_id, device_id)
    WHERE request_id IS NOT NULL;

-- MT-41, MT-93, MT-95, PR-84, PR-139, PR-148, PR-156:
-- Claim up to p_limit (at most 500) jobs due for expiry (any ungranted job at or past expires_at,
-- acknowledged or not) or 30-day reconciliation (a granted or running job at or past expires_at + 30 days)
-- with FOR NO KEY UPDATE SKIP LOCKED in a materialized CTE and a five-minute lease.
CREATE OR REPLACE FUNCTION app.x_due_job_expiry(p_limit integer)
    RETURNS TABLE (tenant_id uuid, id uuid)
    LANGUAGE sql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    WITH due AS MATERIALIZED (
        SELECT j.tenant_id, j.id
        FROM app.jobs AS j
        JOIN app.tenants AS t ON t.id = j.tenant_id
        WHERE t.archived_at IS NULL
          AND (j.lease_until IS NULL OR j.lease_until <= now())
          AND (
              (j.state IN ('queued', 'sent', 'acknowledged')
               AND j.start_nonce_sha256 IS NULL
               AND j.expires_at <= now())
              OR (j.state IN ('granted', 'running')
                  AND j.expires_at <= now() - interval '30 days')
          )
        ORDER BY j.expires_at, j.id
        LIMIT least(greatest(coalesce(p_limit, 0), 0), 500)
        FOR NO KEY UPDATE OF j SKIP LOCKED
    )
    UPDATE app.jobs AS j
    SET lease_until = now() + interval '5 minutes'
    FROM due
    WHERE j.tenant_id = due.tenant_id AND j.id = due.id
    RETURNING j.tenant_id, j.id
$fn$;

-- MT-41, MT-93, MT-95: alerts have no incoming foreign keys, so FOR UPDATE SKIP LOCKED stays; make the
-- CTE explicitly materialized.
CREATE OR REPLACE FUNCTION app.x_due_alert_delivery(p_limit integer)
    RETURNS TABLE (tenant_id uuid, id uuid)
    LANGUAGE sql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    WITH due AS MATERIALIZED (
        SELECT a.tenant_id, a.id
        FROM app.alerts AS a
        JOIN app.tenants AS t ON t.id = a.tenant_id
        WHERE a.notify_due_at IS NOT NULL
          AND a.notify_due_at <= now()
          AND (a.lease_until IS NULL OR a.lease_until <= now())
          AND t.archived_at IS NULL
        ORDER BY a.notify_due_at, a.id
        LIMIT least(greatest(coalesce(p_limit, 0), 0), 500)
        FOR UPDATE OF a SKIP LOCKED
    )
    UPDATE app.alerts AS a
    SET lease_until = now() + interval '5 minutes'
    FROM due
    WHERE a.tenant_id = due.tenant_id AND a.id = due.id
    RETURNING a.tenant_id, a.id
$fn$;

-- MT-41, MT-86, MT-93, MT-95: devices have incoming foreign keys, so lock them FOR NO KEY UPDATE SKIP LOCKED
-- in an explicitly materialized CTE.
CREATE OR REPLACE FUNCTION app.x_due_recompile(p_limit integer)
    RETURNS TABLE (tenant_id uuid, id uuid)
    LANGUAGE sql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    WITH due AS MATERIALIZED (
        SELECT d.tenant_id, d.id
        FROM app.devices AS d
        JOIN app.tenants AS t ON t.id = d.tenant_id
        CROSS JOIN app.platform_state AS s
        WHERE d.revoked_at IS NULL
          AND t.archived_at IS NULL
          AND (d.policy_lease_until IS NULL OR d.policy_lease_until <= now())
          AND NOT EXISTS (
              SELECT 1
              FROM app.compiled_policies AS c
              WHERE c.tenant_id = d.tenant_id
                AND c.device_id = d.id
                AND c.global_policy_version >= s.global_policy_version
                AND c.builtin_policy_version >= s.builtin_policy_version
          )
        ORDER BY d.id
        LIMIT least(greatest(coalesce(p_limit, 0), 0), 500)
        FOR NO KEY UPDATE OF d SKIP LOCKED
    )
    UPDATE app.devices AS d
    SET policy_lease_until = now() + interval '5 minutes'
    FROM due
    WHERE d.tenant_id = due.tenant_id AND d.id = due.id
    RETURNING d.tenant_id, d.id
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
    signature text;
BEGIN
    FOREACH signature IN ARRAY ARRAY[
        'app.x_due_job_expiry(integer)',
        'app.x_due_alert_delivery(integer)',
        'app.x_due_recompile(integer)'
    ]
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', signature, web);
    END LOOP;
END
$do$;
