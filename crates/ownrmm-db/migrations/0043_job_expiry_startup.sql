-- Migration 43: startup job expiry lease reclamation and due-expiry readiness check (`docs/spec/protocol.md`,
-- `PR-146`, `PR-157`; `docs/spec/multi-tenancy.md`, `MT-41`, `MT-93`, `MT-95`; `D-4`, `TM-56`).
--
-- Forward-only and additive:
-- - Keeps existing `app.x_due_job_expiry(integer)` intact for rolling-deploy compatibility and periodic sweeps.
-- - Adds `app.x_due_job_expiry_startup(p_limit integer)` to reclaim stale predecessor leases immediately once
--   the single active server holds the `TM-56` fence, still bounded to `0..=500` rows in a `MATERIALIZED` CTE
--   with `FOR NO KEY UPDATE OF j SKIP LOCKED`.
-- - Adds read-only `app.x_has_due_job_expiry() -> boolean` ignoring `lease_until` so neither startup nor
--   periodic sweeps declare startup expiry complete while any due expired job remains unreconciled.

CREATE FUNCTION app.x_due_job_expiry_startup(p_limit integer)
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

CREATE FUNCTION app.x_has_due_job_expiry()
    RETURNS boolean
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    SELECT EXISTS (
        SELECT 1
        FROM app.jobs AS j
        JOIN app.tenants AS t ON t.id = j.tenant_id
        WHERE t.archived_at IS NULL
          AND (
              (j.state IN ('queued', 'sent', 'acknowledged')
               AND j.start_nonce_sha256 IS NULL
               AND j.expires_at <= now())
              OR (j.state IN ('granted', 'running')
                  AND j.expires_at <= now() - interval '30 days')
          )
    )
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
    signature text;
BEGIN
    FOREACH signature IN ARRAY ARRAY[
        'app.x_due_job_expiry_startup(integer)',
        'app.x_has_due_job_expiry()'
    ]
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', signature, web);
    END LOOP;
END
$do$;
