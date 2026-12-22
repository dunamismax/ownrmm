-- Migration 19: the jobs that a withdrawn approval cancels (`docs/spec/multi-tenancy.md`, `MT-99`, `MT-157`;
-- `docs/spec/protocol.md`, `PR-156`; `Q-88`; `P1.12`).
--
-- Forward-only and additive (`D-4`): two partial indexes and one function that only reads. A server that knows
-- nothing of them goes on as before.

-- The waiting jobs of one version: offered or not, and with no start grant. A version can have made very many
-- jobs, of which few wait, so `jobs_tenant_script_version` alone would read them all.
CREATE INDEX jobs_tenant_version_waiting
    ON app.jobs (tenant_id, tenant_script_version_id, device_id, id)
    WHERE tenant_script_version_id IS NOT NULL
      AND state IN ('queued', 'sent', 'acknowledged')
      AND start_nonce_sha256 IS NULL;
-- `x_waiting_job_tenants` reads across tenants, so this index leads with the version.
CREATE INDEX jobs_global_version_waiting
    ON app.jobs (global_script_version_id, tenant_id, device_id, id)
    WHERE global_script_version_id IS NOT NULL
      AND state IN ('queued', 'sent', 'acknowledged')
      AND start_nonce_sha256 IS NULL;

-- `MT-157`: the tenants in which a job of one version of the global library waits, each once, in ascending order.
CREATE FUNCTION app.x_waiting_job_tenants(p_version_id uuid)
    RETURNS TABLE (tenant_id uuid)
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    SELECT DISTINCT j.tenant_id
    FROM app.jobs AS j
    WHERE j.global_script_version_id = p_version_id
      AND j.state IN ('queued', 'sent', 'acknowledged')
      AND j.start_nonce_sha256 IS NULL
      AND j.started_at IS NULL
      AND j.cancelled_at IS NULL
      AND j.result_received_at IS NULL
      AND j.output_kept_bytes = 0
    ORDER BY j.tenant_id
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    REVOKE ALL ON FUNCTION app.x_waiting_job_tenants(uuid) FROM PUBLIC;
    EXECUTE format('GRANT EXECUTE ON FUNCTION app.x_waiting_job_tenants(uuid) TO %I', web);
END
$do$;
