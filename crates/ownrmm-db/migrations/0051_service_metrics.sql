-- Migration 51: read-only cross-tenant service queue metrics (`P6.3b`, `MT-316`, `MT-317`, `TM-56`).
--
-- Forward-only and strictly additive (`D-4`, `TM-56`):
-- - Adds partial index `jobs_queued_created` on `app.jobs (created_at) WHERE state = 'queued'` alongside
--   existing `jobs_unacknowledged_expiry` and `alert_deliveries_due` so cross-tenant queue depth and overdue
--   lag queries avoid scanning completed historical rows.
-- - Adds read-only `SECURITY DEFINER` function `app.x_service_queue_metrics()` (`EXECUTE` revoked from
--   `PUBLIC` and granted solely to `<db>_web`) returning strictly four aggregate scalars and zero tenant,
--   device, script, alert, or secret identifiers.

CREATE INDEX jobs_queued_created
    ON app.jobs (created_at)
    WHERE state = 'queued';

CREATE FUNCTION app.x_service_queue_metrics()
    RETURNS TABLE (
        job_queue_depth bigint,
        job_queue_oldest_age_seconds double precision,
        alert_delivery_queue_depth bigint,
        alert_delivery_oldest_age_seconds double precision
    )
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    SELECT
        (
            SELECT pg_catalog.count(*)::bigint
            FROM app.jobs AS j
            WHERE j.state = 'queued'
        ) AS job_queue_depth,
        greatest(
            coalesce(
                (
                    SELECT pg_catalog.date_part('epoch', pg_catalog.now() - pg_catalog.min(j.expires_at))
                    FROM app.jobs AS j
                    WHERE j.state = 'queued'
                      AND j.expires_at <= pg_catalog.now()
                ),
                0.0::double precision
            ),
            coalesce(
                (
                    SELECT pg_catalog.date_part('epoch', pg_catalog.now() - pg_catalog.min(j.created_at))
                    FROM app.jobs AS j
                    JOIN app.devices AS d
                      ON d.tenant_id = j.tenant_id
                     AND d.id = j.device_id
                    JOIN app.tenants AS t
                      ON t.id = j.tenant_id
                    JOIN app.platform_state AS ps
                      ON ps.singleton
                    WHERE j.state = 'queued'
                      AND d.connected
                      AND d.presence_epoch = ps.presence_epoch
                      AND d.revoked_at IS NULL
                      AND d.agent_removed_at IS NULL
                      AND t.archived_at IS NULL
                ),
                0.0::double precision
            ),
            0.0::double precision
        )::double precision AS job_queue_oldest_age_seconds,
        (
            SELECT pg_catalog.count(*)::bigint
            FROM app.alert_deliveries AS d
            WHERE d.status IN ('pending', 'retrying')
        ) AS alert_delivery_queue_depth,
        greatest(
            coalesce(
                (
                    SELECT pg_catalog.date_part('epoch', pg_catalog.now() - pg_catalog.min(d.next_attempt_at))
                    FROM app.alert_deliveries AS d
                    WHERE d.status IN ('pending', 'retrying')
                      AND d.next_attempt_at <= pg_catalog.now()
                ),
                0.0::double precision
            ),
            0.0::double precision
        )::double precision AS alert_delivery_oldest_age_seconds;
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    REVOKE ALL ON FUNCTION app.x_service_queue_metrics() FROM PUBLIC;
    EXECUTE format('GRANT EXECUTE ON FUNCTION app.x_service_queue_metrics() TO %I', web);
END
$do$;
