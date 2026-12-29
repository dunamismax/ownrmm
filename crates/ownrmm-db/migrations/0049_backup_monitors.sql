-- Migration 49: tenant backup monitor settings, backup monitor state partial index, and
-- cross-tenant backup sweep tenant list (`P4.2`; `docs/spec/backup-monitoring.md`, `BK-18` to `BK-28`;
-- `docs/spec/alerting.md`, `AL-47`; `docs/spec/multi-tenancy.md`, `MT-304` to `MT-309`; `D-4`, `TM-56`).
--
-- Forward-only and strictly additive (`D-4`):
-- - Adds six defaulted/nullable backup monitor columns on `app.tenant_settings` so live pre-0049 servers
--   continue unaffected during rolling upgrade.
-- - Adds partial index `monitor_states_tenant_backup_status` on `app.monitor_states`.
-- - Adds read-only `STABLE SECURITY DEFINER` `app.x_backup_sweep_tenants(uuid, integer)`.

-- ---------------------------------------------------------------------------------------------------------
-- 1. Tenant backup monitor settings on `app.tenant_settings` (`BK-19`, `MT-304.1`)
-- ---------------------------------------------------------------------------------------------------------

ALTER TABLE app.tenant_settings
    ADD COLUMN backup_monitor_mode text NOT NULL DEFAULT 'detected',
    ADD COLUMN backup_overdue_after_hours integer NOT NULL DEFAULT 36,
    ADD COLUMN backup_report_stale_after_hours integer NOT NULL DEFAULT 3,
    ADD COLUMN backup_transient_after_hours integer NOT NULL DEFAULT 6,
    ADD COLUMN backup_no_report_grace_hours integer NOT NULL DEFAULT 3,
    ADD COLUMN backup_settings_updated_at timestamptz,
    ADD CONSTRAINT tenant_settings_backup_monitor_mode CHECK (
        backup_monitor_mode IN ('off', 'detected', 'required')
    ),
    ADD CONSTRAINT tenant_settings_backup_overdue_hours CHECK (
        backup_overdue_after_hours BETWEEN 1 AND 720
    ),
    ADD CONSTRAINT tenant_settings_backup_stale_hours CHECK (
        backup_report_stale_after_hours BETWEEN 1 AND 168
    ),
    ADD CONSTRAINT tenant_settings_backup_transient_hours CHECK (
        backup_transient_after_hours BETWEEN 1 AND 72
    ),
    ADD CONSTRAINT tenant_settings_backup_no_report_grace_hours CHECK (
        backup_no_report_grace_hours BETWEEN 1 AND 168
    );

-- ---------------------------------------------------------------------------------------------------------
-- 2. Partial index for device-level `backup_status` monitor joins (`MT-304.2`)
-- ---------------------------------------------------------------------------------------------------------

CREATE INDEX monitor_states_tenant_backup_status
    ON app.monitor_states (tenant_id, device_id)
    WHERE kind = 'backup_status';

-- ---------------------------------------------------------------------------------------------------------
-- 3. Cross-tenant active tenant list for periodic backup monitor sweeps (`MT-35`, `MT-36`, `MT-304.3`)
-- ---------------------------------------------------------------------------------------------------------

CREATE FUNCTION app.x_backup_sweep_tenants(
    p_after_id uuid,
    p_limit integer
) RETURNS TABLE (tenant_id uuid)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = app, pg_temp
AS $fn$
    SELECT t.id AS tenant_id
    FROM app.tenants AS t
    LEFT JOIN app.tenant_settings AS ts
      ON ts.tenant_id = t.id AND ts.id = t.id
    WHERE t.archived_at IS NULL
      AND (p_after_id IS NULL OR t.id > p_after_id)
      AND (
          coalesce(ts.backup_monitor_mode, 'detected') <> 'off'
          OR EXISTS (
              SELECT 1
              FROM app.monitor_states AS ms
              JOIN app.devices AS d
                ON d.tenant_id = ms.tenant_id AND d.id = ms.device_id
              WHERE ms.tenant_id = t.id
                AND ms.kind = 'backup_status'
                AND ms.phase <> 'healthy'
                AND d.revoked_at IS NULL
                AND d.agent_removed_at IS NULL
          )
      )
    ORDER BY t.id ASC
    LIMIT least(greatest(coalesce(p_limit, 0), 0), 100)
$fn$;

REVOKE ALL ON FUNCTION app.x_backup_sweep_tenants(uuid, integer) FROM PUBLIC;

DO $do$
DECLARE
    web text := current_database() || '_web';
BEGIN
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION app.x_backup_sweep_tenants(uuid, integer) TO %I',
        web
    );
END
$do$;
