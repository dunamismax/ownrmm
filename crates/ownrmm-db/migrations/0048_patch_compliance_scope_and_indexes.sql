-- Migration 48: cross-tenant active-scope resolver for super_admin patch compliance views and
-- additive partial indexes for patch compliance, pending reboots, and OS/ESU inventory reads
-- (`P3.3b`; `docs/spec/multi-tenancy.md`, `MT-293` to `MT-297`, `MT-35`, `MT-36`, `MT-44`, `MT-94`,
-- `D-4`, `TM-56`).
--
-- Forward-only and strictly additive (`D-4`):
-- - Adds `app.x_sa_active_tenant_scope(uuid, uuid, uuid, integer)` (`STABLE SECURITY DEFINER`).
-- - Adds three partial indexes on existing tables with zero schema breaking changes.

-- ---------------------------------------------------------------------------------------------------------
-- 1. Cross-tenant active tenant/site scope resolver (`MT-294`, `MT-295`, `MT-297`)
-- ---------------------------------------------------------------------------------------------------------

CREATE FUNCTION app.x_sa_active_tenant_scope(
    p_operator_id uuid,
    p_tenant_id uuid,
    p_site_id uuid,
    p_limit integer
) RETURNS TABLE (tenant_id uuid)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = app, pg_temp
AS $$
DECLARE
    v_site_tenant_id uuid;
BEGIN
    IF p_operator_id IS NULL OR NOT EXISTS (
        SELECT 1
        FROM app.operators AS o
        WHERE o.id = p_operator_id
          AND o.is_super_admin
          AND o.disabled_at IS NULL
    ) THEN
        RAISE EXCEPTION 'super_admin required' USING ERRCODE = '42501';
    END IF;

    IF p_limit IS NULL OR p_limit < 0 THEN
        RAISE EXCEPTION 'limit must be non-negative' USING ERRCODE = '22023';
    END IF;

    IF p_tenant_id IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1
            FROM app.tenants AS t
            WHERE t.id = p_tenant_id
              AND t.archived_at IS NULL
        ) THEN
            RAISE EXCEPTION 'tenant not found' USING ERRCODE = 'P0002';
        END IF;
    END IF;

    IF p_site_id IS NOT NULL THEN
        SELECT s.tenant_id
        INTO v_site_tenant_id
        FROM app.sites AS s
        JOIN app.tenants AS t ON t.id = s.tenant_id
        WHERE s.id = p_site_id
          AND t.archived_at IS NULL
          AND (p_tenant_id IS NULL OR s.tenant_id = p_tenant_id);

        IF v_site_tenant_id IS NULL THEN
            RAISE EXCEPTION 'site not found' USING ERRCODE = 'P0002';
        END IF;

        RETURN QUERY SELECT v_site_tenant_id;
        RETURN;
    END IF;

    IF p_tenant_id IS NOT NULL THEN
        RETURN QUERY SELECT p_tenant_id;
        RETURN;
    END IF;

    RETURN QUERY
    SELECT t.id
    FROM app.tenants AS t
    WHERE t.archived_at IS NULL
    ORDER BY t.name ASC, t.id ASC
    LIMIT least(p_limit, 501);
END;
$$;

REVOKE ALL ON FUNCTION app.x_sa_active_tenant_scope(uuid, uuid, uuid, integer) FROM PUBLIC;

DO $do$
DECLARE
    web text := current_database() || '_web';
BEGIN
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION app.x_sa_active_tenant_scope(uuid, uuid, uuid, integer) TO %I',
        web
    );
END
$do$;

-- ---------------------------------------------------------------------------------------------------------
-- 2. Partial indexes for patch compliance, pending reboots, and OS/readiness reads (`MT-297`)
-- ---------------------------------------------------------------------------------------------------------

CREATE INDEX device_patch_outcomes_tenant_open
    ON app.device_patch_outcomes (tenant_id, device_id)
    WHERE state IN ('unknown', 'installed_unverified', 'unresolved', 'restart_pending');

CREATE INDEX monitor_states_tenant_pending_reboot
    ON app.monitor_states (tenant_id, device_id)
    WHERE kind = 'pending_reboot' AND last_sample_failing IS TRUE;

CREATE INDEX device_inventory_current_tenant_patch_sections
    ON app.device_inventory_current (tenant_id, device_id, section)
    WHERE section IN ('os', 'readiness');
