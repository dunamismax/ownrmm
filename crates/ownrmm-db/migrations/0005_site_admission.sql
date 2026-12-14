-- Migration 5: site and enrollment admission columns, pagination indexes, cross-tenant function updates,
-- and retention of enrollment token digests (P1.3b).
--
-- Built from docs/spec/multi-tenancy.md (MT-7, MT-38 to MT-40, MT-44, MT-95, MT-97, MT-100 to MT-106) and
-- docs/spec/protocol.md (PR-35 to PR-37, PR-49, PR-51, PR-125, PR-127, PR-149, PR-159 to PR-161).
-- docs/schema.md explains every column, index and function.
--
-- Never edit this file once it has been applied anywhere: add a new migration (AGENTS.md, section 8).

-- Audit-throttling timestamps and negotiated protocol version on devices (PR-149, PR-160, PR-161, MT-105).
ALTER TABLE app.devices
    ADD COLUMN last_handshake_failure_audit_at timestamptz,
    ADD COLUMN last_duplicate_audit_at timestamptz,
    ADD COLUMN last_protocol_version integer,
    ADD CONSTRAINT devices_last_protocol_version_range
        CHECK (last_protocol_version IS NULL OR last_protocol_version >= 1);

-- Keyset pagination indexes (MT-103):
-- - enrollment tokens newest first: (created_at DESC, id DESC)
-- - devices by hostname with NULLs last: (hostname ASC NULLS LAST, id ASC), superseding devices_tenant_hostname
-- - devices with NULL hostname by id: partial (tenant_id, id) WHERE hostname IS NULL
CREATE INDEX enrollment_tokens_tenant_created
    ON app.enrollment_tokens (tenant_id, created_at DESC, id DESC);
CREATE INDEX devices_tenant_hostname_id
    ON app.devices (tenant_id, hostname ASC NULLS LAST, id ASC);
DROP INDEX app.devices_tenant_hostname;
CREATE INDEX devices_tenant_null_hostname_id
    ON app.devices (tenant_id, id)
    WHERE hostname IS NULL;

-- MT-7, MT-39: find a device's tenant even when that tenant is archived, so the handshake can verify the
-- device's key inside a read-only TenantScope and close with 4403 instead of 4401 (PR-49, PR-112).
CREATE OR REPLACE FUNCTION app.x_device_tenant(p_device_id uuid)
    RETURNS uuid
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    SELECT d.tenant_id
    FROM app.devices AS d
    WHERE d.id = p_device_id
$fn$;

-- MT-40, MT-95, MT-103: write a batch of presence, locking target device rows in ascending (tenant_id, id)
-- order so an archive never deadlocks with a flush. Updates only active devices of active tenants for the
-- current presence epoch, never overwriting a newer epoch or marking a revoked/archived device connected.
CREATE OR REPLACE FUNCTION app.x_presence_flush(
    p_epoch bigint,
    p_tenant_ids uuid[],
    p_device_ids uuid[],
    p_seen_at timestamptz[],
    p_connected boolean[]
)
    RETURNS integer
    LANGUAGE plpgsql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
DECLARE
    batch integer := coalesce(cardinality(p_tenant_ids), 0);
    updated integer;
BEGIN
    IF p_epoch IS NULL
        OR batch > 5000
        OR coalesce(cardinality(p_device_ids), 0) <> batch
        OR coalesce(cardinality(p_seen_at), 0) <> batch
        OR coalesce(cardinality(p_connected), 0) <> batch
    THEN
        RAISE EXCEPTION 'x_presence_flush: four arrays of one length, at most 5000' USING ERRCODE = '22023';
    END IF;

    WITH due AS MATERIALIZED (
        SELECT d.tenant_id, d.id, u.seen_at, u.connected
        FROM (
            SELECT DISTINCT ON (b.tenant_id, b.device_id)
                   b.tenant_id, b.device_id, b.seen_at, b.connected
            FROM unnest(p_tenant_ids, p_device_ids, p_seen_at, p_connected)
                WITH ORDINALITY AS b (tenant_id, device_id, seen_at, connected, position)
            WHERE b.tenant_id IS NOT NULL AND b.device_id IS NOT NULL
              AND b.seen_at IS NOT NULL AND b.connected IS NOT NULL
            ORDER BY b.tenant_id, b.device_id, b.position DESC
        ) AS u
        JOIN app.devices AS d ON d.tenant_id = u.tenant_id AND d.id = u.device_id
        JOIN app.tenants AS t ON t.id = d.tenant_id
        CROSS JOIN app.platform_state AS s
        WHERE t.archived_at IS NULL
          AND d.revoked_at IS NULL
          AND d.presence_epoch <= p_epoch
          AND p_epoch = s.presence_epoch
        ORDER BY d.tenant_id, d.id
        FOR NO KEY UPDATE OF d
    )
    UPDATE app.devices AS d
    SET last_seen_at = due.seen_at, connected = due.connected, presence_epoch = p_epoch
    FROM due
    WHERE d.tenant_id = due.tenant_id AND d.id = due.id;

    GET DIAGNOSTICS updated = ROW_COUNT;
    RETURN updated;
END
$fn$;

-- MT-44, MT-103: every tenant with its counts, for a super_admin, ordered by (name ASC, id ASC).
-- When p_after_id is given and p_after_name is null, resolve the cursor tenant's name by id and return an
-- empty result when p_after_id does not exist (tenant rows are never deleted, MT-7).
CREATE OR REPLACE FUNCTION app.x_sa_tenants(
    p_operator_id uuid,
    p_after_name text,
    p_after_id uuid,
    p_limit integer
)
    RETURNS TABLE (tenant_id uuid, name text, archived boolean, sites bigint, devices bigint)
    LANGUAGE plpgsql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
DECLARE
    v_after_name text;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM app.operators AS o
        WHERE o.id = p_operator_id AND o.is_super_admin AND o.disabled_at IS NULL
    ) THEN
        RAISE EXCEPTION 'x_sa_tenants: not an active super_admin' USING ERRCODE = '42501';
    END IF;

    IF p_after_id IS NOT NULL THEN
        IF p_after_name IS NULL THEN
            SELECT t.name INTO v_after_name FROM app.tenants AS t WHERE t.id = p_after_id;
            IF NOT FOUND THEN
                RETURN;
            END IF;
        ELSE
            v_after_name := p_after_name;
        END IF;
    END IF;

    RETURN QUERY
    SELECT t.id,
           t.name,
           t.archived_at IS NOT NULL,
           (SELECT count(*) FROM app.sites AS s WHERE s.tenant_id = t.id),
           (SELECT count(*) FROM app.devices AS d WHERE d.tenant_id = t.id AND d.revoked_at IS NULL)
    FROM app.tenants AS t
    WHERE p_after_id IS NULL OR (t.name, t.id) > (v_after_name, p_after_id)
    ORDER BY t.name, t.id
    LIMIT least(greatest(coalesce(p_limit, 0), 0), 200);
END
$fn$;

-- MT-44, MT-103: one fleet table over every non-archived tenant, for a super_admin, ordered by device id
-- ascending, with optional revoked-device inclusion. Replace the 3-argument signature so pg_proc keeps one
-- x_sa_devices entry.
DROP FUNCTION app.x_sa_devices(uuid, uuid, integer);

CREATE FUNCTION app.x_sa_devices(
    p_operator_id uuid,
    p_include_revoked boolean,
    p_after_id uuid,
    p_limit integer
)
    RETURNS TABLE (
        tenant_id uuid,
        tenant_name text,
        device_id uuid,
        site_id uuid,
        hostname text,
        ring text,
        connected boolean,
        last_seen_at timestamptz,
        revoked boolean
    )
    LANGUAGE plpgsql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM app.operators AS o
        WHERE o.id = p_operator_id AND o.is_super_admin AND o.disabled_at IS NULL
    ) THEN
        RAISE EXCEPTION 'x_sa_devices: not an active super_admin' USING ERRCODE = '42501';
    END IF;

    RETURN QUERY
    SELECT d.tenant_id,
           t.name,
           d.id,
           d.site_id,
           d.hostname,
           d.ring,
           d.connected AND d.presence_epoch = s.presence_epoch,
           d.last_seen_at,
           d.revoked_at IS NOT NULL
    FROM app.devices AS d
    JOIN app.tenants AS t ON t.id = d.tenant_id
    CROSS JOIN app.platform_state AS s
    WHERE t.archived_at IS NULL
      AND (coalesce(p_include_revoked, false) OR d.revoked_at IS NULL)
      AND (p_after_id IS NULL OR d.id > p_after_id)
    ORDER BY d.id
    LIMIT least(greatest(coalesce(p_limit, 0), 0), 200);
END
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
    signature text;
BEGIN
    -- Enrollment token digests stay so PR-35 repeats keep working after a token is spent, expired or revoked
    -- (PR-35, MT-20, MT-103, MT-104).
    EXECUTE format('REVOKE DELETE ON app.enrollment_tokens FROM %I', web);

    FOREACH signature IN ARRAY ARRAY[
        'app.x_device_tenant(uuid)',
        'app.x_presence_flush(bigint, uuid[], uuid[], timestamptz[], boolean[])',
        'app.x_sa_tenants(uuid, text, uuid, integer)',
        'app.x_sa_devices(uuid, boolean, uuid, integer)'
    ]
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', signature, web);
    END LOOP;
END
$do$;
