-- Migration 52: P6.2b security review fixes for `ownrmm-db` (`SR-009`, `SR-010`, `SR-011`; `MT-35`,
-- `MT-40`, `MT-93`, `MT-95`, `MT-280`, `MT-284`, `MT-322`, `TM-53`, `Q-280`).
--
-- Forward-only and additive (`D-4`, `TM-56`):
-- 1. Replaces `app.x_drop_signature_withdrawals(integer)` with a `MATERIALIZED` CTE (`MT-93`),
--    `SET lock_timeout = '5s'`, and a tenant-scoped child `DELETE` using `signature_withdrawal_devices_one`.
-- 2. Widens `device_uninstall_requests_status` with `'restore_quarantined'` (`Q-280`, `MT-322`) without
--    introducing `'cancelled'` (`MT-280`); running servers only query `status = 'pending'` via `request_from_raw`.
-- 3. Restores `p_epoch IS NULL`, `array_ndims(...) <> 1`, and `cardinality(...) > 5000` validation (`22023`)
--    plus `SET lock_timeout = '5s'` on `app.x_presence_flush` (`MT-35`, `MT-40`).

-- ---------------------------------------------------------------------------------------------------------
-- 1. `SR-009`: bounded, tenant-indexed `app.x_drop_signature_withdrawals` (`MT-93`)
-- ---------------------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION app.x_drop_signature_withdrawals(p_limit integer)
    RETURNS integer
    LANGUAGE plpgsql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
    SET lock_timeout = '5s'
AS $fn$
DECLARE
    due_tenants uuid[];
    due_ids uuid[];
BEGIN
    WITH due AS MATERIALIZED (
        SELECT w.tenant_id, w.id
        FROM app.signature_withdrawals AS w
        JOIN app.tenants AS t ON t.id = w.tenant_id
        LEFT JOIN app.devices AS d ON d.tenant_id = w.tenant_id AND d.id = w.device_id
        WHERE w.ends_at <= now() - interval '1 day'
           OR d.revoked_at IS NOT NULL
           OR d.agent_removed_at IS NOT NULL
           OR t.archived_at IS NOT NULL
        ORDER BY w.tenant_id ASC, w.id ASC
        LIMIT least(greatest(coalesce(p_limit, 0), 0), 500)
        FOR UPDATE OF w SKIP LOCKED
    )
    SELECT coalesce(array_agg(found.tenant_id ORDER BY found.tenant_id, found.id), '{}'),
           coalesce(array_agg(found.id ORDER BY found.tenant_id, found.id), '{}')
    INTO due_tenants, due_ids
    FROM due AS found;

    IF cardinality(due_ids) = 0 THEN
        RETURN 0;
    END IF;

    DELETE FROM app.signature_withdrawal_devices AS s
    USING unnest(due_tenants, due_ids) AS d (tenant_id, withdrawal_id)
    WHERE s.tenant_id = d.tenant_id
      AND s.withdrawal_id = d.withdrawal_id;

    DELETE FROM app.signature_withdrawals AS w
    USING unnest(due_tenants, due_ids) AS d (tenant_id, id)
    WHERE w.tenant_id = d.tenant_id
      AND w.id = d.id;

    RETURN cardinality(due_ids);
END
$fn$;

-- ---------------------------------------------------------------------------------------------------------
-- 2. `SR-010`: restore-quarantine terminal status for `app.device_uninstall_requests` (`Q-280`, `MT-322`)
-- ---------------------------------------------------------------------------------------------------------

ALTER TABLE app.device_uninstall_requests
    DROP CONSTRAINT device_uninstall_requests_status,
    ADD CONSTRAINT device_uninstall_requests_status CHECK (
        status IN (
            'pending', 'confirmed', 'superseded_local', 'device_revoked',
            'tenant_archived', 'restore_quarantined'
        )
    );

-- ---------------------------------------------------------------------------------------------------------
-- 3. `SR-011`: restore 1-D cardinality cap and `p_epoch IS NULL` validation on `app.x_presence_flush`
-- ---------------------------------------------------------------------------------------------------------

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
    SET lock_timeout = '5s'
AS $fn$
DECLARE
    n integer := coalesce(cardinality(p_tenant_ids), 0);
    updated integer := 0;
BEGIN
    IF p_epoch IS NULL
        OR coalesce(array_ndims(p_tenant_ids), 1) <> 1
        OR coalesce(array_ndims(p_device_ids), 1) <> 1
        OR coalesce(array_ndims(p_seen_at), 1) <> 1
        OR coalesce(array_ndims(p_connected), 1) <> 1
        OR n <> coalesce(cardinality(p_device_ids), 0)
        OR n <> coalesce(cardinality(p_seen_at), 0)
        OR n <> coalesce(cardinality(p_connected), 0)
        OR n > 5000
    THEN
        RAISE EXCEPTION 'x_presence_flush: non-null epoch and four 1-D arrays of one length, at most 5000'
            USING ERRCODE = '22023';
    END IF;
    IF n = 0 THEN
        RETURN 0;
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
          AND d.agent_removed_at IS NULL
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

DO $do$
DECLARE
    web name := current_database() || '_web';
    signature text;
BEGIN
    FOREACH signature IN ARRAY ARRAY[
        'app.x_drop_signature_withdrawals(integer)',
        'app.x_presence_flush(bigint, uuid[], uuid[], timestamptz[], boolean[])'
    ]
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', signature, web);
    END LOOP;
END
$do$;
