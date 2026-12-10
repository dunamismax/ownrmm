-- Migration 3: the paths that run before the server knows the tenant, or across tenants.
--
-- Built from docs/spec/multi-tenancy.md, section 7. These functions are the complete list of ways the web role
-- reaches across tenants (MT-35): each is SECURITY DEFINER, so it runs with the owner's rights for one narrow
-- lookup; each is named `x_`, sets its own search_path, names every object with its schema, takes only typed
-- parameters, and returns the least its caller needs. EXECUTE is granted to the web role alone, in the block at
-- the end of this file, in the same transaction that creates them; the owner's default privileges already keep
-- it from PUBLIC, and the block revokes it again so that this file does not depend on that.
--
-- A sweep reads the database's clock, not the caller's: a lease is a promise between workers, and they share
-- one database.
--
-- docs/schema.md lists every function here. Never edit this file once it has been applied anywhere.

-- MT-37: the tenants an operator may open, with the role held in each. An archived tenant and a disabled
-- operator give nothing.
CREATE FUNCTION app.x_operator_tenants(p_operator_id uuid)
    RETURNS TABLE (tenant_id uuid, tenant_name text, role text)
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    SELECT r.tenant_id, t.name, r.role
    FROM app.operator_tenant_roles AS r
    JOIN app.tenants AS t ON t.id = r.tenant_id
    JOIN app.operators AS o ON o.id = r.operator_id
    WHERE r.operator_id = p_operator_id
      AND t.archived_at IS NULL
      AND o.disabled_at IS NULL
    ORDER BY t.name, r.tenant_id
$fn$;

-- MT-38: the tenant of the enrollment token with this hash, or null.
CREATE FUNCTION app.x_enrollment_token_tenant(p_token_sha256 bytea)
    RETURNS uuid
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    SELECT e.tenant_id
    FROM app.enrollment_tokens AS e
    JOIN app.tenants AS t ON t.id = e.tenant_id
    WHERE e.token_sha256 = p_token_sha256
      AND t.archived_at IS NULL
$fn$;

-- MT-39: the tenant of this device, or null. For the agent listener alone.
CREATE FUNCTION app.x_device_tenant(p_device_id uuid)
    RETURNS uuid
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    SELECT d.tenant_id
    FROM app.devices AS d
    JOIN app.tenants AS t ON t.id = d.tenant_id
    WHERE d.id = p_device_id
      AND t.archived_at IS NULL
$fn$;

-- MT-40: write a batch of presence. It touches three columns of devices whose (tenant_id, id) it was given, and
-- creates no row. Returns how many devices it updated.
CREATE FUNCTION app.x_presence_flush(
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

    UPDATE app.devices AS d
    SET last_seen_at = u.seen_at, connected = u.connected, presence_epoch = p_epoch
    FROM (
        SELECT DISTINCT ON (b.tenant_id, b.device_id) b.tenant_id, b.device_id, b.seen_at, b.connected
        FROM unnest(p_tenant_ids, p_device_ids, p_seen_at, p_connected)
            WITH ORDINALITY AS b (tenant_id, device_id, seen_at, connected, position)
        WHERE b.tenant_id IS NOT NULL AND b.device_id IS NOT NULL AND b.seen_at IS NOT NULL
            AND b.connected IS NOT NULL
        ORDER BY b.tenant_id, b.device_id, b.position DESC
    ) AS u
    WHERE d.tenant_id = u.tenant_id AND d.id = u.device_id;

    GET DIAGNOSTICS updated = ROW_COUNT;
    RETURN updated;
END
$fn$;

-- MT-41: jobs that nobody acknowledged by their expiry (PR-84). Claims up to p_limit with a five-minute lease
-- and returns (tenant_id, id) pairs; the worker then ends each inside that tenant's TenantScope.
CREATE FUNCTION app.x_due_job_expiry(p_limit integer)
    RETURNS TABLE (tenant_id uuid, id uuid)
    LANGUAGE sql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    WITH due AS (
        SELECT j.tenant_id, j.id
        FROM app.jobs AS j
        JOIN app.tenants AS t ON t.id = j.tenant_id
        WHERE j.state IN ('queued', 'sent')
          AND j.expires_at <= now()
          AND (j.lease_until IS NULL OR j.lease_until <= now())
          AND t.archived_at IS NULL
        ORDER BY j.expires_at, j.id
        LIMIT least(greatest(coalesce(p_limit, 0), 0), 500)
        FOR UPDATE OF j SKIP LOCKED
    )
    UPDATE app.jobs AS j
    SET lease_until = now() + interval '5 minutes'
    FROM due
    WHERE j.tenant_id = due.tenant_id AND j.id = due.id
    RETURNING j.tenant_id, j.id
$fn$;

-- MT-41: alerts waiting to be sent (P2.6 builds the sender).
CREATE FUNCTION app.x_due_alert_delivery(p_limit integer)
    RETURNS TABLE (tenant_id uuid, id uuid)
    LANGUAGE sql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    WITH due AS (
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

-- MT-41, MT-86: devices whose compiled policy is missing, or was compiled from an older global policy or older
-- built-in defaults than the current ones. A revoked device is not compiled for.
CREATE FUNCTION app.x_due_recompile(p_limit integer)
    RETURNS TABLE (tenant_id uuid, id uuid)
    LANGUAGE sql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    WITH due AS (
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
        FOR UPDATE OF d SKIP LOCKED
    )
    UPDATE app.devices AS d
    SET policy_lease_until = now() + interval '5 minutes'
    FROM due
    WHERE d.tenant_id = due.tenant_id AND d.id = due.id
    RETURNING d.tenant_id, d.id
$fn$;

-- MT-44: every tenant with its counts, for a super_admin, by name and then id. It refuses anyone else.
CREATE FUNCTION app.x_sa_tenants(p_operator_id uuid, p_after_name text, p_after_id uuid, p_limit integer)
    RETURNS TABLE (tenant_id uuid, name text, archived boolean, sites bigint, devices bigint)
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
        RAISE EXCEPTION 'x_sa_tenants: not an active super_admin' USING ERRCODE = '42501';
    END IF;

    RETURN QUERY
    SELECT t.id,
           t.name,
           t.archived_at IS NOT NULL,
           (SELECT count(*) FROM app.sites AS s WHERE s.tenant_id = t.id),
           (SELECT count(*) FROM app.devices AS d WHERE d.tenant_id = t.id AND d.revoked_at IS NULL)
    FROM app.tenants AS t
    WHERE p_after_id IS NULL OR (t.name, t.id) > (coalesce(p_after_name, ''), p_after_id)
    ORDER BY t.name, t.id
    LIMIT least(greatest(coalesce(p_limit, 0), 0), 200);
END
$fn$;

-- MT-44: one fleet table over every tenant that is not archived, for a super_admin, by device id.
CREATE FUNCTION app.x_sa_devices(p_operator_id uuid, p_after_id uuid, p_limit integer)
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
      AND (p_after_id IS NULL OR d.id > p_after_id)
    ORDER BY d.id
    LIMIT least(greatest(coalesce(p_limit, 0), 0), 200);
END
$fn$;

-- MT-84: make the partitions of the two metric tables ahead of time, and drop the ones past their retention
-- (Q-12: 14 days of samples, 13 months of rollups). The one function here that runs DDL. It takes no parameter:
-- every partition's name is built from the clock, in UTC, and written with format('%I'). Each partition is a
-- table of its own, so each gets row-level security and the policy of MT-31, and every privilege on it is
-- revoked from the web role, which reaches rows only through the parent. Returns how many partitions it made
-- or dropped. A server that was off for longer than the look-back below (400 days, 60 months) leaves older
-- partitions for the instance's administrator.
CREATE FUNCTION app.x_roll_partitions()
    RETURNS integer
    LANGUAGE plpgsql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
    SET lock_timeout = '5s'
AS $fn$
DECLARE
    web name := current_database() || '_web';
    today date := (now() AT TIME ZONE 'UTC')::date;
    this_month date := date_trunc('month', now() AT TIME ZONE 'UTC')::date;
    starts date;
    partition name;
    changed integer := 0;
BEGIN
    -- Two servers starting together must not both try to make the same table.
    PERFORM pg_advisory_xact_lock(hashtextextended('app.x_roll_partitions', 0));

    -- Samples: yesterday (a late heartbeat) to three days ahead.
    FOR offset_days IN -1..3 LOOP
        starts := today + offset_days;
        partition := 'metric_samples_' || to_char(starts, 'YYYYMMDD');
        IF to_regclass(format('app.%I', partition)) IS NULL THEN
            EXECUTE format(
                'CREATE TABLE app.%I PARTITION OF app.metric_samples FOR VALUES FROM (%L) TO (%L)',
                partition, starts::timestamp AT TIME ZONE 'UTC', (starts + 1)::timestamp AT TIME ZONE 'UTC'
            );
            EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', partition);
            EXECUTE format(
                'CREATE POLICY tenant_isolation ON app.%I FOR ALL TO %I '
                'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
                partition, web
            );
            EXECUTE format('REVOKE ALL ON app.%I FROM %I', partition, web);
            changed := changed + 1;
        END IF;
    END LOOP;

    -- Rollups: last month to next month.
    FOR offset_months IN -1..1 LOOP
        starts := (this_month + make_interval(months => offset_months))::date;
        partition := 'metric_rollups_' || to_char(starts, 'YYYYMM');
        IF to_regclass(format('app.%I', partition)) IS NULL THEN
            EXECUTE format(
                'CREATE TABLE app.%I PARTITION OF app.metric_rollups FOR VALUES FROM (%L) TO (%L)',
                partition,
                starts::timestamp AT TIME ZONE 'UTC',
                (starts + interval '1 month')::timestamp AT TIME ZONE 'UTC'
            );
            EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', partition);
            EXECUTE format(
                'CREATE POLICY tenant_isolation ON app.%I FOR ALL TO %I '
                'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
                partition, web
            );
            EXECUTE format('REVOKE ALL ON app.%I FROM %I', partition, web);
            changed := changed + 1;
        END IF;
    END LOOP;

    -- Past retention: a day of samples that ended more than 14 days ago.
    FOR offset_days IN 16..400 LOOP
        partition := 'metric_samples_' || to_char(today - offset_days, 'YYYYMMDD');
        IF to_regclass(format('app.%I', partition)) IS NOT NULL THEN
            EXECUTE format('DROP TABLE app.%I', partition);
            changed := changed + 1;
        END IF;
    END LOOP;

    -- Past retention: a month of rollups that ended more than 13 months ago.
    FOR offset_months IN 15..60 LOOP
        partition := 'metric_rollups_' || to_char(this_month - make_interval(months => offset_months), 'YYYYMM');
        IF to_regclass(format('app.%I', partition)) IS NOT NULL THEN
            EXECUTE format('DROP TABLE app.%I', partition);
            changed := changed + 1;
        END IF;
    END LOOP;

    RETURN changed;
END
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
    signature text;
BEGIN
    FOREACH signature IN ARRAY ARRAY[
        'app.x_operator_tenants(uuid)',
        'app.x_enrollment_token_tenant(bytea)',
        'app.x_device_tenant(uuid)',
        'app.x_presence_flush(bigint, uuid[], uuid[], timestamptz[], boolean[])',
        'app.x_due_job_expiry(integer)',
        'app.x_due_alert_delivery(integer)',
        'app.x_due_recompile(integer)',
        'app.x_sa_tenants(uuid, text, uuid, integer)',
        'app.x_sa_devices(uuid, uuid, integer)',
        'app.x_roll_partitions()'
    ]
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', signature, web);
    END LOOP;
END
$do$;

-- The first partitions exist from the first migration on; the server calls the function again on a timer.
SELECT app.x_roll_partitions();
