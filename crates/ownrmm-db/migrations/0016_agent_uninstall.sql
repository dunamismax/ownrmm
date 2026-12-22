-- Migration 16: agent uninstall reporting, remote uninstall requests, immutable confirmed uninstall history,
-- and `agent_removed_at` exclusion across offline, presence, metric, and policy-recompile sweeps
-- (`docs/spec/multi-tenancy.md`, `MT-9`, `MT-139` to `MT-142`; `docs/spec/protocol.md`, `PR-182` to `PR-186`;
-- `docs/spec/alerting.md`, `AL-17`, `AL-42`; `P2.6f`).
--
-- Forward-only, expand-and-contract (`D-4`): additive columns, tables, and `app.x_sa_fleet_devices`, plus
-- signature-preserving `CREATE OR REPLACE` updates so running pre-`P2.6f` servers stay compatible during rollout.

-- ---------------------------------------------------------------------------------------------------------
-- 1. Additive `agent_removed_at` column on `app.devices` (`MT-139.1`)
-- ---------------------------------------------------------------------------------------------------------

ALTER TABLE app.devices
    ADD COLUMN agent_removed_at timestamptz;

-- ---------------------------------------------------------------------------------------------------------
-- 2. Tenant-owned table `app.device_uninstall_requests` (`MT-9`, `MT-139.2`)
-- ---------------------------------------------------------------------------------------------------------

CREATE TABLE app.device_uninstall_requests (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    requested_by uuid NOT NULL REFERENCES app.operators (id),
    status text NOT NULL DEFAULT 'pending',
    requested_at timestamptz NOT NULL,
    dispatched_at timestamptz,
    resolved_at timestamptz,
    CONSTRAINT device_uninstall_requests_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT device_uninstall_requests_tenant_device_id_key UNIQUE (tenant_id, device_id, id),
    CONSTRAINT device_uninstall_requests_device_fkey
        FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT device_uninstall_requests_status CHECK (
        status IN ('pending', 'confirmed', 'superseded_local', 'device_revoked', 'tenant_archived')
    ),
    CONSTRAINT device_uninstall_requests_resolved CHECK ((status = 'pending') = (resolved_at IS NULL))
);

CREATE UNIQUE INDEX device_uninstall_requests_one_pending_per_device
    ON app.device_uninstall_requests (tenant_id, device_id)
    WHERE status = 'pending';

CREATE INDEX device_uninstall_requests_tenant_device_time
    ON app.device_uninstall_requests (tenant_id, device_id, requested_at DESC, id DESC);

-- ---------------------------------------------------------------------------------------------------------
-- 3. Immutable tenant-owned table `app.device_uninstall_history` (`MT-9`, `MT-12`, `MT-20`, `MT-82`, `MT-139.3`)
-- ---------------------------------------------------------------------------------------------------------

CREATE TABLE app.device_uninstall_history (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    site_id uuid NOT NULL,
    device_id uuid NOT NULL,
    report_id uuid NOT NULL,
    uninstall_request_id uuid,
    source text NOT NULL,
    mechanism text NOT NULL,
    actor_kind text NOT NULL,
    operator_id uuid REFERENCES app.operators (id),
    actor_name text,
    actor_sid text,
    device_hostname text,
    agent_version text,
    reported_at timestamptz NOT NULL,
    time_source text NOT NULL,
    confirmed_at timestamptz NOT NULL,
    CONSTRAINT device_uninstall_history_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT device_uninstall_history_tenant_device_key UNIQUE (tenant_id, device_id),
    CONSTRAINT device_uninstall_history_site_fkey
        FOREIGN KEY (tenant_id, site_id) REFERENCES app.sites (tenant_id, id),
    CONSTRAINT device_uninstall_history_device_fkey
        FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT device_uninstall_history_request_fkey
        FOREIGN KEY (tenant_id, device_id, uninstall_request_id)
        REFERENCES app.device_uninstall_requests (tenant_id, device_id, id),
    CONSTRAINT device_uninstall_history_source CHECK (source IN ('local', 'remote_operator')),
    CONSTRAINT device_uninstall_history_remote_request CHECK (
        (source = 'remote_operator') = (uninstall_request_id IS NOT NULL)
    ),
    CONSTRAINT device_uninstall_history_remote_actor CHECK (
        (source = 'remote_operator') = (actor_kind = 'operator')
    ),
    CONSTRAINT device_uninstall_history_actor_kind CHECK (
        actor_kind IN ('operator', 'windows_account', 'unix_user', 'system', 'unknown')
    ),
    CONSTRAINT device_uninstall_history_operator_id CHECK ((actor_kind = 'operator') = (operator_id IS NOT NULL)),
    CONSTRAINT device_uninstall_history_operator_no_endpoint_actor CHECK (
        actor_kind <> 'operator' OR (actor_name IS NULL AND actor_sid IS NULL)
    ),
    CONSTRAINT device_uninstall_history_unknown_no_fields CHECK (
        actor_kind <> 'unknown' OR (actor_name IS NULL AND actor_sid IS NULL)
    ),
    CONSTRAINT device_uninstall_history_named_account CHECK (
        actor_kind NOT IN ('windows_account', 'unix_user') OR actor_name IS NOT NULL
    ),
    CONSTRAINT device_uninstall_history_unix_no_sid CHECK (actor_kind <> 'unix_user' OR actor_sid IS NULL),
    CONSTRAINT device_uninstall_history_actor_name_length CHECK (
        actor_name IS NULL OR octet_length(actor_name) BETWEEN 1 AND 256
    ),
    CONSTRAINT device_uninstall_history_actor_sid_form CHECK (
        actor_sid IS NULL OR (octet_length(actor_sid) BETWEEN 1 AND 128 AND actor_sid ~ '^[A-Za-z0-9-]+$')
    ),
    CONSTRAINT device_uninstall_history_mechanism CHECK (
        mechanism IN ('cli', 'script', 'msi', 'service_command', 'unknown')
    ),
    CONSTRAINT device_uninstall_history_time_source CHECK (
        time_source IN ('server_estimate', 'device_wall_clock')
    ),
    CONSTRAINT device_uninstall_history_device_hostname_length CHECK (
        device_hostname IS NULL OR octet_length(device_hostname) <= 255
    ),
    CONSTRAINT device_uninstall_history_agent_version_length CHECK (
        agent_version IS NULL OR octet_length(agent_version) <= 32
    )
);

CREATE INDEX device_uninstall_history_tenant_confirmed_id
    ON app.device_uninstall_history (tenant_id, confirmed_at DESC, id DESC);

CREATE INDEX device_uninstall_history_tenant_site
    ON app.device_uninstall_history (tenant_id, site_id, confirmed_at DESC, id DESC);

-- ---------------------------------------------------------------------------------------------------------
-- 4. Row-level security and narrowed privileges (`MT-20`, `MT-29`, `MT-31`, `MT-139`)
-- ---------------------------------------------------------------------------------------------------------

DO $do$
DECLARE
    web name := current_database() || '_web';
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['device_uninstall_requests', 'device_uninstall_history']
    LOOP
        EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON app.%I FOR ALL TO %I '
            'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
            tbl, web
        );
    END LOOP;

    -- MT-20: uninstall requests are never deleted; confirmed uninstall history is strictly append-only.
    EXECUTE format('REVOKE DELETE ON app.device_uninstall_requests FROM %I', web);
    EXECUTE format('REVOKE UPDATE, DELETE ON app.device_uninstall_history FROM %I', web);
END
$do$;

-- ---------------------------------------------------------------------------------------------------------
-- 5. Cross-tenant sweeps and views (`MT-35`, `MT-36`, `MT-40`, `MT-44`, `MT-142`)
-- ---------------------------------------------------------------------------------------------------------

-- MT-142.1: exclude confirmed agent_removed devices from device_offline detection and reconcile active members.
CREATE OR REPLACE FUNCTION app.x_due_offline_sites(p_limit integer)
    RETURNS TABLE (tenant_id uuid, id uuid)
    LANGUAGE sql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    WITH due AS MATERIALIZED (
        SELECT s.tenant_id, s.id
        FROM app.sites AS s
        JOIN app.tenants AS t ON t.id = s.tenant_id
        WHERE t.archived_at IS NULL
          AND (s.site_offline_lease_until IS NULL OR s.site_offline_lease_until <= now())
          AND (
              EXISTS (
                  SELECT 1
                  FROM app.devices AS d
                  WHERE d.tenant_id = s.tenant_id
                    AND d.site_id = s.id
                    AND d.revoked_at IS NULL
                    AND d.agent_removed_at IS NULL
                    AND d.last_seen_at IS NOT NULL
                    AND d.last_seen_at <= now() - interval '180 seconds'
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app.site_offline_members AS m
                        WHERE m.tenant_id = d.tenant_id
                          AND m.device_id = d.id
                          AND m.recovered_at IS NULL
                    )
              )
              OR EXISTS (
                  SELECT 1
                  FROM app.site_offline_members AS m
                  JOIN app.devices AS d
                    ON d.tenant_id = m.tenant_id AND d.id = m.device_id
                  WHERE m.tenant_id = s.tenant_id
                    AND m.site_id = s.id
                    AND m.recovered_at IS NULL
                    AND (
                        d.revoked_at IS NOT NULL
                        OR d.agent_removed_at IS NOT NULL
                        OR d.site_id <> m.site_id
                        OR d.last_seen_at > now() - interval '180 seconds'
                    )
              )
              OR EXISTS (
                  SELECT 1
                  FROM app.alerts AS a
                  WHERE a.tenant_id = s.tenant_id
                    AND a.site_id = s.id
                    AND a.kind = 'device_offline'
                    AND a.state <> 'resolved'
                    AND (
                        NOT EXISTS (
                            SELECT 1
                            FROM app.site_offline_members AS m
                            WHERE m.tenant_id = a.tenant_id
                              AND m.alert_id = a.id
                              AND m.recovered_at IS NULL
                        )
                        OR (
                            a.flapping
                            AND EXISTS (
                                SELECT 1
                                FROM app.monitor_states AS ms
                                WHERE ms.tenant_id = a.tenant_id
                                  AND ms.alert_id = a.id
                                  AND ms.flapping
                                  AND ms.flap_stable_since <= now() - interval '15 minutes'
                            )
                        )
                    )
              )
          )
        ORDER BY s.id ASC
        LIMIT least(greatest(coalesce(p_limit, 0), 0), 500)
        FOR NO KEY UPDATE OF s SKIP LOCKED
    )
    UPDATE app.sites AS s
    SET site_offline_lease_until = now() + interval '5 minutes'
    FROM due
    WHERE s.tenant_id = due.tenant_id AND s.id = due.id
    RETURNING s.tenant_id, s.id
$fn$;

-- MT-142.2: lagging presence flushes never mark confirmed agent_removed devices connected.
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
    n integer := coalesce(array_length(p_tenant_ids, 1), 0);
    updated integer := 0;
BEGIN
    IF n <> coalesce(array_length(p_device_ids, 1), 0)
        OR n <> coalesce(array_length(p_seen_at, 1), 0)
        OR n <> coalesce(array_length(p_connected, 1), 0)
        OR n > 5000
    THEN
        RAISE EXCEPTION 'x_presence_flush: four arrays of one length, at most 5000' USING ERRCODE = '22023';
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

-- MT-142.3: never re-claim confirmed agent_removed devices for policy recompilation.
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
          AND d.agent_removed_at IS NULL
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

-- MT-142.4: skip lagging/post-removal metric samples for confirmed agent_removed devices.
CREATE OR REPLACE FUNCTION app.x_insert_metric_samples(
    p_ids uuid[],
    p_tenant_ids uuid[],
    p_device_ids uuid[],
    p_sampled_at timestamptz[],
    p_cpu_per_mille integer[],
    p_memory_used_bytes bigint[],
    p_memory_total_bytes bigint[],
    p_disk_used_bytes bigint[],
    p_disk_total_bytes bigint[]
)
    RETURNS TABLE (
        inserted integer,
        skipped_duplicate integer,
        skipped_inactive integer,
        skipped_out_of_window integer
    )
    LANGUAGE plpgsql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
    SET lock_timeout = '5s'
AS $fn$
DECLARE
    v_len integer;
    v_inserted integer := 0;
    v_skipped_inactive integer := 0;
    v_skipped_out_of_window integer := 0;
    v_skipped_duplicate integer := 0;
    v_inserted_hours timestamptz[];
BEGIN
    IF p_ids IS NULL OR p_tenant_ids IS NULL OR p_device_ids IS NULL
       OR p_sampled_at IS NULL OR p_cpu_per_mille IS NULL
       OR p_memory_used_bytes IS NULL OR p_memory_total_bytes IS NULL
       OR p_disk_used_bytes IS NULL OR p_disk_total_bytes IS NULL
    THEN
        RAISE EXCEPTION 'metric sample arrays must not be null' USING ERRCODE = '22023';
    END IF;

    v_len := cardinality(p_ids);
    IF v_len = 0 THEN
        IF cardinality(p_tenant_ids) <> 0 OR cardinality(p_device_ids) <> 0
           OR cardinality(p_sampled_at) <> 0 OR cardinality(p_cpu_per_mille) <> 0
           OR cardinality(p_memory_used_bytes) <> 0 OR cardinality(p_memory_total_bytes) <> 0
           OR cardinality(p_disk_used_bytes) <> 0 OR cardinality(p_disk_total_bytes) <> 0
        THEN
            RAISE EXCEPTION 'metric sample arrays must have equal length' USING ERRCODE = '22023';
        END IF;
        RETURN QUERY SELECT 0, 0, 0, 0;
        RETURN;
    END IF;

    IF array_ndims(p_ids) <> 1 OR array_ndims(p_tenant_ids) <> 1
       OR array_ndims(p_device_ids) <> 1 OR array_ndims(p_sampled_at) <> 1
       OR array_ndims(p_cpu_per_mille) <> 1 OR array_ndims(p_memory_used_bytes) <> 1
       OR array_ndims(p_memory_total_bytes) <> 1 OR array_ndims(p_disk_used_bytes) <> 1
       OR array_ndims(p_disk_total_bytes) <> 1
    THEN
        RAISE EXCEPTION 'metric sample arrays must be one-dimensional' USING ERRCODE = '22023';
    END IF;

    IF cardinality(p_tenant_ids) <> v_len OR cardinality(p_device_ids) <> v_len
       OR cardinality(p_sampled_at) <> v_len OR cardinality(p_cpu_per_mille) <> v_len
       OR cardinality(p_memory_used_bytes) <> v_len OR cardinality(p_memory_total_bytes) <> v_len
       OR cardinality(p_disk_used_bytes) <> v_len OR cardinality(p_disk_total_bytes) <> v_len
    THEN
        RAISE EXCEPTION 'metric sample arrays must have equal length' USING ERRCODE = '22023';
    END IF;

    IF v_len > 5000 THEN
        RAISE EXCEPTION 'metric sample batch exceeds 5000 rows' USING ERRCODE = '22023';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM unnest(
            p_ids, p_tenant_ids, p_device_ids, p_sampled_at, p_cpu_per_mille,
            p_memory_used_bytes, p_memory_total_bytes, p_disk_used_bytes, p_disk_total_bytes
        ) AS r(id, tenant_id, device_id, sampled_at, cpu, mem_used, mem_total, disk_used, disk_total)
        WHERE r.id IS NULL OR r.tenant_id IS NULL OR r.device_id IS NULL
           OR r.sampled_at IS NULL OR NOT isfinite(r.sampled_at)
           OR r.cpu IS NULL OR r.cpu < 0 OR r.cpu > 1000
           OR r.mem_used IS NULL OR r.mem_total IS NULL OR r.mem_used < 0 OR r.mem_total < r.mem_used
           OR r.disk_used IS NULL OR r.disk_total IS NULL OR r.disk_used < 0 OR r.disk_total < r.disk_used
    ) THEN
        RAISE EXCEPTION 'invalid metric sample values' USING ERRCODE = '22023';
    END IF;

    IF (SELECT count(DISTINCT u.id) FROM unnest(p_ids) AS u(id)) <> v_len THEN
        RAISE EXCEPTION 'duplicate metric sample ids in batch' USING ERRCODE = '22023';
    END IF;

    LOCK TABLE app.metric_samples IN ROW EXCLUSIVE MODE;

    SELECT
        count(*) FILTER (WHERE NOT c.is_active)::integer,
        count(*) FILTER (WHERE c.is_active AND NOT c.has_partition)::integer
    INTO v_skipped_inactive, v_skipped_out_of_window
    FROM (
        SELECT
            EXISTS (
                SELECT 1
                FROM app.devices AS d
                JOIN app.tenants AS t ON t.id = d.tenant_id
                WHERE d.tenant_id = r.tenant_id
                  AND d.id = r.device_id
                  AND d.revoked_at IS NULL
                  AND d.agent_removed_at IS NULL
                  AND t.archived_at IS NULL
            ) AS is_active,
            EXISTS (
                SELECT 1
                FROM pg_catalog.pg_inherits AS i
                JOIN pg_catalog.pg_class AS pc ON pc.oid = i.inhrelid
                JOIN pg_catalog.pg_namespace AS pn ON pn.oid = pc.relnamespace
                WHERE i.inhparent = 'app.metric_samples'::regclass
                  AND pn.nspname = 'app'
                  AND pc.relname = 'metric_samples_' || to_char(r.sampled_at AT TIME ZONE 'UTC', 'YYYYMMDD')
            ) AS has_partition
        FROM unnest(p_tenant_ids, p_device_ids, p_sampled_at) AS r(tenant_id, device_id, sampled_at)
    ) AS c;

    WITH due AS (
        INSERT INTO app.metric_samples (
            id, tenant_id, device_id, sampled_at,
            cpu_per_mille, memory_used_bytes, memory_total_bytes,
            disk_used_bytes, disk_total_bytes
        )
        SELECT
            w.id, w.tenant_id, w.device_id, w.sampled_at,
            w.cpu, w.mem_used, w.mem_total, w.disk_used, w.disk_total
        FROM (
            SELECT DISTINCT ON (s.tenant_id, s.device_id, s.sampled_at)
                s.id, s.tenant_id, s.device_id, s.sampled_at,
                s.cpu, s.mem_used, s.mem_total, s.disk_used, s.disk_total
            FROM (
                SELECT
                    r.ord, r.id, r.tenant_id, r.device_id, r.sampled_at,
                    r.cpu, r.mem_used, r.mem_total, r.disk_used, r.disk_total
                FROM unnest(
                    p_ids, p_tenant_ids, p_device_ids, p_sampled_at, p_cpu_per_mille,
                    p_memory_used_bytes, p_memory_total_bytes, p_disk_used_bytes, p_disk_total_bytes
                ) WITH ORDINALITY AS r(
                    id, tenant_id, device_id, sampled_at, cpu,
                    mem_used, mem_total, disk_used, disk_total, ord
                )
                JOIN app.devices AS d
                  ON d.tenant_id = r.tenant_id
                 AND d.id = r.device_id
                 AND d.revoked_at IS NULL
                 AND d.agent_removed_at IS NULL
                JOIN app.tenants AS t
                  ON t.id = d.tenant_id AND t.archived_at IS NULL
                WHERE EXISTS (
                    SELECT 1
                    FROM pg_catalog.pg_inherits AS i
                    JOIN pg_catalog.pg_class AS pc ON pc.oid = i.inhrelid
                    JOIN pg_catalog.pg_namespace AS pn ON pn.oid = pc.relnamespace
                    WHERE i.inhparent = 'app.metric_samples'::regclass
                      AND pn.nspname = 'app'
                      AND pc.relname = 'metric_samples_' || to_char(r.sampled_at AT TIME ZONE 'UTC', 'YYYYMMDD')
                )
            ) AS s
            ORDER BY s.tenant_id, s.device_id, s.sampled_at, s.ord
        ) AS w
        ON CONFLICT (tenant_id, device_id, sampled_at) DO NOTHING
        RETURNING date_trunc('hour', sampled_at, 'UTC') AS hour
    )
    SELECT
        count(*)::integer,
        ARRAY(SELECT DISTINCT d.hour FROM due AS d ORDER BY d.hour ASC)
    INTO v_inserted, v_inserted_hours
    FROM due AS d;

    v_skipped_duplicate := v_len - v_skipped_inactive - v_skipped_out_of_window - v_inserted;

    IF coalesce(cardinality(v_inserted_hours), 0) > 0 THEN
        INSERT INTO app.metric_rollup_hours (hour, dirty_seq, rolled_seq)
        SELECT h.hour, 1, 0
        FROM unnest(v_inserted_hours) AS h(hour)
        ORDER BY h.hour ASC
        ON CONFLICT (hour) DO UPDATE
            SET dirty_seq = app.metric_rollup_hours.dirty_seq + 1;
    END IF;

    RETURN QUERY SELECT v_inserted, v_skipped_duplicate, v_skipped_inactive, v_skipped_out_of_window;
END
$fn$;

-- MT-142.5: additive super_admin fleet view carrying agent_removed_at beside x_sa_devices.
CREATE FUNCTION app.x_sa_fleet_devices(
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
        revoked boolean,
        agent_removed_at timestamptz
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
        RAISE EXCEPTION 'x_sa_fleet_devices: not an active super_admin' USING ERRCODE = '42501';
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
           d.revoked_at IS NOT NULL,
           d.agent_removed_at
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
    FOREACH signature IN ARRAY ARRAY[
        'app.x_due_offline_sites(integer)',
        'app.x_presence_flush(bigint, uuid[], uuid[], timestamptz[], boolean[])',
        'app.x_due_recompile(integer)',
        'app.x_insert_metric_samples(uuid[], uuid[], uuid[], timestamptz[], integer[], bigint[], bigint[], bigint[], bigint[])',
        'app.x_sa_fleet_devices(uuid, boolean, uuid, integer)'
    ]
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', signature, web);
    END LOOP;
END
$do$;
