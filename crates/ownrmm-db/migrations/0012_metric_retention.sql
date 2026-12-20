-- Migration 12: metric retention bounds, deduplicated batched sample ingestion, dirty-hour rollup
-- tracking, idempotent hourly rollups, and rollup-before-drop partition safety
-- (`P2.6a`; docs/spec/multi-tenancy.md MT-10, MT-20, MT-35, MT-36, MT-84, MT-93, MT-124, MT-125; Q-12, Q-41).
--
-- Never edit this file once applied anywhere: add a new migration (AGENTS.md, section 8).

-- MT-124.1: preserve MT-84 primary key (tenant_id, sampled_at, id) per Q-41 and replace the non-unique
-- (tenant_id, device_id, sampled_at DESC) index with a unique constraint covering the same three columns
-- (serving both backward DESC scans and duplicate-heartbeat suppression with zero extra index footprint).
ALTER TABLE app.metric_samples
    ADD CONSTRAINT metric_samples_tenant_device_time_key UNIQUE (tenant_id, device_id, sampled_at);

DROP INDEX app.metric_samples_tenant_device_time;

-- MT-10, MT-124.2: platform table tracking dirty and rolled UTC hours across all tenants. Holds only UTC
-- hour timestamps and monotonic sequence counters (zero tenant IDs, device IDs, or endpoint text).
CREATE TABLE app.metric_rollup_hours (
    hour timestamptz PRIMARY KEY,
    dirty_seq bigint NOT NULL DEFAULT 1,
    rolled_seq bigint NOT NULL DEFAULT 0,
    rolled_at timestamptz,
    CONSTRAINT metric_rollup_hours_whole_hour CHECK (hour = date_trunc('hour', hour, 'UTC')),
    CONSTRAINT metric_rollup_hours_seq_range CHECK (
        dirty_seq >= 1
        AND rolled_seq >= 0
        AND rolled_seq <= dirty_seq
    )
);

-- MT-124.4: batched cross-tenant metric sample writer (at most 5,000 rows per call, matching MT-40).
-- Validates input shape and ranges, takes ROW EXCLUSIVE on app.metric_samples before checking attached
-- partitions (closing TOCTOU 23514 aborts), skips revoked devices / archived tenants / out-of-window
-- timestamps / duplicates, and atomically bumps app.metric_rollup_hours.dirty_seq in ascending hour order.
CREATE FUNCTION app.x_insert_metric_samples(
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

    -- Lock app.metric_samples before inspecting attached partitions so concurrent x_roll_partitions()
    -- DETACH PARTITION (ACCESS EXCLUSIVE) serializes cleanly and never causes a 23514 batch abort.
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
                  ON d.tenant_id = r.tenant_id AND d.id = r.device_id AND d.revoked_at IS NULL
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

-- MT-125.1, MT-125.2: idempotent hourly metric rollup across all tenants (active, revoked and archived
-- alike) in READ COMMITTED, rolling up at most p_max_hours (clamped 0..=24) dirty completed UTC hours
-- oldest-first. Returns only aggregate counts.
CREATE FUNCTION app.x_rollup_metrics(p_max_hours integer)
    RETURNS TABLE (
        hours_rolled integer,
        rows_upserted integer,
        skipped_missing_partition integer
    )
    LANGUAGE plpgsql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
    SET lock_timeout = '5s'
AS $fn$
DECLARE
    v_max_hours integer := least(greatest(coalesce(p_max_hours, 0), 0), 24);
    v_now timestamptz := now();
    v_current_hour timestamptz := date_trunc('hour', v_now, 'UTC');
    v_rollup_floor timestamptz := (date_trunc('month', v_now AT TIME ZONE 'UTC') - interval '14 months')::timestamp AT TIME ZONE 'UTC';
    v_hours_rolled integer := 0;
    v_rows_upserted integer := 0;
    v_skipped_missing integer := 0;
    v_written integer := 0;
    v_rec record;
    v_target_partition name;
BEGIN
    IF v_max_hours = 0 THEN
        RETURN QUERY SELECT 0, 0, 0;
        RETURN;
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended('app.x_rollup_metrics', 0));

    FOR v_rec IN
        SELECT h.hour, h.dirty_seq
        FROM app.metric_rollup_hours AS h
        WHERE h.rolled_seq < h.dirty_seq
          AND h.hour < v_current_hour
        ORDER BY h.hour ASC
        LIMIT v_max_hours
    LOOP
        IF v_rec.hour < v_rollup_floor THEN
            UPDATE app.metric_rollup_hours
            SET rolled_seq = greatest(rolled_seq, v_rec.dirty_seq),
                rolled_at = v_now
            WHERE hour = v_rec.hour;
            v_hours_rolled := v_hours_rolled + 1;
            CONTINUE;
        END IF;

        v_target_partition := 'metric_rollups_' || to_char(v_rec.hour AT TIME ZONE 'UTC', 'YYYYMM');
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_inherits AS i
            JOIN pg_catalog.pg_class AS pc ON pc.oid = i.inhrelid
            JOIN pg_catalog.pg_namespace AS pn ON pn.oid = pc.relnamespace
            WHERE i.inhparent = 'app.metric_rollups'::regclass
              AND pn.nspname = 'app'
              AND pc.relname = v_target_partition
        ) THEN
            v_skipped_missing := v_skipped_missing + 1;
            CONTINUE;
        END IF;

        INSERT INTO app.metric_rollups (
            id, tenant_id, device_id, hour, samples,
            cpu_per_mille_avg, cpu_per_mille_max,
            memory_used_bytes_avg, memory_used_bytes_max, memory_total_bytes,
            disk_used_bytes_max, disk_total_bytes
        )
        SELECT
            md5(
                s.tenant_id::text || ':' || s.device_id::text || ':'
                || to_char(v_rec.hour AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
            )::uuid,
            s.tenant_id,
            s.device_id,
            v_rec.hour,
            least(count(*), 3600)::integer,
            round(avg(s.cpu_per_mille))::integer,
            max(s.cpu_per_mille)::integer,
            round(avg(s.memory_used_bytes))::bigint,
            max(s.memory_used_bytes)::bigint,
            max(s.memory_total_bytes)::bigint,
            max(s.disk_used_bytes)::bigint,
            max(s.disk_total_bytes)::bigint
        FROM app.metric_samples AS s
        WHERE s.sampled_at >= v_rec.hour
          AND s.sampled_at < v_rec.hour + interval '1 hour'
        GROUP BY s.tenant_id, s.device_id
        ON CONFLICT (tenant_id, device_id, hour) DO UPDATE
            SET samples = EXCLUDED.samples,
                cpu_per_mille_avg = EXCLUDED.cpu_per_mille_avg,
                cpu_per_mille_max = EXCLUDED.cpu_per_mille_max,
                memory_used_bytes_avg = EXCLUDED.memory_used_bytes_avg,
                memory_used_bytes_max = EXCLUDED.memory_used_bytes_max,
                memory_total_bytes = EXCLUDED.memory_total_bytes,
                disk_used_bytes_max = EXCLUDED.disk_used_bytes_max,
                disk_total_bytes = EXCLUDED.disk_total_bytes
            WHERE (
                app.metric_rollups.samples,
                app.metric_rollups.cpu_per_mille_avg,
                app.metric_rollups.cpu_per_mille_max,
                app.metric_rollups.memory_used_bytes_avg,
                app.metric_rollups.memory_used_bytes_max,
                app.metric_rollups.memory_total_bytes,
                app.metric_rollups.disk_used_bytes_max,
                app.metric_rollups.disk_total_bytes
            ) IS DISTINCT FROM (
                EXCLUDED.samples,
                EXCLUDED.cpu_per_mille_avg,
                EXCLUDED.cpu_per_mille_max,
                EXCLUDED.memory_used_bytes_avg,
                EXCLUDED.memory_used_bytes_max,
                EXCLUDED.memory_total_bytes,
                EXCLUDED.disk_used_bytes_max,
                EXCLUDED.disk_total_bytes
            );

        GET DIAGNOSTICS v_written = ROW_COUNT;
        v_rows_upserted := v_rows_upserted + v_written;

        UPDATE app.metric_rollup_hours
        SET rolled_seq = greatest(rolled_seq, v_rec.dirty_seq),
            rolled_at = v_now
        WHERE hour = v_rec.hour;

        v_hours_rolled := v_hours_rolled + 1;
    END LOOP;

    RETURN QUERY SELECT v_hours_rolled, v_rows_upserted, v_skipped_missing;
END
$fn$;

-- MT-84, MT-125.3: create upcoming partitions (plus any non-expired metric_rollups_YYYYMM partition
-- needed by dirty hours), enforce rollup-before-drop on expiring metric_samples partitions under
-- ACCESS EXCLUSIVE re-verification, extend sample drop lookback to 16..730 UTC days, and prune obsolete
-- rows from app.metric_rollup_hours.
CREATE OR REPLACE FUNCTION app.x_roll_partitions()
    RETURNS integer
    LANGUAGE plpgsql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
    SET lock_timeout = '5s'
AS $fn$
DECLARE
    web name := current_database() || '_web';
    v_now timestamptz := now();
    today date := (v_now AT TIME ZONE 'UTC')::date;
    this_month date := date_trunc('month', v_now AT TIME ZONE 'UTC')::date;
    rollup_min_month date := (this_month - interval '14 months')::date;
    rollup_max_month date := (this_month + interval '2 months')::date;
    rollup_floor_ts timestamptz := rollup_min_month::timestamp AT TIME ZONE 'UTC';
    sample_keep_floor_ts timestamptz := (today - 15)::timestamp AT TIME ZONE 'UTC';
    max_output_retention_days integer;
    output_drop_before timestamptz;
    starts date;
    ends timestamptz;
    day_start timestamptz;
    day_end timestamptz;
    target_month date;
    partition name;
    rollup_partition name;
    changed integer := 0;
    v_has_dirty boolean;
    v_clean_hours integer;
    v_unrecorded timestamptz[];
    v_rec record;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('app.x_roll_partitions', 0));

    -- 1. Create standard upcoming/current partitions for metric_samples (-1..3 UTC days).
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

    -- 2. Create standard metric_rollups partitions (-1..1 UTC months).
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

    -- 3. Create any missing non-expired metric_rollups partition needed by dirty hours (MT-125.3).
    FOR v_rec IN
        SELECT DISTINCT date_trunc('month', h.hour AT TIME ZONE 'UTC')::date AS month_start
        FROM app.metric_rollup_hours AS h
        WHERE h.rolled_seq < h.dirty_seq
          AND date_trunc('month', h.hour AT TIME ZONE 'UTC')::date >= rollup_min_month
          AND date_trunc('month', h.hour AT TIME ZONE 'UTC')::date < rollup_max_month
        ORDER BY 1 ASC
    LOOP
        rollup_partition := 'metric_rollups_' || to_char(v_rec.month_start, 'YYYYMM');
        IF to_regclass(format('app.%I', rollup_partition)) IS NULL THEN
            EXECUTE format(
                'CREATE TABLE app.%I PARTITION OF app.metric_rollups FOR VALUES FROM (%L) TO (%L)',
                rollup_partition,
                v_rec.month_start::timestamp AT TIME ZONE 'UTC',
                (v_rec.month_start + interval '1 month')::timestamp AT TIME ZONE 'UTC'
            );
            EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', rollup_partition);
            EXECUTE format(
                'CREATE POLICY tenant_isolation ON app.%I FOR ALL TO %I '
                'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
                rollup_partition, web
            );
            EXECUTE format('REVOKE ALL ON app.%I FROM %I', rollup_partition, web);
            changed := changed + 1;
        END IF;
    END LOOP;

    -- 4. Create standard job_output partitions (-1..1 UTC months).
    FOR offset_months IN -1..1 LOOP
        starts := (this_month + make_interval(months => offset_months))::date;
        partition := 'job_output_' || to_char(starts, 'YYYYMM');
        IF to_regclass(format('app.%I', partition)) IS NULL THEN
            EXECUTE format(
                'CREATE TABLE app.%I PARTITION OF app.job_output FOR VALUES FROM (%L) TO (%L)',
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

    -- 5. Drop expired metric_rollups partitions (15..60 UTC months back, Q-12).
    FOR offset_months IN 15..60 LOOP
        partition := 'metric_rollups_' || to_char(this_month - make_interval(months => offset_months), 'YYYYMM');
        IF to_regclass(format('app.%I', partition)) IS NOT NULL THEN
            EXECUTE format('ALTER TABLE app.metric_rollups DETACH PARTITION app.%I', partition);
            EXECUTE format('DROP TABLE app.%I', partition);
            changed := changed + 1;
        END IF;
    END LOOP;

    -- 6. Drop expired job_output partitions honoring max(output_retention_days) across all tenants (MT-84).
    SELECT greatest(coalesce(max(ts.output_retention_days), 90), 1)
    INTO max_output_retention_days
    FROM app.tenant_settings AS ts;
    output_drop_before := v_now - make_interval(hours => max_output_retention_days * 24);

    FOR offset_months IN 2..180 LOOP
        starts := (this_month - make_interval(months => offset_months))::date;
        ends := (starts + interval '1 month')::timestamp AT TIME ZONE 'UTC';
        IF ends <= output_drop_before THEN
            partition := 'job_output_' || to_char(starts, 'YYYYMM');
            IF to_regclass(format('app.%I', partition)) IS NOT NULL THEN
                EXECUTE format('ALTER TABLE app.job_output DETACH PARTITION app.%I', partition);
                EXECUTE format('DROP TABLE app.%I', partition);
                changed := changed + 1;
            END IF;
        END IF;
    END LOOP;

    -- 7. Drop expired metric_samples partitions (16..730 UTC days back, Q-12, MT-125.3), verifying under
    -- ACCESS EXCLUSIVE that no unrolled samples remain in any day within the 13-month rollup window.
    FOR offset_days IN 16..730 LOOP
        starts := today - offset_days;
        partition := 'metric_samples_' || to_char(starts, 'YYYYMMDD');
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_inherits AS i
            JOIN pg_catalog.pg_class AS pc ON pc.oid = i.inhrelid
            JOIN pg_catalog.pg_namespace AS pn ON pn.oid = pc.relnamespace
            WHERE i.inhparent = 'app.metric_samples'::regclass
              AND pn.nspname = 'app'
              AND pc.relname = partition
        ) THEN
            CONTINUE;
        END IF;

        day_start := starts::timestamp AT TIME ZONE 'UTC';
        day_end := (starts + 1)::timestamp AT TIME ZONE 'UTC';

        IF starts >= rollup_min_month THEN
            -- Optimistic pre-check before taking ACCESS EXCLUSIVE.
            SELECT EXISTS (
                SELECT 1
                FROM app.metric_rollup_hours AS h
                WHERE h.hour >= day_start
                  AND h.hour < day_end
                  AND h.rolled_seq < h.dirty_seq
            ) INTO v_has_dirty;
            IF v_has_dirty THEN
                CONTINUE;
            END IF;

            SELECT count(*)::integer
            INTO v_clean_hours
            FROM app.metric_rollup_hours AS h
            WHERE h.hour >= day_start
              AND h.hour < day_end
              AND h.rolled_seq = h.dirty_seq;

            IF v_clean_hours < 24 THEN
                SELECT ARRAY(
                    SELECT DISTINCT date_trunc('hour', s.sampled_at, 'UTC') AS hr
                    FROM app.metric_samples AS s
                    WHERE s.sampled_at >= day_start
                      AND s.sampled_at < day_end
                      AND NOT EXISTS (
                          SELECT 1
                          FROM app.metric_rollup_hours AS h
                          WHERE h.hour = date_trunc('hour', s.sampled_at, 'UTC')
                            AND h.rolled_seq = h.dirty_seq
                      )
                    ORDER BY 1 ASC
                ) INTO v_unrecorded;

                IF coalesce(cardinality(v_unrecorded), 0) > 0 THEN
                    INSERT INTO app.metric_rollup_hours (hour, dirty_seq, rolled_seq)
                    SELECT u.hour, 1, 0
                    FROM unnest(v_unrecorded) AS u(hour)
                    ORDER BY u.hour ASC
                    ON CONFLICT (hour) DO UPDATE
                        SET dirty_seq = app.metric_rollup_hours.dirty_seq + 1;

                    target_month := date_trunc('month', starts)::date;
                    rollup_partition := 'metric_rollups_' || to_char(target_month, 'YYYYMM');
                    IF to_regclass(format('app.%I', rollup_partition)) IS NULL THEN
                        EXECUTE format(
                            'CREATE TABLE app.%I PARTITION OF app.metric_rollups FOR VALUES FROM (%L) TO (%L)',
                            rollup_partition,
                            target_month::timestamp AT TIME ZONE 'UTC',
                            (target_month + interval '1 month')::timestamp AT TIME ZONE 'UTC'
                        );
                        EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', rollup_partition);
                        EXECUTE format(
                            'CREATE POLICY tenant_isolation ON app.%I FOR ALL TO %I '
                            'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
                            rollup_partition, web
                        );
                        EXECUTE format('REVOKE ALL ON app.%I FROM %I', rollup_partition, web);
                        changed := changed + 1;
                    END IF;
                    CONTINUE;
                END IF;
            END IF;

            -- Lock app.metric_samples in ACCESS EXCLUSIVE and re-verify before detaching so a concurrent
            -- late sample inserted before the lock is never dropped unrolled (MT-125.3).
            LOCK TABLE app.metric_samples IN ACCESS EXCLUSIVE MODE;

            SELECT EXISTS (
                SELECT 1
                FROM app.metric_rollup_hours AS h
                WHERE h.hour >= day_start
                  AND h.hour < day_end
                  AND h.rolled_seq < h.dirty_seq
            ) INTO v_has_dirty;
            IF v_has_dirty THEN
                CONTINUE;
            END IF;

            SELECT count(*)::integer
            INTO v_clean_hours
            FROM app.metric_rollup_hours AS h
            WHERE h.hour >= day_start
              AND h.hour < day_end
              AND h.rolled_seq = h.dirty_seq;

            IF v_clean_hours < 24 THEN
                SELECT ARRAY(
                    SELECT DISTINCT date_trunc('hour', s.sampled_at, 'UTC') AS hr
                    FROM app.metric_samples AS s
                    WHERE s.sampled_at >= day_start
                      AND s.sampled_at < day_end
                      AND NOT EXISTS (
                          SELECT 1
                          FROM app.metric_rollup_hours AS h
                          WHERE h.hour = date_trunc('hour', s.sampled_at, 'UTC')
                            AND h.rolled_seq = h.dirty_seq
                      )
                    ORDER BY 1 ASC
                ) INTO v_unrecorded;

                IF coalesce(cardinality(v_unrecorded), 0) > 0 THEN
                    INSERT INTO app.metric_rollup_hours (hour, dirty_seq, rolled_seq)
                    SELECT u.hour, 1, 0
                    FROM unnest(v_unrecorded) AS u(hour)
                    ORDER BY u.hour ASC
                    ON CONFLICT (hour) DO UPDATE
                        SET dirty_seq = app.metric_rollup_hours.dirty_seq + 1;

                    target_month := date_trunc('month', starts)::date;
                    rollup_partition := 'metric_rollups_' || to_char(target_month, 'YYYYMM');
                    IF to_regclass(format('app.%I', rollup_partition)) IS NULL THEN
                        EXECUTE format(
                            'CREATE TABLE app.%I PARTITION OF app.metric_rollups FOR VALUES FROM (%L) TO (%L)',
                            rollup_partition,
                            target_month::timestamp AT TIME ZONE 'UTC',
                            (target_month + interval '1 month')::timestamp AT TIME ZONE 'UTC'
                        );
                        EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', rollup_partition);
                        EXECUTE format(
                            'CREATE POLICY tenant_isolation ON app.%I FOR ALL TO %I '
                            'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
                            rollup_partition, web
                        );
                        EXECUTE format('REVOKE ALL ON app.%I FROM %I', rollup_partition, web);
                        changed := changed + 1;
                    END IF;
                    CONTINUE;
                END IF;
            END IF;
        END IF;

        EXECUTE format('ALTER TABLE app.metric_samples DETACH PARTITION app.%I', partition);
        EXECUTE format('DROP TABLE app.%I', partition);
        changed := changed + 1;

        WITH due AS MATERIALIZED (
            SELECT h.hour
            FROM app.metric_rollup_hours AS h
            WHERE h.hour >= day_start
              AND h.hour < day_end
            ORDER BY h.hour ASC
            FOR UPDATE OF h
        )
        DELETE FROM app.metric_rollup_hours AS h
        USING due
        WHERE h.hour = due.hour;
    END LOOP;

    -- 8. Prune expired (>14 months old) and orphan clean (>15 days old with no attached partition) rows
    -- from app.metric_rollup_hours in ascending hour order so the table stays bounded forever (MT-125.3).
    WITH due AS MATERIALIZED (
        SELECT h.hour
        FROM app.metric_rollup_hours AS h
        WHERE h.hour < rollup_floor_ts
           OR (
               h.rolled_seq = h.dirty_seq
               AND h.hour < sample_keep_floor_ts
               AND NOT EXISTS (
                   SELECT 1
                   FROM pg_catalog.pg_inherits AS i
                   JOIN pg_catalog.pg_class AS pc ON pc.oid = i.inhrelid
                   JOIN pg_catalog.pg_namespace AS pn ON pn.oid = pc.relnamespace
                   WHERE i.inhparent = 'app.metric_samples'::regclass
                     AND pn.nspname = 'app'
                     AND pc.relname = 'metric_samples_' || to_char(h.hour AT TIME ZONE 'UTC', 'YYYYMMDD')
               )
           )
        ORDER BY h.hour ASC
        FOR UPDATE OF h
    )
    DELETE FROM app.metric_rollup_hours AS h
    USING due
    WHERE h.hour = due.hour;

    RETURN changed;
END
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
    signature text;
BEGIN
    -- MT-20, MT-124.1, MT-124.2: narrow web-role privileges on metric tables and rollup tracking.
    EXECUTE format('REVOKE UPDATE, DELETE ON app.metric_samples FROM %I', web);
    EXECUTE format('REVOKE INSERT, UPDATE, DELETE ON app.metric_rollups FROM %I', web);
    EXECUTE format('REVOKE INSERT, UPDATE, DELETE ON app.metric_rollup_hours FROM %I', web);

    FOREACH signature IN ARRAY ARRAY[
        'app.x_insert_metric_samples(uuid[],uuid[],uuid[],timestamptz[],integer[],bigint[],bigint[],bigint[],bigint[])',
        'app.x_rollup_metrics(integer)',
        'app.x_roll_partitions()'
    ]
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', signature, web);
    END LOOP;
END
$do$;
