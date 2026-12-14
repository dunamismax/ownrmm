-- Migration 6: partition app.job_output by UTC month on received_at (MT-84, Q-11) and add
-- app.x_purge_expired_job_output(integer) for retention across active and archived tenants (MT-97, MT-111).
--
-- Built from docs/spec/multi-tenancy.md (MT-20, MT-35, MT-36, MT-84, MT-93, MT-97, MT-111) and measured in
-- docs/schema.md, section 8. Never edit this file once it has been applied anywhere: add a new migration
-- (AGENTS.md, section 8).

-- Refuse to drop a populated job_output table: this migration runs before job_output holds production data.
DO $do$
BEGIN
    IF EXISTS (SELECT 1 FROM app.job_output LIMIT 1) THEN
        RAISE EXCEPTION '0006_job_output_partitioning: app.job_output is not empty' USING ERRCODE = 'P0001';
    END IF;
END
$do$;

DROP TABLE app.job_output;

-- A job's kept output, in the pieces the agent sent (PR-86, PR-87), partitioned by UTC month on received_at
-- (MT-84, Q-11). Primary key is (tenant_id, received_at, id) and no other table references it. Uniqueness of
-- (tenant_id, job_id, offset_bytes) is enforced under the job row's exclusive lock (PR-87, PR-156, MT-95
-- place 12) as jobs.output_kept_bytes advances.
CREATE TABLE app.job_output (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    job_id uuid NOT NULL,
    offset_bytes bigint NOT NULL,
    stream text NOT NULL,
    data bytea NOT NULL,
    received_at timestamptz NOT NULL,
    CONSTRAINT job_output_pkey PRIMARY KEY (tenant_id, received_at, id),
    CONSTRAINT job_output_job_fkey FOREIGN KEY (tenant_id, job_id) REFERENCES app.jobs (tenant_id, id),
    CONSTRAINT job_output_offset_range CHECK (offset_bytes BETWEEN 0 AND 262144),
    CONSTRAINT job_output_stream CHECK (stream IN ('stdout', 'stderr')),
    CONSTRAINT job_output_data_length CHECK (octet_length(data) BETWEEN 1 AND 65536),
    CONSTRAINT job_output_offset_end_range CHECK (offset_bytes + octet_length(data) <= 262144)
) PARTITION BY RANGE (received_at);

CREATE INDEX job_output_tenant_job_offset
    ON app.job_output (tenant_id, job_id, offset_bytes);

-- MT-84: make partitions ahead of time for metric_samples (-1..3 UTC days), metric_rollups (-1..1 UTC months)
-- and job_output (-1..1 UTC months), and drop expired partitions:
--   * metric_samples ended > 14 days ago (16..400 days back, Q-12);
--   * metric_rollups ended > 13 months ago (15..60 months back, Q-12);
--   * job_output strictly older than the creation window (2..180 months back) whose upper bound is at or
--     before now() - (max(output_retention_days) * 24 hours) across all rows of app.tenant_settings (active
--     and archived tenants alike, defaulting to 90 days when empty; Q-11, MT-84).
-- Each partition gets RLS enabled, the tenant_isolation policy (MT-31), and REVOKE ALL for the web role.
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
    max_output_retention_days integer;
    output_drop_before timestamptz;
    starts date;
    ends timestamptz;
    partition name;
    changed integer := 0;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('app.x_roll_partitions', 0));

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

    FOR offset_days IN 16..400 LOOP
        partition := 'metric_samples_' || to_char(today - offset_days, 'YYYYMMDD');
        IF to_regclass(format('app.%I', partition)) IS NOT NULL THEN
            EXECUTE format('ALTER TABLE app.metric_samples DETACH PARTITION app.%I', partition);
            EXECUTE format('DROP TABLE app.%I', partition);
            changed := changed + 1;
        END IF;
    END LOOP;

    FOR offset_months IN 15..60 LOOP
        partition := 'metric_rollups_' || to_char(this_month - make_interval(months => offset_months), 'YYYYMM');
        IF to_regclass(format('app.%I', partition)) IS NOT NULL THEN
            EXECUTE format('ALTER TABLE app.metric_rollups DETACH PARTITION app.%I', partition);
            EXECUTE format('DROP TABLE app.%I', partition);
            changed := changed + 1;
        END IF;
    END LOOP;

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

    RETURN changed;
END
$fn$;

-- MT-97, MT-111: delete up to p_limit (clamped to 0..=10,000) expired job_output rows across all tenants
-- (active and archived alike), honoring each tenant's output_retention_days as exact 24-hour multiples on
-- the database's clock (received_at <= now() - (output_retention_days * 24 hours)). Touches no other table;
-- preserves jobs.output_sha256 and both audit chains.
CREATE FUNCTION app.x_purge_expired_job_output(p_limit integer)
    RETURNS integer
    LANGUAGE plpgsql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
    SET lock_timeout = '5s'
AS $fn$
DECLARE
    v_now timestamptz := now();
    v_remaining integer := least(greatest(coalesce(p_limit, 0), 0), 10000);
    v_deleted_total integer := 0;
    v_deleted integer := 0;
    v_cutoff timestamptz;
    v_tenant record;
BEGIN
    IF v_remaining = 0 THEN
        RETURN 0;
    END IF;

    FOR v_tenant IN
        SELECT ts.tenant_id, ts.output_retention_days
        FROM app.tenant_settings AS ts
        ORDER BY ts.tenant_id
    LOOP
        EXIT WHEN v_remaining <= 0;
        v_cutoff := v_now - make_interval(hours => v_tenant.output_retention_days * 24);

        WITH due AS MATERIALIZED (
            SELECT o.tenant_id, o.received_at, o.id
            FROM app.job_output AS o
            WHERE o.tenant_id = v_tenant.tenant_id
              AND o.received_at <= v_cutoff
            ORDER BY o.received_at, o.id
            LIMIT v_remaining
            FOR UPDATE OF o SKIP LOCKED
        )
        DELETE FROM app.job_output AS o
        USING due
        WHERE o.tenant_id = v_tenant.tenant_id
          AND o.received_at <= v_cutoff
          AND o.tenant_id = due.tenant_id
          AND o.received_at = due.received_at
          AND o.id = due.id;

        GET DIAGNOSTICS v_deleted = ROW_COUNT;
        v_deleted_total := v_deleted_total + v_deleted;
        v_remaining := v_remaining - v_deleted;
    END LOOP;

    RETURN v_deleted_total;
END
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
    signature text;
BEGIN
    EXECUTE 'ALTER TABLE app.job_output ENABLE ROW LEVEL SECURITY';
    EXECUTE format(
        'CREATE POLICY tenant_isolation ON app.job_output FOR ALL TO %I '
        'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
        web
    );
    -- Stored output is never rewritten and is removed only past retention through x_purge_expired_job_output
    -- and x_roll_partitions (MT-20, MT-84, MT-97, MT-111).
    EXECUTE format('REVOKE UPDATE, DELETE ON app.job_output FROM %I', web);

    FOREACH signature IN ARRAY ARRAY[
        'app.x_roll_partitions()',
        'app.x_purge_expired_job_output(integer)'
    ]
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', signature, web);
    END LOOP;
END
$do$;

-- Create the initial job_output monthly partitions (-1..1 UTC months).
SELECT app.x_roll_partitions();
