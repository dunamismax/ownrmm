-- Defender compliance matrix rollups and cross-tenant super_admin views (`P2.5`;
-- docs/spec/multi-tenancy.md, MT-35, MT-36, MT-44, MT-94, MT-127 to MT-129;
-- docs/spec/defender-baseline.md, DF-39, DF-50, DF-56, DF-61, DF-65;
-- docs/decisions.md, Q-50).
--
-- Forward-only migration, zero-downtime compatible with pre-P2.5 releases:
-- - `compiled_policies.drift_interval_minutes` and all 14 `device_policy_reports` rollup columns are
--   strictly additive with constraint-satisfying defaults and backfilled in-place;
-- - Partial index `compliance_tenant_device_differing` accelerates per-page differing-field lookups;
-- - Three read-only STABLE SECURITY DEFINER `app.x_sa_defender_compliance_*` functions serve bounded
--   super_admin fleet compliance queries (`EXECUTE` revoked from PUBLIC, granted to `<db>_web` alone).

-- 1. Effective Defender drift interval on `app.compiled_policies` (MT-127.1, DF-50, DF-65).
ALTER TABLE app.compiled_policies
    ADD COLUMN drift_interval_minutes integer NOT NULL DEFAULT 30,
    ADD CONSTRAINT compiled_policies_drift_interval_range CHECK (drift_interval_minutes BETWEEN 15 AND 60);

DO $backfill_drift$
DECLARE
    rec record;
    doc jsonb;
    raw_val text;
BEGIN
    FOR rec IN SELECT id, document FROM app.compiled_policies LOOP
        BEGIN
            doc := convert_from(rec.document, 'UTF8')::jsonb;
            raw_val := doc #>> '{families,defender,settings,drift_interval_minutes,value}';
            IF raw_val IS NOT NULL AND raw_val ~ '^(1[5-9]|[2-5][0-9]|60)$' THEN
                UPDATE app.compiled_policies
                SET drift_interval_minutes = raw_val::integer
                WHERE id = rec.id;
            END IF;
        EXCEPTION WHEN others THEN
            -- Leave default 30 if document is non-UTF8, non-JSON, or omits Defender.
            NULL;
        END;
    END LOOP;
END
$backfill_drift$;

-- 2. Pre-aggregated DF-56 counts, authority list, and deferral flags on `app.device_policy_reports` (MT-127.1).
ALTER TABLE app.device_policy_reports
    ADD COLUMN settings_total integer NOT NULL DEFAULT 0,
    ADD COLUMN cnt_not_applicable integer NOT NULL DEFAULT 0,
    ADD COLUMN cnt_not_enforced integer NOT NULL DEFAULT 0,
    ADD COLUMN cnt_defender_off integer NOT NULL DEFAULT 0,
    ADD COLUMN cnt_managed_elsewhere integer NOT NULL DEFAULT 0,
    ADD COLUMN cnt_not_auditable integer NOT NULL DEFAULT 0,
    ADD COLUMN cnt_error integer NOT NULL DEFAULT 0,
    ADD COLUMN cnt_compliant integer NOT NULL DEFAULT 0,
    ADD COLUMN cnt_repaired integer NOT NULL DEFAULT 0,
    ADD COLUMN cnt_drift integer NOT NULL DEFAULT 0,
    ADD COLUMN has_blocking_not_enforced boolean NOT NULL DEFAULT false,
    ADD COLUMN has_observation_only boolean NOT NULL DEFAULT false,
    ADD COLUMN owners text[] NOT NULL DEFAULT '{}',
    ADD COLUMN differing_count integer NOT NULL DEFAULT 0;

UPDATE app.device_policy_reports AS r
SET settings_total = agg.settings_total,
    cnt_not_applicable = agg.cnt_not_applicable,
    cnt_not_enforced = agg.cnt_not_enforced,
    cnt_defender_off = agg.cnt_defender_off,
    cnt_managed_elsewhere = agg.cnt_managed_elsewhere,
    cnt_not_auditable = agg.cnt_not_auditable,
    cnt_error = agg.cnt_error,
    cnt_compliant = agg.cnt_compliant,
    cnt_repaired = agg.cnt_repaired,
    cnt_drift = agg.cnt_drift,
    has_blocking_not_enforced = agg.has_blocking_not_enforced,
    has_observation_only = agg.has_observation_only,
    owners = agg.owners,
    differing_count = agg.differing_count
FROM (
    SELECT c.tenant_id,
           c.device_id,
           c.family,
           count(*)::integer AS settings_total,
           count(*) FILTER (WHERE c.state = 'not_applicable')::integer AS cnt_not_applicable,
           count(*) FILTER (WHERE c.state = 'not_enforced')::integer AS cnt_not_enforced,
           count(*) FILTER (WHERE c.state = 'defender_off')::integer AS cnt_defender_off,
           count(*) FILTER (WHERE c.state = 'managed_elsewhere')::integer AS cnt_managed_elsewhere,
           count(*) FILTER (WHERE c.state = 'not_auditable')::integer AS cnt_not_auditable,
           count(*) FILTER (WHERE c.state = 'error')::integer AS cnt_error,
           count(*) FILTER (WHERE c.state = 'compliant')::integer AS cnt_compliant,
           count(*) FILTER (WHERE c.state = 'repaired')::integer AS cnt_repaired,
           count(*) FILTER (WHERE c.state = 'drift')::integer AS cnt_drift,
           coalesce(
               bool_or(
                   c.state = 'not_enforced'
                   AND (c.reason IS NULL OR c.reason NOT IN ('observation_only', 'server_opt_in', 'configuration_manager'))
               ),
               false
           ) AS has_blocking_not_enforced,
           coalesce(
               bool_or(c.state = 'not_enforced' AND c.reason = 'observation_only'),
               false
           ) AS has_observation_only,
           coalesce(
               array_agg(DISTINCT c.owner ORDER BY c.owner)
                   FILTER (WHERE c.state = 'managed_elsewhere' AND c.owner IS NOT NULL),
               '{}'::text[]
           ) AS owners,
           count(*) FILTER (WHERE c.state NOT IN ('compliant', 'not_applicable'))::integer AS differing_count
    FROM app.compliance AS c
    GROUP BY c.tenant_id, c.device_id, c.family
) AS agg
WHERE r.tenant_id = agg.tenant_id
  AND r.device_id = agg.device_id
  AND r.family = agg.family;

ALTER TABLE app.device_policy_reports
    ADD CONSTRAINT device_policy_reports_counts_non_negative CHECK (
        settings_total >= 0
        AND cnt_not_applicable >= 0
        AND cnt_not_enforced >= 0
        AND cnt_defender_off >= 0
        AND cnt_managed_elsewhere >= 0
        AND cnt_not_auditable >= 0
        AND cnt_error >= 0
        AND cnt_compliant >= 0
        AND cnt_repaired >= 0
        AND cnt_drift >= 0
        AND differing_count >= 0
    ),
    ADD CONSTRAINT device_policy_reports_settings_total_sum CHECK (
        settings_total = cnt_not_applicable + cnt_not_enforced + cnt_defender_off
            + cnt_managed_elsewhere + cnt_not_auditable + cnt_error
            + cnt_compliant + cnt_repaired + cnt_drift
    ),
    ADD CONSTRAINT device_policy_reports_differing_count_sum CHECK (
        differing_count = cnt_not_enforced + cnt_defender_off
            + cnt_managed_elsewhere + cnt_not_auditable + cnt_error
            + cnt_repaired + cnt_drift
    ),
    ADD CONSTRAINT device_policy_reports_owners_valid CHECK (
        cardinality(owners) <= 6
        AND owners <@ ARRAY[
            'controlled_configuration',
            'group_policy',
            'mdm',
            'other_antivirus',
            'tamper_protection',
            'unknown'
        ]::text[]
        AND array_position(owners, NULL) IS NULL
        AND (cardinality(owners) = 0 OR array_ndims(owners) = 1)
        AND (cnt_managed_elsewhere = 0) = (cardinality(owners) = 0)
    ),
    ADD CONSTRAINT device_policy_reports_not_enforced_flags CHECK (
        NOT (cnt_not_enforced = 0 AND (has_blocking_not_enforced OR has_observation_only))
    );

-- 3. Partial index for O(1) differing-field lookup per page of devices (MT-127.1).
CREATE INDEX compliance_tenant_device_differing
    ON app.compliance (tenant_id, device_id, family, setting)
    WHERE state NOT IN ('compliant', 'not_applicable');

-- 4. Cross-tenant super_admin Defender compliance summary (MT-35, MT-44, MT-127.2, DF-65).
CREATE FUNCTION app.x_sa_defender_compliance_summary(
    p_operator_id uuid,
    p_now timestamptz,
    p_tenant_id uuid,
    p_site_id uuid
)
    RETURNS TABLE (
        is_total boolean,
        tenant_id uuid,
        tenant_name text,
        site_id uuid,
        site_name text,
        total_devices bigint,
        compliant bigint,
        drifting bigint,
        failing bigint,
        not_applicable bigint,
        stale bigint,
        unknown bigint,
        df56_not_applicable bigint,
        df56_not_enforced bigint,
        df56_defender_off bigint,
        df56_managed_elsewhere bigint,
        df56_not_auditable bigint,
        df56_error bigint,
        df56_compliant bigint,
        df56_repaired bigint,
        df56_drift bigint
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
        RAISE EXCEPTION 'x_sa_defender_compliance_summary: not an active super_admin' USING ERRCODE = '42501';
    END IF;

    IF p_now IS NULL OR NOT isfinite(p_now) THEN
        RAISE EXCEPTION 'x_sa_defender_compliance_summary: p_now must be finite' USING ERRCODE = '22023';
    END IF;

    IF p_tenant_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM app.tenants AS t
        WHERE t.id = p_tenant_id AND t.archived_at IS NULL
    ) THEN
        RAISE EXCEPTION 'x_sa_defender_compliance_summary: tenant not found' USING ERRCODE = 'P0002';
    END IF;

    IF p_site_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM app.sites AS s
        JOIN app.tenants AS t ON t.id = s.tenant_id
        WHERE s.id = p_site_id
          AND t.archived_at IS NULL
          AND (p_tenant_id IS NULL OR s.tenant_id = p_tenant_id)
    ) THEN
        RAISE EXCEPTION 'x_sa_defender_compliance_summary: site not found' USING ERRCODE = 'P0002';
    END IF;

    RETURN QUERY
    SELECT true AS is_total,
           NULL::uuid AS tenant_id,
           ''::text AS tenant_name,
           NULL::uuid AS site_id,
           ''::text AS site_name,
           count(*)::bigint AS total_devices,
           count(*) FILTER (WHERE dev.status = 'compliant')::bigint AS compliant,
           count(*) FILTER (WHERE dev.status = 'drifting')::bigint AS drifting,
           count(*) FILTER (WHERE dev.status = 'failing')::bigint AS failing,
           count(*) FILTER (WHERE dev.status = 'not_applicable')::bigint AS not_applicable,
           count(*) FILTER (WHERE dev.status = 'stale')::bigint AS stale,
           count(*) FILTER (WHERE dev.status = 'unknown')::bigint AS unknown,
           count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_not_applicable > 0)::bigint AS df56_not_applicable,
           count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_not_enforced > 0)::bigint AS df56_not_enforced,
           count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_defender_off > 0)::bigint AS df56_defender_off,
           count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_managed_elsewhere > 0)::bigint AS df56_managed_elsewhere,
           count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_not_auditable > 0)::bigint AS df56_not_auditable,
           count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_error > 0)::bigint AS df56_error,
           count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_compliant > 0)::bigint AS df56_compliant,
           count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_repaired > 0)::bigint AS df56_repaired,
           count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_drift > 0)::bigint AS df56_drift
    FROM (
        SELECT
            CASE
                WHEN r.device_id IS NULL OR r.policy_sha256 IS NULL OR r.settings_total = 0 THEN 'unknown'
                WHEN r.received_at > p_now
                  OR p_now - r.received_at >= make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132)
                  OR r.time_source <> 'server_estimate'
                  OR r.collected_at < 'epoch'::timestamptz
                  OR r.collected_at > p_now + interval '5 minutes'
                  OR r.collected_at > r.received_at + interval '5 minutes'
                  OR (r.collected_at <= p_now
                      AND p_now - r.collected_at >= make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132))
                  OR cp.sha256 IS NULL
                  OR r.policy_sha256 <> cp.sha256
                    THEN 'stale'
                WHEN r.cnt_defender_off > 0
                  OR r.cnt_error > 0
                  OR r.cnt_not_auditable > 0
                  OR r.cnt_managed_elsewhere > 0
                  OR r.has_blocking_not_enforced
                    THEN 'failing'
                WHEN r.cnt_drift > 0 OR r.cnt_repaired > 0 THEN 'drifting'
                WHEN r.has_observation_only OR r.cnt_compliant = 0 THEN 'not_applicable'
                ELSE 'compliant'
            END AS status,
            (
                r.device_id IS NOT NULL
                AND r.policy_sha256 IS NOT NULL
                AND r.settings_total > 0
                AND r.received_at <= p_now
                AND p_now - r.received_at < make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132)
                AND r.time_source = 'server_estimate'
                AND r.collected_at >= 'epoch'::timestamptz
                AND r.collected_at <= p_now + interval '5 minutes'
                AND r.collected_at <= r.received_at + interval '5 minutes'
                AND (r.collected_at > p_now
                     OR p_now - r.collected_at < make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132))
                AND cp.sha256 IS NOT NULL
                AND r.policy_sha256 = cp.sha256
            ) AS is_fresh,
            coalesce(r.cnt_not_applicable, 0) AS cnt_not_applicable,
            coalesce(r.cnt_not_enforced, 0) AS cnt_not_enforced,
            coalesce(r.cnt_defender_off, 0) AS cnt_defender_off,
            coalesce(r.cnt_managed_elsewhere, 0) AS cnt_managed_elsewhere,
            coalesce(r.cnt_not_auditable, 0) AS cnt_not_auditable,
            coalesce(r.cnt_error, 0) AS cnt_error,
            coalesce(r.cnt_compliant, 0) AS cnt_compliant,
            coalesce(r.cnt_repaired, 0) AS cnt_repaired,
            coalesce(r.cnt_drift, 0) AS cnt_drift
        FROM app.devices AS d
        JOIN app.tenants AS t ON t.id = d.tenant_id
        LEFT JOIN app.compiled_policies AS cp
               ON cp.tenant_id = d.tenant_id AND cp.device_id = d.id
        LEFT JOIN app.device_policy_reports AS r
               ON r.tenant_id = d.tenant_id AND r.device_id = d.id AND r.family = 'defender'
        WHERE t.archived_at IS NULL
          AND d.revoked_at IS NULL
          AND (p_tenant_id IS NULL OR d.tenant_id = p_tenant_id)
          AND (p_site_id IS NULL OR d.site_id = p_site_id)
    ) AS dev

    UNION ALL

    SELECT false AS is_total,
           site_rows.tenant_id,
           site_rows.tenant_name,
           site_rows.site_id,
           site_rows.site_name,
           site_rows.total_devices,
           site_rows.compliant,
           site_rows.drifting,
           site_rows.failing,
           site_rows.not_applicable,
           site_rows.stale,
           site_rows.unknown,
           site_rows.df56_not_applicable,
           site_rows.df56_not_enforced,
           site_rows.df56_defender_off,
           site_rows.df56_managed_elsewhere,
           site_rows.df56_not_auditable,
           site_rows.df56_error,
           site_rows.df56_compliant,
           site_rows.df56_repaired,
           site_rows.df56_drift
    FROM (
        SELECT s.tenant_id,
               t.name AS tenant_name,
               s.id AS site_id,
               s.name AS site_name,
               count(d.id)::bigint AS total_devices,
               count(d.id) FILTER (WHERE dev.status = 'compliant')::bigint AS compliant,
               count(d.id) FILTER (WHERE dev.status = 'drifting')::bigint AS drifting,
               count(d.id) FILTER (WHERE dev.status = 'failing')::bigint AS failing,
               count(d.id) FILTER (WHERE dev.status = 'not_applicable')::bigint AS not_applicable,
               count(d.id) FILTER (WHERE dev.status = 'stale')::bigint AS stale,
               count(d.id) FILTER (WHERE dev.status = 'unknown')::bigint AS unknown,
               count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_not_applicable > 0)::bigint AS df56_not_applicable,
               count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_not_enforced > 0)::bigint AS df56_not_enforced,
               count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_defender_off > 0)::bigint AS df56_defender_off,
               count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_managed_elsewhere > 0)::bigint AS df56_managed_elsewhere,
               count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_not_auditable > 0)::bigint AS df56_not_auditable,
               count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_error > 0)::bigint AS df56_error,
               count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_compliant > 0)::bigint AS df56_compliant,
               count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_repaired > 0)::bigint AS df56_repaired,
               count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_drift > 0)::bigint AS df56_drift
        FROM app.tenants AS t
        JOIN app.sites AS s ON s.tenant_id = t.id
        LEFT JOIN app.devices AS d
               ON d.tenant_id = s.tenant_id AND d.site_id = s.id AND d.revoked_at IS NULL
        LEFT JOIN app.compiled_policies AS cp
               ON cp.tenant_id = d.tenant_id AND cp.device_id = d.id
        LEFT JOIN app.device_policy_reports AS r
               ON r.tenant_id = d.tenant_id AND r.device_id = d.id AND r.family = 'defender',
        LATERAL (
            SELECT
                CASE
                    WHEN d.id IS NULL THEN NULL
                    WHEN r.device_id IS NULL OR r.policy_sha256 IS NULL OR r.settings_total = 0 THEN 'unknown'
                    WHEN r.received_at > p_now
                      OR p_now - r.received_at >= make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132)
                      OR r.time_source <> 'server_estimate'
                      OR r.collected_at < 'epoch'::timestamptz
                      OR r.collected_at > p_now + interval '5 minutes'
                      OR r.collected_at > r.received_at + interval '5 minutes'
                      OR (r.collected_at <= p_now
                          AND p_now - r.collected_at >= make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132))
                      OR cp.sha256 IS NULL
                      OR r.policy_sha256 <> cp.sha256
                        THEN 'stale'
                    WHEN r.cnt_defender_off > 0
                      OR r.cnt_error > 0
                      OR r.cnt_not_auditable > 0
                      OR r.cnt_managed_elsewhere > 0
                      OR r.has_blocking_not_enforced
                        THEN 'failing'
                    WHEN r.cnt_drift > 0 OR r.cnt_repaired > 0 THEN 'drifting'
                    WHEN r.has_observation_only OR r.cnt_compliant = 0 THEN 'not_applicable'
                    ELSE 'compliant'
                END AS status,
                (
                    d.id IS NOT NULL
                    AND r.device_id IS NOT NULL
                    AND r.policy_sha256 IS NOT NULL
                    AND r.settings_total > 0
                    AND r.received_at <= p_now
                    AND p_now - r.received_at < make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132)
                    AND r.time_source = 'server_estimate'
                    AND r.collected_at >= 'epoch'::timestamptz
                    AND r.collected_at <= p_now + interval '5 minutes'
                    AND r.collected_at <= r.received_at + interval '5 minutes'
                    AND (r.collected_at > p_now
                         OR p_now - r.collected_at < make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132))
                    AND cp.sha256 IS NOT NULL
                    AND r.policy_sha256 = cp.sha256
                ) AS is_fresh,
                coalesce(r.cnt_not_applicable, 0) AS cnt_not_applicable,
                coalesce(r.cnt_not_enforced, 0) AS cnt_not_enforced,
                coalesce(r.cnt_defender_off, 0) AS cnt_defender_off,
                coalesce(r.cnt_managed_elsewhere, 0) AS cnt_managed_elsewhere,
                coalesce(r.cnt_not_auditable, 0) AS cnt_not_auditable,
                coalesce(r.cnt_error, 0) AS cnt_error,
                coalesce(r.cnt_compliant, 0) AS cnt_compliant,
                coalesce(r.cnt_repaired, 0) AS cnt_repaired,
                coalesce(r.cnt_drift, 0) AS cnt_drift
        ) AS dev
        WHERE t.archived_at IS NULL
          AND (p_tenant_id IS NULL OR t.id = p_tenant_id)
          AND (p_site_id IS NULL OR s.id = p_site_id)
        GROUP BY s.tenant_id, t.name, s.id, s.name
        ORDER BY t.name ASC, s.tenant_id ASC, s.name ASC, s.id ASC
        LIMIT 2001
    ) AS site_rows;
END
$fn$;

-- 5. Cross-tenant super_admin Defender compliance paginated device slice (MT-35, MT-44, MT-127.2, DF-65).
CREATE FUNCTION app.x_sa_defender_compliance_devices(
    p_operator_id uuid,
    p_now timestamptz,
    p_tenant_id uuid,
    p_site_id uuid,
    p_status text,
    p_df56_state text,
    p_owner text,
    p_query text,
    p_after_id uuid,
    p_limit integer
)
    RETURNS TABLE (
        tenant_id uuid,
        tenant_name text,
        site_id uuid,
        site_name text,
        device_id uuid,
        hostname text,
        ring text,
        connected boolean,
        last_seen_at timestamptz,
        status text,
        stale_reason text,
        unknown_reason text,
        drift_interval_minutes integer,
        collected_at timestamptz,
        received_at timestamptz,
        time_source text,
        policy_sha256_matches boolean,
        running_mode text,
        tamper_protected boolean,
        tamper_protection_source text,
        signature_age_hours bigint,
        signature_never_updated boolean,
        cnt_not_applicable integer,
        cnt_not_enforced integer,
        cnt_defender_off integer,
        cnt_managed_elsewhere integer,
        cnt_not_auditable integer,
        cnt_error integer,
        cnt_compliant integer,
        cnt_repaired integer,
        cnt_drift integer,
        owners text[],
        differing_count integer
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
        RAISE EXCEPTION 'x_sa_defender_compliance_devices: not an active super_admin' USING ERRCODE = '42501';
    END IF;

    IF p_now IS NULL OR NOT isfinite(p_now) THEN
        RAISE EXCEPTION 'x_sa_defender_compliance_devices: p_now must be finite' USING ERRCODE = '22023';
    END IF;

    IF p_status IS NOT NULL AND p_status NOT IN ('compliant', 'drifting', 'failing', 'not_applicable', 'stale', 'unknown') THEN
        RAISE EXCEPTION 'x_sa_defender_compliance_devices: invalid p_status' USING ERRCODE = '22023';
    END IF;

    IF p_df56_state IS NOT NULL AND p_df56_state NOT IN (
        'not_applicable', 'not_enforced', 'defender_off', 'managed_elsewhere',
        'not_auditable', 'error', 'compliant', 'repaired', 'drift'
    ) THEN
        RAISE EXCEPTION 'x_sa_defender_compliance_devices: invalid p_df56_state' USING ERRCODE = '22023';
    END IF;

    IF p_owner IS NOT NULL AND p_owner NOT IN (
        'other_antivirus', 'controlled_configuration', 'group_policy',
        'tamper_protection', 'mdm', 'unknown'
    ) THEN
        RAISE EXCEPTION 'x_sa_defender_compliance_devices: invalid p_owner' USING ERRCODE = '22023';
    END IF;

    RETURN QUERY
    SELECT rows.tenant_id,
           rows.tenant_name,
           rows.site_id,
           rows.site_name,
           rows.device_id,
           rows.hostname,
           rows.ring,
           rows.connected,
           rows.last_seen_at,
           rows.status,
           rows.stale_reason,
           rows.unknown_reason,
           rows.drift_interval_minutes,
           rows.collected_at,
           rows.received_at,
           rows.time_source,
           rows.policy_sha256_matches,
           rows.running_mode,
           rows.tamper_protected,
           rows.tamper_protection_source,
           rows.signature_age_hours,
           rows.signature_never_updated,
           rows.cnt_not_applicable,
           rows.cnt_not_enforced,
           rows.cnt_defender_off,
           rows.cnt_managed_elsewhere,
           rows.cnt_not_auditable,
           rows.cnt_error,
           rows.cnt_compliant,
           rows.cnt_repaired,
           rows.cnt_drift,
           rows.owners,
           rows.differing_count
    FROM (
        SELECT d.tenant_id,
               t.name AS tenant_name,
               d.site_id,
               s.name AS site_name,
               d.id AS device_id,
               d.hostname,
               d.ring,
               (d.connected AND d.presence_epoch = ps.presence_epoch) AS connected,
               d.last_seen_at,
               cls.status,
               cls.stale_reason,
               cls.unknown_reason,
               coalesce(cp.drift_interval_minutes, 30) AS drift_interval_minutes,
               r.collected_at,
               r.received_at,
               r.time_source,
               (cp.sha256 IS NOT NULL AND r.policy_sha256 IS NOT NULL AND r.policy_sha256 = cp.sha256) AS policy_sha256_matches,
               CASE WHEN jsonb_typeof(r.summary -> 'running_mode') = 'string'
                    THEN r.summary ->> 'running_mode' ELSE NULL END AS running_mode,
               CASE WHEN jsonb_typeof(r.summary -> 'tamper_protected') = 'boolean'
                    THEN (r.summary ->> 'tamper_protected')::boolean ELSE NULL END AS tamper_protected,
               CASE WHEN jsonb_typeof(r.summary -> 'tamper_protection_source') = 'string'
                    THEN r.summary ->> 'tamper_protection_source' ELSE NULL END AS tamper_protection_source,
               CASE WHEN jsonb_typeof(r.summary -> 'signature_age_hours') = 'number'
                     AND (r.summary ->> 'signature_age_hours') ~ '^[0-9]{1,15}$'
                    THEN (r.summary ->> 'signature_age_hours')::bigint ELSE NULL END AS signature_age_hours,
               CASE WHEN jsonb_typeof(r.summary -> 'signature_never_updated') = 'boolean'
                    THEN (r.summary ->> 'signature_never_updated')::boolean ELSE false END AS signature_never_updated,
               coalesce(r.cnt_not_applicable, 0) AS cnt_not_applicable,
               coalesce(r.cnt_not_enforced, 0) AS cnt_not_enforced,
               coalesce(r.cnt_defender_off, 0) AS cnt_defender_off,
               coalesce(r.cnt_managed_elsewhere, 0) AS cnt_managed_elsewhere,
               coalesce(r.cnt_not_auditable, 0) AS cnt_not_auditable,
               coalesce(r.cnt_error, 0) AS cnt_error,
               coalesce(r.cnt_compliant, 0) AS cnt_compliant,
               coalesce(r.cnt_repaired, 0) AS cnt_repaired,
               coalesce(r.cnt_drift, 0) AS cnt_drift,
               coalesce(r.owners, '{}'::text[]) AS owners,
               coalesce(r.differing_count, 0) AS differing_count
        FROM app.devices AS d
        JOIN app.tenants AS t ON t.id = d.tenant_id
        JOIN app.sites AS s ON s.tenant_id = d.tenant_id AND s.id = d.site_id
        CROSS JOIN app.platform_state AS ps
        LEFT JOIN app.compiled_policies AS cp
               ON cp.tenant_id = d.tenant_id AND cp.device_id = d.id
        LEFT JOIN app.device_policy_reports AS r
               ON r.tenant_id = d.tenant_id AND r.device_id = d.id AND r.family = 'defender',
        LATERAL (
            SELECT
                CASE
                    WHEN r.device_id IS NULL OR r.policy_sha256 IS NULL OR r.settings_total = 0 THEN 'unknown'
                    WHEN r.received_at > p_now
                      OR p_now - r.received_at >= make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132)
                      OR r.time_source <> 'server_estimate'
                      OR r.collected_at < 'epoch'::timestamptz
                      OR r.collected_at > p_now + interval '5 minutes'
                      OR r.collected_at > r.received_at + interval '5 minutes'
                      OR (r.collected_at <= p_now
                          AND p_now - r.collected_at >= make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132))
                      OR cp.sha256 IS NULL
                      OR r.policy_sha256 <> cp.sha256
                        THEN 'stale'
                    WHEN r.cnt_defender_off > 0
                      OR r.cnt_error > 0
                      OR r.cnt_not_auditable > 0
                      OR r.cnt_managed_elsewhere > 0
                      OR r.has_blocking_not_enforced
                        THEN 'failing'
                    WHEN r.cnt_drift > 0 OR r.cnt_repaired > 0 THEN 'drifting'
                    WHEN r.has_observation_only OR r.cnt_compliant = 0 THEN 'not_applicable'
                    ELSE 'compliant'
                END AS status,
                CASE
                    WHEN r.device_id IS NULL OR r.policy_sha256 IS NULL OR r.settings_total = 0 THEN NULL
                    WHEN r.received_at > p_now
                      OR p_now - r.received_at >= make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132)
                        THEN 'receipt_expired'
                    WHEN r.time_source <> 'server_estimate'
                      OR r.collected_at < 'epoch'::timestamptz
                      OR r.collected_at > p_now + interval '5 minutes'
                      OR r.collected_at > r.received_at + interval '5 minutes'
                        THEN 'ambiguous_observation_time'
                    WHEN r.collected_at <= p_now
                      AND p_now - r.collected_at >= make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132)
                        THEN 'observation_expired'
                    WHEN cp.sha256 IS NULL OR r.policy_sha256 <> cp.sha256
                        THEN 'policy_superseded'
                    ELSE NULL
                END AS stale_reason,
                CASE
                    WHEN r.device_id IS NULL THEN 'never_reported'
                    WHEN r.policy_sha256 IS NULL OR r.settings_total = 0 THEN 'no_policy_applied'
                    ELSE NULL
                END AS unknown_reason
        ) AS cls
        WHERE t.archived_at IS NULL
          AND d.revoked_at IS NULL
          AND (p_tenant_id IS NULL OR d.tenant_id = p_tenant_id)
          AND (p_site_id IS NULL OR d.site_id = p_site_id)
          AND (p_after_id IS NULL OR d.id > p_after_id)
          AND (p_query IS NULL OR (d.hostname IS NOT NULL AND strpos(lower(d.hostname), lower(p_query)) > 0))
    ) AS rows
    WHERE (p_status IS NULL OR rows.status = p_status)
      AND (
          p_df56_state IS NULL
          OR (
              (p_status IS NULL AND rows.status NOT IN ('stale', 'unknown')
               OR p_status = 'stale' AND rows.status = 'stale'
               OR p_status IN ('compliant', 'drifting', 'failing', 'not_applicable'))
              AND (
                  (p_df56_state = 'not_applicable' AND rows.cnt_not_applicable > 0)
                  OR (p_df56_state = 'not_enforced' AND rows.cnt_not_enforced > 0)
                  OR (p_df56_state = 'defender_off' AND rows.cnt_defender_off > 0)
                  OR (p_df56_state = 'managed_elsewhere' AND rows.cnt_managed_elsewhere > 0)
                  OR (p_df56_state = 'not_auditable' AND rows.cnt_not_auditable > 0)
                  OR (p_df56_state = 'error' AND rows.cnt_error > 0)
                  OR (p_df56_state = 'compliant' AND rows.cnt_compliant > 0)
                  OR (p_df56_state = 'repaired' AND rows.cnt_repaired > 0)
                  OR (p_df56_state = 'drift' AND rows.cnt_drift > 0)
              )
          )
      )
      AND (
          p_owner IS NULL
          OR (
              (p_status IS NULL AND rows.status NOT IN ('stale', 'unknown')
               OR p_status = 'stale' AND rows.status = 'stale'
               OR p_status IN ('compliant', 'drifting', 'failing', 'not_applicable'))
              AND p_owner = ANY(rows.owners)
          )
      )
    ORDER BY rows.device_id ASC
    LIMIT least(greatest(coalesce(p_limit, 0), 0), 200);
END
$fn$;

-- 6. Cross-tenant super_admin differing compliance rows for one page of devices (MT-35, MT-44, MT-127.2).
CREATE FUNCTION app.x_sa_defender_compliance_diffs(
    p_operator_id uuid,
    p_tenant_ids uuid[],
    p_device_ids uuid[]
)
    RETURNS TABLE (
        tenant_id uuid,
        device_id uuid,
        setting text,
        state text,
        reason text,
        owner text,
        desired_json text,
        actual_json text,
        unmet_deps_json text
    )
    LANGUAGE plpgsql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
DECLARE
    pair_count integer;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM app.operators AS o
        WHERE o.id = p_operator_id AND o.is_super_admin AND o.disabled_at IS NULL
    ) THEN
        RAISE EXCEPTION 'x_sa_defender_compliance_diffs: not an active super_admin' USING ERRCODE = '42501';
    END IF;

    IF p_tenant_ids IS NULL OR p_device_ids IS NULL THEN
        RAISE EXCEPTION 'x_sa_defender_compliance_diffs: arrays must not be null' USING ERRCODE = '22023';
    END IF;

    pair_count := cardinality(p_tenant_ids);
    IF pair_count <> cardinality(p_device_ids) OR pair_count > 200 THEN
        RAISE EXCEPTION 'x_sa_defender_compliance_diffs: equal-length arrays up to 200 required' USING ERRCODE = '22023';
    END IF;

    IF pair_count = 0 THEN
        RETURN;
    END IF;

    IF array_ndims(p_tenant_ids) <> 1 OR array_ndims(p_device_ids) <> 1 THEN
        RAISE EXCEPTION 'x_sa_defender_compliance_diffs: 1-D arrays required' USING ERRCODE = '22023';
    END IF;

    IF array_position(p_tenant_ids, NULL) IS NOT NULL OR array_position(p_device_ids, NULL) IS NOT NULL THEN
        RAISE EXCEPTION 'x_sa_defender_compliance_diffs: null elements forbidden' USING ERRCODE = '22023';
    END IF;

    RETURN QUERY
    SELECT c.tenant_id,
           c.device_id,
           c.setting,
           c.state,
           c.reason,
           c.owner,
           c.desired::text AS desired_json,
           c.actual::text AS actual_json,
           c.unmet_dependencies::text AS unmet_deps_json
    FROM (
        SELECT DISTINCT u.t_id, u.d_id
        FROM unnest(p_tenant_ids, p_device_ids) AS u(t_id, d_id)
    ) AS pairs
    JOIN app.tenants AS t ON t.id = pairs.t_id AND t.archived_at IS NULL
    JOIN app.devices AS d ON d.tenant_id = pairs.t_id AND d.id = pairs.d_id AND d.revoked_at IS NULL
    JOIN app.compliance AS c
      ON c.tenant_id = d.tenant_id
     AND c.device_id = d.id
     AND c.family = 'defender'
     AND c.state NOT IN ('compliant', 'not_applicable')
    ORDER BY c.tenant_id ASC, c.device_id ASC, c.setting ASC
    LIMIT 51200;
END
$fn$;

-- 7. Function privileges: revoke from PUBLIC, grant EXECUTE to `<db>_web` alone (MT-35).
DO $grants$
DECLARE
    web name := current_database() || '_web';
    signature text;
BEGIN
    FOREACH signature IN ARRAY ARRAY[
        'app.x_sa_defender_compliance_summary(uuid, timestamptz, uuid, uuid)',
        'app.x_sa_defender_compliance_devices(uuid, timestamptz, uuid, uuid, text, text, text, text, uuid, integer)',
        'app.x_sa_defender_compliance_diffs(uuid, uuid[], uuid[])'
    ]
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', signature, web);
    END LOOP;
END
$grants$;
