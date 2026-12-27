-- Migration 40: offline-buffered Defender compliance provenance (`docs/spec/multi-tenancy.md`, `MT-113`, `MT-127`;
-- `docs/spec/defender-baseline.md`, `DF-50`, `DF-51`, `DF-55`, `DF-65`; `docs/spec/protocol.md`, `PR-173`, `PR-174`,
-- `PR-176`, `PR-177`; `docs/decisions.md`, `Q-50`, `Q-264`, `TM-56`).
--
-- Additive column + signature-preserving `CREATE OR REPLACE FUNCTION` updates to
-- `app.x_sa_defender_compliance_summary` and `app.x_sa_defender_compliance_devices` so reports collected offline
-- (`collected_offline = true`) classify as `stale` (`offline_buffered`) and `is_fresh = false` even when
-- `time_source = 'server_estimate'` and observation age is inside `stale_after_ms`.

ALTER TABLE app.device_policy_reports
    ADD COLUMN collected_offline boolean NOT NULL DEFAULT false;

-- Cross-tenant super_admin Defender compliance summary (MT-35, MT-44, MT-127, DF-65, Q-264).
CREATE OR REPLACE FUNCTION app.x_sa_defender_compliance_summary(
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
                  OR r.collected_offline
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
                AND NOT r.collected_offline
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
                      OR r.collected_offline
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
                    AND NOT r.collected_offline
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

-- Cross-tenant super_admin Defender compliance paginated device slice (MT-35, MT-44, MT-127, DF-65, Q-264).
CREATE OR REPLACE FUNCTION app.x_sa_defender_compliance_devices(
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
                      OR r.collected_offline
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
                    WHEN r.collected_offline
                        THEN 'offline_buffered'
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

DO $grants$
DECLARE
    web name := current_database() || '_web';
    signature text;
BEGIN
    FOREACH signature IN ARRAY ARRAY[
        'app.x_sa_defender_compliance_summary(uuid, timestamptz, uuid, uuid)',
        'app.x_sa_defender_compliance_devices(uuid, timestamptz, uuid, uuid, text, text, text, text, uuid, integer)'
    ]
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', signature, web);
    END LOOP;
END
$grants$;
