-- Migration 47: rolling-year patch scan evidence, tenant patch latency targets, exception-based
-- missing-update closure, and 400-day retention purge (`P3.3a`; `docs/spec/multi-tenancy.md`,
-- `MT-289` to `MT-292`, `MT-158`, `MT-181`; `docs/spec/patching.md`, `WU-100` to `WU-108`, `WU-112`;
-- `D-4`, `TM-35`, `TM-56`).
--
-- Forward-only and strictly additive (`D-4`):
-- - Leaves `app.patch_status` untouched (empty/reserved) and widens no existing CHECK constraint.
-- - Adds `app.device_patch_evidence` with tenant RLS and composite foreign keys.
-- - Adds nullable / defaulted columns on `app.tenant_settings` and `app.update_exceptions`.
-- - Adds `app.x_purge_expired_patch_evidence(integer)` for bounded 400-day purging across active
--   and archived tenants.

-- ---------------------------------------------------------------------------------------------------------
-- 1. Rolling-year per-revision scan evidence (`MT-289`, `WU-100`, `WU-105`, `WU-108`, `WU-112`)
-- ---------------------------------------------------------------------------------------------------------

CREATE TABLE app.device_patch_evidence (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    update_id uuid NOT NULL,
    revision integer NOT NULL,
    kb_numbers bigint[] NOT NULL DEFAULT '{}',
    kb_truncated boolean NOT NULL DEFAULT false,
    title text NOT NULL DEFAULT '',
    classification text NOT NULL,
    severity text,
    optional boolean NOT NULL DEFAULT false,
    beta boolean NOT NULL DEFAULT false,
    in_scope boolean NOT NULL,
    supersedes uuid[] NOT NULL DEFAULT '{}',
    attention text,
    last_decision text,
    first_offered_at timestamptz,
    last_offered_at timestamptz,
    currently_offered boolean NOT NULL DEFAULT false,
    release_evidence_kind text,
    release_evidence_at timestamptz,
    state text NOT NULL,
    verified_at timestamptz,
    verified_time_source text,
    verified_received_at timestamptz,
    verified_by_operation text,
    verified_policy_sha256 bytea,
    closed_at timestamptz,
    closed_by_update_id uuid,
    closed_by_revision integer,
    closed_exception_id uuid,
    reopened_at timestamptz,
    updated_at timestamptz NOT NULL,
    CONSTRAINT device_patch_evidence_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT device_patch_evidence_tenant_device_identity_key
        UNIQUE (tenant_id, device_id, update_id, revision),
    CONSTRAINT device_patch_evidence_device_fkey FOREIGN KEY (tenant_id, device_id)
        REFERENCES app.devices (tenant_id, id),
    CONSTRAINT device_patch_evidence_closed_exception_fkey FOREIGN KEY (tenant_id, closed_exception_id)
        REFERENCES app.update_exceptions (tenant_id, id),
    CONSTRAINT device_patch_evidence_revision_range CHECK (revision >= 0),
    CONSTRAINT device_patch_evidence_kb_numbers CHECK (
        kb_numbers = '{}'
        OR (
            array_ndims(kb_numbers) = 1
            AND cardinality(kb_numbers) <= 16
            AND array_position(kb_numbers, NULL) IS NULL
            AND (1::bigint <= ALL(kb_numbers)) IS TRUE
            AND (4294967295::bigint >= ALL(kb_numbers)) IS TRUE
        )
    ),
    CONSTRAINT device_patch_evidence_title_bytes CHECK (octet_length(title) <= 200),
    CONSTRAINT device_patch_evidence_classification CHECK (
        classification IN (
            'application',
            'connectors',
            'critical_updates',
            'definition_updates',
            'developer_kits',
            'feature_packs',
            'guidance',
            'security_updates',
            'service_packs',
            'tools',
            'update_rollups',
            'updates',
            'upgrades',
            'unknown'
        )
    ),
    CONSTRAINT device_patch_evidence_severity CHECK (
        severity IS NULL OR severity IN ('critical', 'important', 'moderate', 'low')
    ),
    CONSTRAINT device_patch_evidence_supersedes CHECK (
        supersedes = '{}'
        OR (
            array_ndims(supersedes) = 1
            AND cardinality(supersedes) <= 16
            AND array_position(supersedes, NULL) IS NULL
        )
    ),
    CONSTRAINT device_patch_evidence_attention CHECK (
        attention IS NULL
        OR attention IN ('licence_terms', 'user_input', 'hidden_locally', 'repeated_failure', 'low_disk')
    ),
    CONSTRAINT device_patch_evidence_last_decision CHECK (
        last_decision IS NULL
        OR last_decision IN (
            'eligible',
            'excluded',
            'held',
            'declined',
            'superseded',
            'awaiting_approval',
            'release_unknown',
            'waiting'
        )
    ),
    CONSTRAINT device_patch_evidence_offer_times CHECK (
        (first_offered_at IS NULL) = (last_offered_at IS NULL)
        AND (first_offered_at IS NULL OR first_offered_at <= last_offered_at)
    ),
    CONSTRAINT device_patch_evidence_release_evidence CHECK (
        (release_evidence_kind IS NULL) = (release_evidence_at IS NULL)
        AND (
            release_evidence_kind IS NULL
            OR release_evidence_kind IN ('microsoft_dated', 'published', 'server_deployed')
        )
    ),
    CONSTRAINT device_patch_evidence_state CHECK (
        state IN ('missing', 'verified', 'superseded', 'no_longer_offered', 'closed_by_operator', 'out_of_scope')
    ),
    CONSTRAINT device_patch_evidence_in_scope_state CHECK (
        (in_scope AND state <> 'out_of_scope')
        OR (NOT in_scope AND state IN ('out_of_scope', 'verified', 'superseded'))
    ),
    CONSTRAINT device_patch_evidence_currently_offered_state CHECK (
        NOT currently_offered OR state IN ('missing', 'out_of_scope')
    ),
    CONSTRAINT device_patch_evidence_closed_at_coupling CHECK (
        (closed_at IS NOT NULL) = (state IN ('verified', 'superseded', 'no_longer_offered', 'closed_by_operator'))
    ),
    CONSTRAINT device_patch_evidence_verified_fields CHECK (
        (verified_at IS NULL) = (verified_time_source IS NULL)
        AND (verified_at IS NULL) = (verified_received_at IS NULL)
        AND (verified_at IS NULL) = (verified_by_operation IS NULL)
        AND (verified_time_source IS NULL OR verified_time_source IN ('server_estimate', 'device_wall_clock'))
        AND (verified_by_operation IS NULL OR verified_by_operation IN ('install', 'observed'))
        AND (state <> 'verified' OR verified_at IS NOT NULL)
        AND (state IN ('verified', 'superseded') OR verified_at IS NULL)
    ),
    CONSTRAINT device_patch_evidence_verified_policy CHECK (
        verified_policy_sha256 IS NULL
        OR (octet_length(verified_policy_sha256) = 32 AND verified_by_operation = 'install')
    ),
    CONSTRAINT device_patch_evidence_closed_by CHECK (
        (closed_by_update_id IS NULL) = (closed_by_revision IS NULL)
        AND (closed_by_revision IS NULL OR closed_by_revision >= 0)
        AND (closed_by_update_id IS NULL OR (state = 'superseded' AND verified_at IS NOT NULL))
    ),
    CONSTRAINT device_patch_evidence_closed_exception CHECK (
        (closed_exception_id IS NOT NULL) = (state = 'closed_by_operator')
    )
);

CREATE INDEX device_patch_evidence_tenant_device_state
    ON app.device_patch_evidence (tenant_id, device_id, state);
CREATE INDEX device_patch_evidence_tenant_device_update
    ON app.device_patch_evidence (tenant_id, device_id, update_id);
CREATE INDEX device_patch_evidence_closed_exception
    ON app.device_patch_evidence (tenant_id, closed_exception_id)
    WHERE closed_exception_id IS NOT NULL;
CREATE INDEX device_patch_evidence_purge_due
    ON app.device_patch_evidence (updated_at, id)
    WHERE state <> 'missing';

-- Supports bounded cross-tenant 400-day purging of expired outcomes (`MT-292`).
CREATE INDEX device_patch_outcomes_last_received
    ON app.device_patch_outcomes (last_received_at, id);

-- ---------------------------------------------------------------------------------------------------------
-- 2. Tenant patch latency targets (`MT-290`, `WU-106`, `Q-125`) and closing exceptions (`MT-291`)
-- ---------------------------------------------------------------------------------------------------------

ALTER TABLE app.tenant_settings
    ADD COLUMN patch_target_critical_days integer DEFAULT 14,
    ADD COLUMN patch_target_important_days integer DEFAULT 30,
    ADD COLUMN patch_target_moderate_days integer,
    ADD COLUMN patch_target_low_days integer,
    ADD COLUMN patch_target_not_rated_days integer,
    ADD CONSTRAINT tenant_settings_patch_target_critical
        CHECK (patch_target_critical_days IS NULL OR patch_target_critical_days BETWEEN 1 AND 365),
    ADD CONSTRAINT tenant_settings_patch_target_important
        CHECK (patch_target_important_days IS NULL OR patch_target_important_days BETWEEN 1 AND 365),
    ADD CONSTRAINT tenant_settings_patch_target_moderate
        CHECK (patch_target_moderate_days IS NULL OR patch_target_moderate_days BETWEEN 1 AND 365),
    ADD CONSTRAINT tenant_settings_patch_target_low
        CHECK (patch_target_low_days IS NULL OR patch_target_low_days BETWEEN 1 AND 365),
    ADD CONSTRAINT tenant_settings_patch_target_not_rated
        CHECK (patch_target_not_rated_days IS NULL OR patch_target_not_rated_days BETWEEN 1 AND 365);

ALTER TABLE app.update_exceptions
    ADD COLUMN closes_missing boolean NOT NULL DEFAULT false;

-- ---------------------------------------------------------------------------------------------------------
-- 3. Bounded 400-day retention purge across active and archived tenants (`MT-292`, `WU-108`)
-- ---------------------------------------------------------------------------------------------------------

CREATE FUNCTION app.x_purge_expired_patch_evidence(p_limit integer)
    RETURNS integer
    LANGUAGE plpgsql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
    SET lock_timeout = '5s'
AS $fn$
DECLARE
    v_cutoff timestamptz := now() - make_interval(hours => 400 * 24);
    v_remaining integer := least(greatest(coalesce(p_limit, 0), 0), 10000);
    v_deleted_total integer := 0;
    v_deleted integer := 0;
BEGIN
    IF v_remaining = 0 THEN
        RETURN 0;
    END IF;

    -- (a) Closed/out-of-scope evidence rows past 400 days with no open sibling revision of the same update_id.
    WITH due AS MATERIALIZED (
        SELECT e.tenant_id, e.id
        FROM app.device_patch_evidence AS e
        WHERE e.state <> 'missing'
          AND e.updated_at <= v_cutoff
          AND coalesce(e.closed_at, e.last_offered_at, e.updated_at) <= v_cutoff
          AND NOT EXISTS (
              SELECT 1
              FROM app.device_patch_evidence AS sib
              WHERE sib.tenant_id = e.tenant_id
                AND sib.device_id = e.device_id
                AND sib.update_id = e.update_id
                AND sib.state = 'missing'
          )
        ORDER BY e.updated_at, e.id
        LIMIT v_remaining
        FOR UPDATE OF e SKIP LOCKED
    )
    DELETE FROM app.device_patch_evidence AS e
    USING due
    WHERE e.tenant_id = due.tenant_id
      AND e.id = due.id;

    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    v_deleted_total := v_deleted_total + v_deleted;
    v_remaining := v_remaining - v_deleted;

    IF v_remaining <= 0 THEN
        RETURN v_deleted_total;
    END IF;

    -- (b) Outcomes past 400 days whose (device, update_id, revision) is not currently missing.
    WITH due AS MATERIALIZED (
        SELECT o.tenant_id, o.id
        FROM app.device_patch_outcomes AS o
        WHERE o.last_received_at <= v_cutoff
          AND o.first_received_at <= v_cutoff
          AND NOT EXISTS (
              SELECT 1
              FROM app.device_patch_evidence AS e
              WHERE e.tenant_id = o.tenant_id
                AND e.device_id = o.device_id
                AND e.update_id = o.update_id
                AND e.revision = o.revision
                AND e.state = 'missing'
          )
        ORDER BY o.last_received_at, o.id
        LIMIT v_remaining
        FOR UPDATE OF o SKIP LOCKED
    )
    DELETE FROM app.device_patch_outcomes AS o
    USING due
    WHERE o.tenant_id = due.tenant_id
      AND o.id = due.id;

    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    v_deleted_total := v_deleted_total + v_deleted;
    v_remaining := v_remaining - v_deleted;

    IF v_remaining <= 0 THEN
        RETURN v_deleted_total;
    END IF;

    -- (c) Exceptions past 400 days not referenced by any retained evidence row.
    WITH due AS MATERIALIZED (
        SELECT x.tenant_id, x.id
        FROM app.update_exceptions AS x
        WHERE x.recorded_at <= v_cutoff
          AND NOT EXISTS (
              SELECT 1
              FROM app.device_patch_evidence AS e
              WHERE e.tenant_id = x.tenant_id
                AND e.closed_exception_id = x.id
          )
        ORDER BY x.recorded_at, x.id
        LIMIT v_remaining
        FOR UPDATE OF x SKIP LOCKED
    )
    DELETE FROM app.update_exceptions AS x
    USING due
    WHERE x.tenant_id = due.tenant_id
      AND x.id = due.id;

    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    v_deleted_total := v_deleted_total + v_deleted;
    v_remaining := v_remaining - v_deleted;

    IF v_remaining <= 0 THEN
        RETURN v_deleted_total;
    END IF;

    -- (d) Tenant decision history past 400 days.
    WITH due AS MATERIALIZED (
        SELECT h.tenant_id, h.id
        FROM app.update_decision_history AS h
        WHERE h.ended_at <= v_cutoff
        ORDER BY h.ended_at, h.id
        LIMIT v_remaining
        FOR UPDATE OF h SKIP LOCKED
    )
    DELETE FROM app.update_decision_history AS h
    USING due
    WHERE h.tenant_id = due.tenant_id
      AND h.id = due.id;

    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    v_deleted_total := v_deleted_total + v_deleted;
    v_remaining := v_remaining - v_deleted;

    IF v_remaining <= 0 THEN
        RETURN v_deleted_total;
    END IF;

    -- (e) Global decision history past 400 days.
    WITH due AS MATERIALIZED (
        SELECT h.id
        FROM app.global_update_decision_history AS h
        WHERE h.ended_at <= v_cutoff
        ORDER BY h.ended_at, h.id
        LIMIT v_remaining
        FOR UPDATE OF h SKIP LOCKED
    )
    DELETE FROM app.global_update_decision_history AS h
    USING due
    WHERE h.id = due.id;

    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    v_deleted_total := v_deleted_total + v_deleted;

    RETURN v_deleted_total;
END
$fn$;

-- ---------------------------------------------------------------------------------------------------------
-- 4. Row-level security and function grants (`MT-29`, `MT-31`, `MT-35`)
-- ---------------------------------------------------------------------------------------------------------

ALTER TABLE app.device_patch_evidence ENABLE ROW LEVEL SECURITY;

DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    EXECUTE format(
        'CREATE POLICY tenant_isolation ON app.device_patch_evidence FOR ALL TO %I '
        'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
        web
    );
    EXECUTE 'REVOKE ALL ON FUNCTION app.x_purge_expired_patch_evidence(integer) FROM PUBLIC';
    EXECUTE format('GRANT EXECUTE ON FUNCTION app.x_purge_expired_patch_evidence(integer) TO %I', web);
END
$do$;
