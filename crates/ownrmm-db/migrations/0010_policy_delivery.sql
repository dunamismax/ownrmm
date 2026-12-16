-- Policy persistence, delivery tracking, and DF-56 compliance storage (`P2.4a`;
-- docs/spec/multi-tenancy.md, MT-9, MT-12, MT-13, MT-16, MT-20, MT-29, MT-31, MT-113 to MT-115;
-- docs/spec/protocol.md, PR-92 to PR-96, PR-173 to PR-177;
-- docs/spec/defender-baseline.md, DF-39, DF-41, DF-56, DF-57, DF-61, DF-62).
--
-- Forward-only migration, zero-downtime compatible with running pre-P2.4a releases:
-- - `devices` and `compiled_policies` gain strictly additive nullable / defaulted columns;
-- - `platform_state.builtin_policy_version` is raised to at least 1 to match `DEFENDER_BUILTIN_VERSION`;
-- - `compliance` explicitly maps any historical `'drifted'` rows to `'drift'` and backfills `owner = 'unknown'`
--   on any historical `'managed_elsewhere'` rows before installing the 9-state `DF-56` check constraint;
-- - `device_policy_reports` is tenant-owned with `UNIQUE (tenant_id, id)`, composite FK to `devices`, RLS
--   enabled, and `tenant_isolation` for `<db>_web`; no `SECURITY DEFINER` function is added.

-- 1. Align `platform_state.builtin_policy_version` with `DEFENDER_BUILTIN_VERSION = 1` (MT-113, PR-170).
UPDATE app.platform_state
SET builtin_policy_version = GREATEST(builtin_policy_version, 1)
WHERE builtin_policy_version < 1;

-- 2. Additive policy delivery & refusal tracking columns on `app.devices` (PR-95, PR-175, MT-113).
ALTER TABLE app.devices
    ADD COLUMN policy_schemas jsonb NOT NULL DEFAULT '{}',
    ADD COLUMN policy_hello_sha256 bytea,
    ADD COLUMN policy_refused_sha256 bytea,
    ADD COLUMN policy_refused_reason text,
    ADD COLUMN policy_refused_hello_sha256 bytea,
    ADD CONSTRAINT devices_policy_schemas_form CHECK (jsonb_typeof(policy_schemas) = 'object'),
    ADD CONSTRAINT devices_policy_hello_sha256_length CHECK (octet_length(policy_hello_sha256) = 32),
    ADD CONSTRAINT devices_policy_refused_sha256_length CHECK (octet_length(policy_refused_sha256) = 32),
    ADD CONSTRAINT devices_policy_refused_hello_sha256_length CHECK (octet_length(policy_refused_hello_sha256) = 32),
    ADD CONSTRAINT devices_policy_refused_reason CHECK (
        policy_refused_reason IN ('hash_mismatch', 'invalid', 'unsupported_schema')
    ),
    ADD CONSTRAINT devices_policy_refused_all_or_none CHECK (
        (policy_refused_sha256 IS NULL) = (policy_refused_reason IS NULL)
        AND (policy_refused_sha256 IS NULL) = (policy_refused_hello_sha256 IS NULL)
    );

-- 3. Additive unsupported-family record on `app.compiled_policies` (PR-95, PR-175, MT-113).
ALTER TABLE app.compiled_policies
    ADD COLUMN unsupported_families text[] NOT NULL DEFAULT '{}',
    ADD CONSTRAINT compiled_policies_unsupported_families_count CHECK (cardinality(unsupported_families) <= 16);

-- 4. Expand `app.compliance` from 6 states to all 9 DF-56 states, preserving historical rows explicitly (MT-113).
ALTER TABLE app.compliance
    DROP CONSTRAINT compliance_state;

ALTER TABLE app.compliance
    ADD COLUMN owner text,
    ADD COLUMN desired jsonb,
    ADD COLUMN actual jsonb,
    ADD COLUMN unmet_dependencies jsonb NOT NULL DEFAULT '[]',
    ADD COLUMN policy_sha256 bytea,
    ADD COLUMN report_sequence bigint,
    ADD COLUMN collected_at timestamptz,
    ADD COLUMN time_source text;

-- Preserve historical rows explicitly without losing `id`, `reason`, or `reported_at`:
-- legacy `'drifted'` maps to canonical DF-56 `'drift'`; any pre-0010 `'managed_elsewhere'` row gets `'unknown'`.
UPDATE app.compliance
SET state = 'drift'
WHERE state = 'drifted';

UPDATE app.compliance
SET owner = 'unknown'
WHERE state = 'managed_elsewhere' AND owner IS NULL;

ALTER TABLE app.compliance
    ADD CONSTRAINT compliance_state CHECK (
        state IN (
            'not_applicable',
            'not_enforced',
            'defender_off',
            'managed_elsewhere',
            'not_auditable',
            'error',
            'compliant',
            'repaired',
            'drift'
        )
    ),
    ADD CONSTRAINT compliance_owner CHECK (
        owner IS NULL OR owner IN (
            'other_antivirus',
            'controlled_configuration',
            'group_policy',
            'tamper_protection',
            'mdm',
            'unknown'
        )
    ),
    ADD CONSTRAINT compliance_managed_elsewhere_owner CHECK (
        (state = 'managed_elsewhere') = (owner IS NOT NULL)
    ),
    ADD CONSTRAINT compliance_unmet_dependencies_form CHECK (jsonb_typeof(unmet_dependencies) = 'array'),
    ADD CONSTRAINT compliance_policy_sha256_length CHECK (octet_length(policy_sha256) = 32),
    ADD CONSTRAINT compliance_report_sequence_range CHECK (
        report_sequence IS NULL OR report_sequence BETWEEN 1 AND 9007199254740991
    ),
    ADD CONSTRAINT compliance_time_source CHECK (
        time_source IS NULL OR time_source IN ('server_estimate', 'device_wall_clock')
    ),
    ADD CONSTRAINT compliance_collected_pair CHECK (
        (collected_at IS NULL) = (time_source IS NULL)
    );

-- 5. Latest policy compliance/observation report per `(tenant_id, device_id, family)` (PR-173, PR-174, MT-113).
CREATE TABLE app.device_policy_reports (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    family text NOT NULL,
    report_id uuid NOT NULL,
    sequence bigint NOT NULL,
    schema_version text NOT NULL,
    policy_sha256 bytea,
    summary jsonb NOT NULL DEFAULT '{}',
    collected_at timestamptz NOT NULL,
    time_source text NOT NULL,
    received_at timestamptz NOT NULL,
    CONSTRAINT device_policy_reports_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT device_policy_reports_tenant_device_family_key UNIQUE (tenant_id, device_id, family),
    CONSTRAINT device_policy_reports_device_fkey FOREIGN KEY (tenant_id, device_id)
        REFERENCES app.devices (tenant_id, id),
    CONSTRAINT device_policy_reports_family_form CHECK (family ~ '^[a-z][a-z0-9_]{0,31}$'),
    CONSTRAINT device_policy_reports_sequence_range CHECK (sequence BETWEEN 1 AND 9007199254740991),
    CONSTRAINT device_policy_reports_schema_version_form CHECK (
        schema_version ~ '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
    ),
    CONSTRAINT device_policy_reports_policy_sha256_length CHECK (octet_length(policy_sha256) = 32),
    CONSTRAINT device_policy_reports_summary_form CHECK (jsonb_typeof(summary) = 'object'),
    CONSTRAINT device_policy_reports_time_source CHECK (time_source IN ('server_estimate', 'device_wall_clock'))
);

CREATE INDEX device_policy_reports_tenant_family_received
    ON app.device_policy_reports (tenant_id, family, received_at DESC, device_id);

-- Row-level security for `app.device_policy_reports` (MT-29, MT-31, MT-113).
DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    EXECUTE 'ALTER TABLE app.device_policy_reports ENABLE ROW LEVEL SECURITY';
    EXECUTE format(
        'CREATE POLICY tenant_isolation ON app.device_policy_reports FOR ALL TO %I '
        'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
        web
    );
END
$do$;
