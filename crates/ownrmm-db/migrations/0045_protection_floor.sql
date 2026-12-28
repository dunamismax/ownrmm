-- Migration 45: protection floor state (`docs/spec/multi-tenancy.md`, `MT-280`, `MT-282`;
-- `docs/spec/protocol.md`, `PR-270` to `PR-275`; `docs/spec/protection-floor.md`, `PF-1` to `PF-27`,
-- `PF-24` withdrawn; `D-4`, `TM-56`).
--
-- Strictly additive and rolling-upgrade safe:
-- - Every new column is nullable.
-- - No existing CHECK constraint is widened (in particular `devices_policy_refused_reason` from
--   `0010_policy_delivery.sql` stays intact; `below_floor` stores `policy_refused_reason = 'invalid'`
--   alongside non-null `policy_refused_settings`).
-- - `device_uninstall_requests_status` stays intact.

ALTER TABLE app.tenant_settings
    ADD COLUMN protection_exceptions text,
    ADD COLUMN protection_exceptions_signed_ms bigint,
    ADD CONSTRAINT tenant_settings_protection_exceptions_bytes
        CHECK (protection_exceptions IS NULL OR octet_length(protection_exceptions) <= 196608),
    ADD CONSTRAINT tenant_settings_protection_exceptions_signed_ms
        CHECK (protection_exceptions_signed_ms IS NULL OR protection_exceptions_signed_ms >= 0);

ALTER TABLE app.devices
    ADD COLUMN policy_statement text,
    ADD COLUMN policy_statement_id text,
    ADD COLUMN policy_statement_sha256 text,
    ADD COLUMN policy_refused_settings jsonb,
    ADD COLUMN policy_refused_count integer,
    ADD COLUMN policy_refused_check text,
    ADD COLUMN policy_refused_detail text,
    ADD COLUMN policy_refused_exceptions_signed_ms bigint,
    ADD COLUMN policy_refused_statement_id text,
    ADD COLUMN policy_raised_settings jsonb,
    ADD COLUMN patch_raised_settings jsonb,
    ADD CONSTRAINT devices_policy_statement_bytes
        CHECK (policy_statement IS NULL OR octet_length(policy_statement) <= 196608),
    ADD CONSTRAINT devices_policy_refused_settings_form
        CHECK (
            policy_refused_settings IS NULL
            OR (jsonb_typeof(policy_refused_settings) = 'array' AND jsonb_array_length(policy_refused_settings) <= 32)
        ),
    ADD CONSTRAINT devices_policy_refused_count_nonneg
        CHECK (policy_refused_count IS NULL OR policy_refused_count >= 0),
    ADD CONSTRAINT devices_policy_refused_check_form
        CHECK (policy_refused_check IS NULL OR policy_refused_check ~ '^[a-z_]{1,32}$'),
    ADD CONSTRAINT devices_policy_refused_detail_form
        CHECK (policy_refused_detail IS NULL OR policy_refused_detail ~ '^[a-z0-9_.-]{1,64}$'),
    ADD CONSTRAINT devices_policy_raised_settings_form
        CHECK (
            policy_raised_settings IS NULL
            OR (jsonb_typeof(policy_raised_settings) = 'array' AND jsonb_array_length(policy_raised_settings) <= 32)
        ),
    ADD CONSTRAINT devices_patch_raised_settings_form
        CHECK (
            patch_raised_settings IS NULL
            OR (jsonb_typeof(patch_raised_settings) = 'array' AND jsonb_array_length(patch_raised_settings) <= 32)
        );

ALTER TABLE app.device_uninstall_requests
    ADD COLUMN statement text,
    ADD CONSTRAINT device_uninstall_requests_statement_bytes
        CHECK (statement IS NULL OR octet_length(statement) <= 8192);
