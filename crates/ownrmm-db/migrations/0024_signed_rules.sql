-- Migration 24: the signature of a rule (`docs/spec/multi-tenancy.md`, `MT-9`, `MT-169` to `MT-172`;
-- `docs/spec/signed-intent.md`, section 21; `P4.6d2`).
--
-- Forward-only and additive (`D-4`): one tenant-owned table, columns that are null or 0 for every row there is, one sweep,
-- and two checks that allow more than they did. A server that knows nothing of them goes on as before.

-- ---------------------------------------------------------------------------------------------------------
-- 1. What a rule knows of its signature (`MT-169`)
-- ---------------------------------------------------------------------------------------------------------

ALTER TABLE app.rules
    -- When it was signed, by the signer's clock, and its end date.
    ADD COLUMN signed_at timestamptz,
    ADD COLUMN signed_until timestamptz,
    ADD COLUMN signed_key_id text,
    ADD COLUMN signed_by uuid REFERENCES app.operators (id),
    -- The latest `signed_at` that this rule ever had. A PC refuses an older one for good (`SI-82`).
    ADD COLUMN signed_high_at timestamptz,
    ADD CONSTRAINT rules_signature_whole CHECK (
        num_nonnulls(signed_at, signed_until, signed_key_id, signed_by) IN (0, 4)
        AND (signed_at IS NULL OR (signed_until > signed_at AND signed_high_at >= signed_at AND deleted_at IS NULL))
        AND signed_key_id ~ '^[0-9a-f]{16}$'
    ),
    DROP CONSTRAINT rules_stop,
    ADD CONSTRAINT rules_stop CHECK (
        (stop_reason IS NULL) = (stopped_at IS NULL) AND NOT (enabled AND stop_reason IS NOT NULL)
        AND (stop_reason IS NULL OR stop_reason IN (
            'author_disabled', 'author_not_permitted', 'version_not_approved', 'script_archived', 'loop_cutoff',
            'time_zone_unknown', 'parameters_refused', 'refused_by_server',
            'not_signed', 'signature_ended', 'signature_refused'
        ))
    );

-- ---------------------------------------------------------------------------------------------------------
-- 2. The statements themselves (`MT-169`)
-- ---------------------------------------------------------------------------------------------------------

CREATE TABLE app.rule_statements (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    rule_id uuid NOT NULL,
    -- Null: for every PC of the tenant.
    device_id uuid,
    -- The name that was signed. A PC under another one refuses.
    hostname text,
    -- The envelope of `PR-23`, as text.
    statement text NOT NULL,
    CONSTRAINT rule_statements_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT rule_statements_one_per_device UNIQUE NULLS NOT DISTINCT (tenant_id, rule_id, device_id),
    CONSTRAINT rule_statements_rule_fkey FOREIGN KEY (tenant_id, rule_id) REFERENCES app.rules (tenant_id, id),
    CONSTRAINT rule_statements_device_fkey FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT rule_statements_target CHECK (
        (device_id IS NULL) = (hostname IS NULL) AND octet_length(hostname) BETWEEN 1 AND 255
    ),
    CONSTRAINT rule_statements_length CHECK (octet_length(statement) <= 49152)
);

ALTER TABLE app.rule_statements ENABLE ROW LEVEL SECURITY;

-- ---------------------------------------------------------------------------------------------------------
-- 3. A run counts the PCs that no signature covers (`MT-170`, item 4)
-- ---------------------------------------------------------------------------------------------------------

ALTER TABLE app.rule_occurrences
    ADD COLUMN skipped_unsigned integer NOT NULL DEFAULT 0,
    DROP CONSTRAINT rule_occurrences_counts,
    ADD CONSTRAINT rule_occurrences_counts CHECK (
        jobs_made >= 0 AND skipped_cooldown >= 0 AND skipped_ineligible >= 0 AND skipped_unsigned >= 0
        AND devices_considered = jobs_made + skipped_cooldown + skipped_ineligible + skipped_unsigned
    );

-- ---------------------------------------------------------------------------------------------------------
-- 4. The keys on a tenant's list, for the sweep (`MT-163`, `MT-170`, item 3)
-- ---------------------------------------------------------------------------------------------------------

-- Null for a list that was stored before this migration: the sweep then leaves the question to the next run.
ALTER TABLE app.tenant_settings
    ADD COLUMN signing_key_ids text[],
    ADD CONSTRAINT tenant_settings_signing_key_ids CHECK (
        signing_key_ids IS NULL OR (signing_key_list IS NOT NULL AND cardinality(signing_key_ids) <= 256)
    );

-- ---------------------------------------------------------------------------------------------------------
-- 5. Row-level security and the sweep (`MT-29`, `MT-31`, `MT-35`, `MT-36`, `MT-93`, `MT-170`)
-- ---------------------------------------------------------------------------------------------------------

CREATE INDEX rules_signed_until ON app.rules (signed_until, id) WHERE enabled AND signed_until IS NOT NULL;

CREATE FUNCTION app.x_due_rule_signatures(p_limit integer)
    RETURNS TABLE (tenant_id uuid, id uuid)
    LANGUAGE sql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    WITH due AS MATERIALIZED (
        SELECT r.tenant_id, r.id
        FROM app.rules AS r
        JOIN app.tenants AS t ON t.id = r.tenant_id
        JOIN app.tenant_settings AS s ON s.tenant_id = r.tenant_id
        WHERE t.archived_at IS NULL
          AND r.enabled
          AND (r.signed_until <= now()
               OR (r.signed_until IS NULL AND s.signed_script_mode)
               -- Null when the list was stored before its keys were kept: nothing is said about it.
               OR NOT (r.signed_key_id = ANY (s.signing_key_ids)))
          AND (r.lease_until IS NULL OR r.lease_until <= now())
        ORDER BY r.tenant_id ASC, r.id ASC
        LIMIT least(greatest(coalesce(p_limit, 0), 0), 500)
        FOR NO KEY UPDATE OF r SKIP LOCKED
    )
    UPDATE app.rules AS r
    SET lease_until = now() + interval '1 minute'
    FROM due
    WHERE r.tenant_id = due.tenant_id AND r.id = due.id
    RETURNING r.tenant_id, r.id
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    EXECUTE format(
        'CREATE POLICY tenant_isolation ON app.rule_statements FOR ALL TO %I '
        'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
        web
    );
    REVOKE ALL ON FUNCTION app.x_due_rule_signatures(integer) FROM PUBLIC;
    EXECUTE format('GRANT EXECUTE ON FUNCTION app.x_due_rule_signatures(integer) TO %I', web);
END
$do$;
