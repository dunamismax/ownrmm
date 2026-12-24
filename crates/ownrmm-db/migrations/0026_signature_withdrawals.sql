-- Migration 26: what operators took back (`docs/spec/multi-tenancy.md`, `MT-9`, `MT-176` to `MT-178`;
-- `docs/spec/protocol.md`, `PR-208`; `docs/spec/signed-intent.md`, section 25; `P4.6s2`).
--
-- Forward-only and additive (`D-4`): two tenant-owned tables, one index, one sweep, and a check that allows one reason more.
-- A server that knows nothing of them goes on as before.

-- ---------------------------------------------------------------------------------------------------------
-- 1. What was taken back (`MT-176`, item 1)
-- ---------------------------------------------------------------------------------------------------------

CREATE TABLE app.signature_withdrawals (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    -- A statement for one run on one device, or the signature of a rule on every device. The two identifiers point at
    -- nothing: whoever signed can know a job or a rule that this server does not.
    device_id uuid,
    statement_id uuid,
    rule_id uuid,
    -- When that was signed, and until when it is of use to take it back.
    withdrawn_signed_at timestamptz NOT NULL,
    ends_at timestamptz NOT NULL,
    -- The envelope of `PR-23`, as text, with the key that signed it and when.
    statement text NOT NULL,
    key_id text NOT NULL,
    signed_at timestamptz NOT NULL,
    stored_at timestamptz NOT NULL,
    stored_by uuid NOT NULL REFERENCES app.operators (id),
    CONSTRAINT signature_withdrawals_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT signature_withdrawals_run_key UNIQUE (tenant_id, device_id, statement_id),
    CONSTRAINT signature_withdrawals_rule_key UNIQUE (tenant_id, rule_id),
    CONSTRAINT signature_withdrawals_device_fkey
        FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT signature_withdrawals_what CHECK (
        (device_id IS NULL) = (statement_id IS NULL) AND (statement_id IS NULL) <> (rule_id IS NULL)
    ),
    CONSTRAINT signature_withdrawals_ranges CHECK (
        ends_at > withdrawn_signed_at AND octet_length(statement) <= 8192 AND key_id ~ '^[0-9a-f]{16}$'
    )
);

ALTER TABLE app.signature_withdrawals ENABLE ROW LEVEL SECURITY;

CREATE INDEX signature_withdrawals_stored ON app.signature_withdrawals (tenant_id, stored_at, id);
CREATE INDEX signature_withdrawals_ends ON app.signature_withdrawals (ends_at);

-- ---------------------------------------------------------------------------------------------------------
-- 2. What each device said about it (`MT-176`, item 2)
-- ---------------------------------------------------------------------------------------------------------

CREATE TABLE app.signature_withdrawal_devices (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    withdrawal_id uuid NOT NULL,
    device_id uuid NOT NULL,
    answered_at timestamptz NOT NULL,
    -- The mark (`SI-5`) that the device had reported when it accepted. Another one says that it may have forgotten.
    mark_ms bigint,
    -- Or why it did not.
    reason text,
    detail text,
    CONSTRAINT signature_withdrawal_devices_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT signature_withdrawal_devices_one UNIQUE (tenant_id, withdrawal_id, device_id),
    CONSTRAINT signature_withdrawal_devices_withdrawal_fkey
        FOREIGN KEY (tenant_id, withdrawal_id) REFERENCES app.signature_withdrawals (tenant_id, id),
    CONSTRAINT signature_withdrawal_devices_device_fkey
        FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT signature_withdrawal_devices_answer CHECK (
        (mark_ms IS NULL) <> (reason IS NULL)
        AND mark_ms BETWEEN 0 AND 9007199254740991
        AND reason ~ '^[a-z_]{1,32}$'
        AND detail ~ '^[a-z_]{1,32}$'
        AND (detail IS NULL OR reason IS NOT NULL)
    )
);

ALTER TABLE app.signature_withdrawal_devices ENABLE ROW LEVEL SECURITY;

-- ---------------------------------------------------------------------------------------------------------
-- 3. The jobs that still have a statement (`MT-177`, item 4; `MT-178`), and the reason of a stop
-- ---------------------------------------------------------------------------------------------------------

-- A statement is erased when its job ends, so there are few.
CREATE INDEX jobs_statement ON app.jobs (tenant_id, created_at, id) WHERE statement IS NOT NULL;

ALTER TABLE app.rules
    DROP CONSTRAINT rules_stop,
    ADD CONSTRAINT rules_stop CHECK (
        (stop_reason IS NULL) = (stopped_at IS NULL) AND NOT (enabled AND stop_reason IS NOT NULL)
        AND (stop_reason IS NULL OR stop_reason IN (
            'author_disabled', 'author_not_permitted', 'version_not_approved', 'script_archived', 'loop_cutoff',
            'time_zone_unknown', 'parameters_refused', 'refused_by_server',
            'not_signed', 'signature_ended', 'signature_refused', 'signature_withdrawn'
        ))
    );

-- ---------------------------------------------------------------------------------------------------------
-- 4. The sweep and row-level security (`MT-29`, `MT-31`, `MT-35`, `MT-36`, `MT-93`, `MT-176`, item 4)
-- ---------------------------------------------------------------------------------------------------------

CREATE FUNCTION app.x_drop_signature_withdrawals(p_limit integer)
    RETURNS integer
    LANGUAGE plpgsql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
DECLARE
    due uuid[];
BEGIN
    SELECT coalesce(array_agg(found.id), '{}') INTO due
    FROM (
        SELECT w.id
        FROM app.signature_withdrawals AS w
        JOIN app.tenants AS t ON t.id = w.tenant_id
        LEFT JOIN app.devices AS d ON d.tenant_id = w.tenant_id AND d.id = w.device_id
        WHERE w.ends_at <= now() - interval '1 day' OR d.revoked_at IS NOT NULL OR d.agent_removed_at IS NOT NULL
              OR t.archived_at IS NOT NULL
        ORDER BY w.id ASC
        LIMIT least(greatest(coalesce(p_limit, 0), 0), 500)
        FOR UPDATE OF w SKIP LOCKED
    ) AS found;
    DELETE FROM app.signature_withdrawal_devices AS s WHERE s.withdrawal_id = ANY (due);
    DELETE FROM app.signature_withdrawals AS w WHERE w.id = ANY (due);
    RETURN cardinality(due);
END
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
    owned text;
BEGIN
    FOREACH owned IN ARRAY ARRAY['signature_withdrawals', 'signature_withdrawal_devices'] LOOP
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON app.%I FOR ALL TO %I '
            'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
            owned, web
        );
    END LOOP;
    REVOKE ALL ON FUNCTION app.x_drop_signature_withdrawals(integer) FROM PUBLIC;
    EXECUTE format('GRANT EXECUTE ON FUNCTION app.x_drop_signature_withdrawals(integer) TO %I', web);
END
$do$;
