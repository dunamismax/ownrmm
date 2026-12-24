-- Migration 25: the trust changes that wait for their PCs (`docs/spec/multi-tenancy.md`, `MT-9`, `MT-173` to `MT-175`;
-- `docs/spec/protocol.md`, `PR-207`; `docs/spec/signed-intent.md`, section 23; `P4.6b2`).
--
-- Forward-only and additive (`D-4`): one tenant-owned table and one sweep. A server that knows nothing of them goes on
-- as before.

-- The last trust change that was stored for each device. The root holder signed it, and the server only carries it.
CREATE TABLE app.device_trust_changes (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    kind text NOT NULL,
    serial bigint NOT NULL,
    signed_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    -- The root public key that signed it, and the one the PC trusts afterwards.
    root_key bytea NOT NULL,
    new_root_key bytea,
    -- The lowest serial of a list by the new key that the PC would accept.
    new_list_serial bigint,
    -- The envelope of `PR-23`, as text. It is erased as soon as it can do no more here.
    statement text,
    stored_at timestamptz NOT NULL,
    stored_by uuid NOT NULL REFERENCES app.operators (id),
    -- When it was first sent to the PC.
    sent_at timestamptz,
    -- When the PC refused it for good, and when the PC said that it had carried it out.
    refused_at timestamptz,
    done_at timestamptz,
    -- What the PC said last when it did not take it, for good or not.
    reason text,
    detail text,
    CONSTRAINT device_trust_changes_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT device_trust_changes_tenant_device_key UNIQUE (tenant_id, device_id),
    CONSTRAINT device_trust_changes_device_fkey
        FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT device_trust_changes_kind CHECK (
        kind IN ('leave', 'replace_root') AND num_nonnulls(new_root_key, new_list_serial) = CASE WHEN kind = 'replace_root' THEN 2 ELSE 0 END
    ),
    CONSTRAINT device_trust_changes_ranges CHECK (
        serial BETWEEN 1 AND 9007199254740991
        AND new_list_serial BETWEEN 1 AND 9007199254740991
        AND expires_at > signed_at
        AND octet_length(root_key) = 32
        AND octet_length(new_root_key) = 32
        AND octet_length(statement) <= 8192
        AND reason ~ '^[a-z_]{1,32}$'
        AND detail ~ '^[a-z_]{1,32}$'
        AND (detail IS NULL OR reason IS NOT NULL)
    ),
    CONSTRAINT device_trust_changes_end CHECK (
        num_nonnulls(refused_at, done_at) <= 1
        AND (statement IS NULL OR num_nonnulls(refused_at, done_at) = 0)
        AND (refused_at IS NULL OR reason IS NOT NULL)
    )
);

ALTER TABLE app.device_trust_changes ENABLE ROW LEVEL SECURITY;

-- Those that wait, for the sweep. There are few.
CREATE INDEX device_trust_changes_statement ON app.device_trust_changes (expires_at) WHERE statement IS NOT NULL;

-- `MT-173`, item 1: a statement that can do no more is not kept, a `leave` least of all.
CREATE FUNCTION app.x_erase_trust_changes(p_limit integer)
    RETURNS integer
    LANGUAGE plpgsql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
DECLARE
    erased integer;
BEGIN
    WITH due AS MATERIALIZED (
        SELECT c.id
        FROM app.device_trust_changes AS c
        JOIN app.devices AS d ON d.tenant_id = c.tenant_id AND d.id = c.device_id
        JOIN app.tenants AS t ON t.id = c.tenant_id
        WHERE c.statement IS NOT NULL
          AND (c.expires_at <= now() OR d.revoked_at IS NOT NULL OR d.agent_removed_at IS NOT NULL
               OR t.archived_at IS NOT NULL)
        ORDER BY c.id ASC
        LIMIT least(greatest(coalesce(p_limit, 0), 0), 500)
        FOR NO KEY UPDATE OF c SKIP LOCKED
    )
    UPDATE app.device_trust_changes AS c
    SET statement = NULL
    FROM due
    WHERE c.id = due.id;
    GET DIAGNOSTICS erased = ROW_COUNT;
    RETURN erased;
END
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    EXECUTE format(
        'CREATE POLICY tenant_isolation ON app.device_trust_changes FOR ALL TO %I '
        'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
        web
    );
    REVOKE ALL ON FUNCTION app.x_erase_trust_changes(integer) FROM PUBLIC;
    EXECUTE format('GRANT EXECUTE ON FUNCTION app.x_erase_trust_changes(integer) TO %I', web);
END
$do$;
