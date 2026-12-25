-- Migration 27: what became of a device's last update (`docs/spec/multi-tenancy.md`, `MT-179`; `docs/spec/protocol.md`,
-- `PR-212`; `docs/spec/self-update.md`, `UP-27`, `UP-30`; `P4.5s`).
--
-- Forward-only and additive (`D-4`): one tenant-owned table and nothing else. A server that knows nothing of it goes on
-- as before.

-- The last outcome that a device reported, and the highest version that it rolled back from. Both are the device's own
-- word. A version is its three numbers, which compare in the order of `PR-17`. `barred_version` only rises: the statement
-- that writes it sees to that.
CREATE TABLE app.device_updates (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    state text,
    version integer[],
    reason text,
    reported_at timestamptz,
    barred_version integer[],
    CONSTRAINT device_updates_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT device_updates_tenant_device_key UNIQUE (tenant_id, device_id),
    CONSTRAINT device_updates_device_fkey FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT device_updates_state CHECK (state IN ('installed', 'failed', 'rolled_back')),
    CONSTRAINT device_updates_outcome CHECK (
        num_nonnulls(state, version, reported_at) IN (0, 3)
        AND (reason IS NULL OR state IS NOT NULL)
        AND (state IS NOT NULL OR barred_version IS NOT NULL)
    ),
    CONSTRAINT device_updates_reason CHECK (reason ~ '^[a-z0-9_]{1,64}$'),
    CONSTRAINT device_updates_version CHECK (
        version IS NULL
        OR (
            array_ndims(version) = 1 AND cardinality(version) = 3 AND array_position(version, NULL) IS NULL
            AND 0 <= ALL (version) AND 65535 >= ALL (version)
        )
    ),
    CONSTRAINT device_updates_barred_version CHECK (
        barred_version IS NULL
        OR (
            array_ndims(barred_version) = 1 AND cardinality(barred_version) = 3
            AND array_position(barred_version, NULL) IS NULL
            AND 0 <= ALL (barred_version) AND 65535 >= ALL (barred_version)
        )
    )
);

ALTER TABLE app.device_updates ENABLE ROW LEVEL SECURITY;

DO $do$
BEGIN
    EXECUTE format(
        'CREATE POLICY tenant_isolation ON app.device_updates FOR ALL TO %I '
        'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
        current_database() || '_web'
    );
END
$do$;
