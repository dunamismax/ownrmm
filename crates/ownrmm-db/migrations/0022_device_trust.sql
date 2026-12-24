-- Migration 22: what a device says about signed-script mode (`docs/spec/multi-tenancy.md`, `MT-165`;
-- `docs/spec/protocol.md`, `PR-202`; `docs/spec/signed-intent.md`, `SI-38`; `P4.6b1`).
--
-- Forward-only and additive (`D-4`): one tenant-owned table and nothing else. A server that knows nothing of it goes on
-- as before.

-- The last `trust.report` of each device. Everything in it is the device's own word. `anchor_tenant_id` may name any
-- tenant, or none there is, so it references nothing. The numbers of a device's clock are kept as it gave them: no date
-- holds all of them.
CREATE TABLE app.device_trust (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    state text NOT NULL,
    anchor_tenant_id uuid,
    root_key bytea,
    list_serial bigint,
    list_expires_ms bigint,
    mark_ms bigint,
    enforces text[],
    change_serial bigint,
    reported_at timestamptz NOT NULL,
    CONSTRAINT device_trust_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT device_trust_tenant_device_key UNIQUE (tenant_id, device_id),
    CONSTRAINT device_trust_device_fkey FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT device_trust_state CHECK (state IN ('none', 'unreadable', 'anchor')),
    CONSTRAINT device_trust_anchor CHECK (
        num_nonnulls(anchor_tenant_id, root_key, mark_ms, enforces) = CASE WHEN state = 'anchor' THEN 4 ELSE 0 END
        AND num_nonnulls(list_serial, list_expires_ms) IN (0, 2)
        AND (list_serial IS NULL OR state = 'anchor')
    ),
    CONSTRAINT device_trust_change CHECK ((change_serial IS NULL) = (state = 'unreadable')),
    CONSTRAINT device_trust_ranges CHECK (
        octet_length(root_key) = 32
        AND list_serial BETWEEN 1 AND 9007199254740991
        AND list_expires_ms BETWEEN 0 AND 9007199254740991
        AND mark_ms BETWEEN 0 AND 9007199254740991
        AND change_serial BETWEEN 0 AND 9007199254740991
        AND cardinality(enforces) <= 8
    )
);

ALTER TABLE app.device_trust ENABLE ROW LEVEL SECURITY;

DO $do$
BEGIN
    EXECUTE format(
        'CREATE POLICY tenant_isolation ON app.device_trust FOR ALL TO %I '
        'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
        current_database() || '_web'
    );
END
$do$;
