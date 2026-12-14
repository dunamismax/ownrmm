-- Endpoint inventory storage: current section snapshots, immutable bounded change history, and the
-- tenant-owned installed software search index (`P1.6b`; docs/spec/multi-tenancy.md, MT-9, MT-12, MT-13,
-- MT-16, MT-20, MT-29, MT-31, MT-107 to MT-110; docs/spec/inventory.md, IN-1 to IN-15).
--
-- Every table is tenant-owned, carries `UNIQUE (tenant_id, id)` and composite foreign keys
-- `(tenant_id, device_id) REFERENCES app.devices (tenant_id, id)` with `NO ACTION`, enables row-level
-- security with the `tenant_isolation` policy for `<db>_web`, and adds no `SECURITY DEFINER` function.

-- Latest committed snapshot per `(tenant_id, device_id, section)`. Updated in place on newer generations;
-- kept intact on device revocation and tenant archive so offline/historical reads keep serving the last
-- observation (MT-7, MT-107 to MT-109).
CREATE TABLE app.device_inventory_current (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    section text NOT NULL,
    generation bigint NOT NULL,
    section_sha256 bytea NOT NULL,
    payload jsonb NOT NULL,
    collected_at timestamptz NOT NULL,
    time_source text NOT NULL,
    received_at timestamptz NOT NULL,
    CONSTRAINT device_inventory_current_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT device_inventory_current_tenant_device_section_key UNIQUE (tenant_id, device_id, section),
    CONSTRAINT device_inventory_current_device_fkey FOREIGN KEY (tenant_id, device_id)
        REFERENCES app.devices (tenant_id, id),
    CONSTRAINT device_inventory_current_section CHECK (
        section IN ('hardware', 'os', 'network', 'software', 'services', 'accounts', 'readiness')
    ),
    CONSTRAINT device_inventory_current_generation_range CHECK (generation BETWEEN 1 AND 9007199254740991),
    CONSTRAINT device_inventory_current_sha256_length CHECK (octet_length(section_sha256) = 32),
    CONSTRAINT device_inventory_current_payload_form CHECK (jsonb_typeof(payload) = 'object'),
    CONSTRAINT device_inventory_current_time_source CHECK (time_source IN ('server_estimate', 'device_wall_clock'))
);

-- Immutable per-row inventory change history with bounded per-(device, section) retention (Q-12, Q-97,
-- MT-108, MT-109). `UPDATE` is revoked from `<db>_web`; oldest rows beyond `inventory_history_per_section`
-- are pruned inside the committing transaction when a new revision is inserted.
CREATE TABLE app.device_inventory_history (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    section text NOT NULL,
    generation bigint NOT NULL,
    section_sha256 bytea NOT NULL,
    payload jsonb NOT NULL,
    collected_at timestamptz NOT NULL,
    time_source text NOT NULL,
    received_at timestamptz NOT NULL,
    CONSTRAINT device_inventory_history_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT device_inventory_history_tenant_device_section_gen_key UNIQUE (tenant_id, device_id, section, generation),
    CONSTRAINT device_inventory_history_device_fkey FOREIGN KEY (tenant_id, device_id)
        REFERENCES app.devices (tenant_id, id),
    CONSTRAINT device_inventory_history_section CHECK (
        section IN ('hardware', 'os', 'network', 'software', 'services', 'accounts', 'readiness')
    ),
    CONSTRAINT device_inventory_history_generation_range CHECK (generation BETWEEN 1 AND 9007199254740991),
    CONSTRAINT device_inventory_history_sha256_length CHECK (octet_length(section_sha256) = 32),
    CONSTRAINT device_inventory_history_payload_form CHECK (jsonb_typeof(payload) = 'object'),
    CONSTRAINT device_inventory_history_time_source CHECK (time_source IN ('server_estimate', 'device_wall_clock'))
);
-- Serves `GET .../inventory/{section}/history` ordered `(generation DESC, id DESC)` with no sort (MT-107).
CREATE INDEX device_inventory_history_tenant_device_section_gen_desc
    ON app.device_inventory_history (tenant_id, device_id, section, generation DESC, id DESC);

-- Tenant-owned installed software search index, replaced atomically whenever a device's `software` section
-- hash changes (MT-107, MT-108, IN-1).
CREATE TABLE app.device_installed_software (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    name text NOT NULL,
    name_lower text NOT NULL,
    version text NOT NULL,
    version_lower text NOT NULL,
    publisher text,
    install_date_ms bigint,
    scope text NOT NULL,
    arch text NOT NULL,
    source text NOT NULL,
    account_name text,
    account_sid text,
    CONSTRAINT device_installed_software_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT device_installed_software_device_fkey FOREIGN KEY (tenant_id, device_id)
        REFERENCES app.devices (tenant_id, id),
    CONSTRAINT device_installed_software_name_length CHECK (octet_length(name) BETWEEN 1 AND 256),
    CONSTRAINT device_installed_software_name_lower CHECK (name_lower = lower(name)),
    CONSTRAINT device_installed_software_version_length CHECK (octet_length(version) <= 128),
    CONSTRAINT device_installed_software_version_lower CHECK (version_lower = lower(version)),
    CONSTRAINT device_installed_software_publisher_length CHECK (publisher IS NULL OR octet_length(publisher) <= 256),
    CONSTRAINT device_installed_software_install_date_range CHECK (
        install_date_ms IS NULL OR install_date_ms BETWEEN 0 AND 9007199254740991
    ),
    CONSTRAINT device_installed_software_scope CHECK (scope IN ('machine', 'unknown', 'user')),
    CONSTRAINT device_installed_software_arch CHECK (arch IN ('aarch64', 'neutral', 'unknown', 'x86', 'x86_64')),
    CONSTRAINT device_installed_software_source CHECK (
        source IN ('msi', 'msix', 'other', 'registry_uninstall', 'winget')
    ),
    CONSTRAINT device_installed_software_account_scope CHECK (
        scope = 'user' OR (account_name IS NULL AND account_sid IS NULL)
    ),
    CONSTRAINT device_installed_software_account_name_length CHECK (
        account_name IS NULL OR octet_length(account_name) <= 128
    ),
    CONSTRAINT device_installed_software_account_sid_length CHECK (
        account_sid IS NULL OR octet_length(account_sid) <= 128
    )
);
-- Serves `GET /api/v1/tenants/{tenant_id}/inventory/software` ordering, keyset cursor `Index Cond` seeks,
-- and index-only scans on `name_lower` and `version_lower` with no sort (MT-107, MT-108).
CREATE INDEX device_installed_software_tenant_order
    ON app.device_installed_software (tenant_id, name_lower, version_lower, device_id, id);
-- Serves atomic per-device replacement on `software` section commit (MT-108).
CREATE INDEX device_installed_software_tenant_device
    ON app.device_installed_software (tenant_id, device_id);

-- Row-level security and narrower web-role privileges (MT-20, MT-29, MT-31, MT-108).
DO $do$
DECLARE
    web name := current_database() || '_web';
    relation name;
BEGIN
    FOREACH relation IN ARRAY ARRAY[
        'device_inventory_current',
        'device_inventory_history',
        'device_installed_software'
    ]::name[]
    LOOP
        EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', relation);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON app.%I FOR ALL TO %I '
            'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
            relation, web
        );
    END LOOP;

    -- MT-20, MT-108: history rows are immutable once recorded; oldest rows are pruned via DELETE.
    EXECUTE format('REVOKE UPDATE ON app.device_inventory_history FROM %I', web);
END
$do$;
