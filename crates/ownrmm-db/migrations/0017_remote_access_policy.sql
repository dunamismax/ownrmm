-- Migration 17: tenant remote-access allowlist, RustDesk relay identity settings, and per-device
-- remote-access observation storage (`P2.6` Session 1; docs/spec/multi-tenancy.md, MT-8, MT-9,
-- MT-12, MT-13, MT-16, MT-29, MT-31, MT-143 to MT-145; docs/spec/protocol.md, PR-187 to PR-190;
-- docs/spec/alerting.md, AL-43, AL-44).
--
-- Forward-only expand-and-contract:
-- - Adds four nullable/defaulted columns on `app.tenant_settings` so live releases continue unaffected.
-- - Creates tenant-owned `app.device_remote_access_observations` with composite `NO ACTION` FK to
--   `app.devices (tenant_id, id)` and RLS `tenant_isolation` for `<db>_web`.
-- - Adds zero `SECURITY DEFINER` (`x_*`) functions.

ALTER TABLE app.tenant_settings
    ADD COLUMN remote_access_allowed_products text[] NOT NULL DEFAULT '{}',
    ADD COLUMN rustdesk_relay_host text,
    ADD COLUMN rustdesk_relay_port integer,
    ADD COLUMN rustdesk_relay_public_key text,
    ADD CONSTRAINT tenant_settings_remote_access_allowed_products CHECK (
        array_ndims(remote_access_allowed_products) IS NULL
        OR (
            array_ndims(remote_access_allowed_products) = 1
            AND cardinality(remote_access_allowed_products) <= 64
            AND array_position(remote_access_allowed_products, NULL) IS NULL
        )
    ),
    ADD CONSTRAINT tenant_settings_rustdesk_relay_host CHECK (
        rustdesk_relay_host IS NULL
        OR (octet_length(rustdesk_relay_host) BETWEEN 1 AND 253 AND rustdesk_relay_host ~ '^[a-z0-9.:-]+$')
    ),
    ADD CONSTRAINT tenant_settings_rustdesk_relay_port CHECK (
        rustdesk_relay_port IS NULL OR rustdesk_relay_port BETWEEN 1 AND 65535
    ),
    ADD CONSTRAINT tenant_settings_rustdesk_relay_public_key CHECK (
        rustdesk_relay_public_key IS NULL
        OR (
            octet_length(rustdesk_relay_public_key) BETWEEN 1 AND 128
            AND rustdesk_relay_public_key ~ '^[A-Za-z0-9+/=_-]+$'
        )
    ),
    ADD CONSTRAINT tenant_settings_rustdesk_relay_tuple CHECK (
        (rustdesk_relay_host IS NULL AND rustdesk_relay_port IS NULL AND rustdesk_relay_public_key IS NULL)
        OR (rustdesk_relay_host IS NOT NULL AND rustdesk_relay_port IS NOT NULL AND rustdesk_relay_public_key IS NOT NULL)
    );

-- Latest committed `remote_access.report` observation per `(tenant_id, device_id)` (MT-143.2).
-- Updated in place on newer non-duplicate reports; kept intact on device revocation and tenant archive
-- so historical inspection remains readable (matching `device_inventory_current`, MT-109).
CREATE TABLE app.device_remote_access_observations (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    report_id uuid NOT NULL,
    sequence bigint NOT NULL,
    processes_status text NOT NULL,
    running_processes text[] NOT NULL DEFAULT '{}',
    rustdesk_status text NOT NULL,
    rustdesk_server_host text,
    rustdesk_server_port integer,
    rustdesk_relay_host text,
    rustdesk_public_key text,
    rustdesk_config_source text,
    rustdesk_client_id text,
    rustdesk_service_version text,
    collected_at timestamptz NOT NULL,
    time_source text NOT NULL,
    received_at timestamptz NOT NULL,
    CONSTRAINT device_remote_access_observations_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT device_remote_access_observations_tenant_device_key UNIQUE (tenant_id, device_id),
    CONSTRAINT device_remote_access_observations_device_fkey FOREIGN KEY (tenant_id, device_id)
        REFERENCES app.devices (tenant_id, id),
    CONSTRAINT device_remote_access_observations_sequence_range CHECK (sequence BETWEEN 1 AND 9007199254740991),
    CONSTRAINT device_remote_access_observations_processes_status CHECK (
        processes_status IN ('ok', 'partial', 'not_applicable', 'access_denied', 'unavailable')
    ),
    CONSTRAINT device_remote_access_observations_running_processes CHECK (
        array_ndims(running_processes) IS NULL
        OR (
            array_ndims(running_processes) = 1
            AND cardinality(running_processes) <= 512
            AND array_position(running_processes, NULL) IS NULL
        )
    ),
    CONSTRAINT device_remote_access_observations_processes_empty CHECK (
        processes_status NOT IN ('not_applicable', 'access_denied', 'unavailable')
        OR cardinality(running_processes) = 0
    ),
    CONSTRAINT device_remote_access_observations_rustdesk_status CHECK (
        rustdesk_status IN (
            'not_installed',
            'configured',
            'unconfigured',
            'ambiguous',
            'unreadable',
            'parse_error',
            'unavailable'
        )
    ),
    CONSTRAINT device_remote_access_observations_rustdesk_server_host CHECK (
        rustdesk_server_host IS NULL
        OR (octet_length(rustdesk_server_host) BETWEEN 1 AND 253 AND rustdesk_server_host ~ '^[a-z0-9.:-]+$')
    ),
    CONSTRAINT device_remote_access_observations_rustdesk_server_port CHECK (
        rustdesk_server_port IS NULL OR rustdesk_server_port BETWEEN 1 AND 65535
    ),
    CONSTRAINT device_remote_access_observations_rustdesk_relay_host CHECK (
        rustdesk_relay_host IS NULL
        OR (octet_length(rustdesk_relay_host) BETWEEN 1 AND 253 AND rustdesk_relay_host ~ '^[a-z0-9.:-]+$')
    ),
    CONSTRAINT device_remote_access_observations_rustdesk_public_key CHECK (
        rustdesk_public_key IS NULL
        OR (
            octet_length(rustdesk_public_key) BETWEEN 1 AND 128
            AND rustdesk_public_key ~ '^[A-Za-z0-9+/=_-]+$'
        )
    ),
    CONSTRAINT device_remote_access_observations_rustdesk_config_source CHECK (
        rustdesk_config_source IS NULL
        OR rustdesk_config_source IN (
            'local_service',
            'system_profile',
            'user_profile',
            'multiple_consistent',
            'unknown'
        )
    ),
    CONSTRAINT device_remote_access_observations_rustdesk_client_id CHECK (
        rustdesk_client_id IS NULL OR rustdesk_client_id ~ '^[0-9]{6,16}$'
    ),
    CONSTRAINT device_remote_access_observations_rustdesk_service_version CHECK (
        rustdesk_service_version IS NULL OR octet_length(rustdesk_service_version) BETWEEN 1 AND 64
    ),
    CONSTRAINT device_remote_access_observations_rustdesk_configured_required CHECK (
        (rustdesk_status = 'configured') = (
            rustdesk_server_host IS NOT NULL
            AND rustdesk_server_port IS NOT NULL
            AND rustdesk_public_key IS NOT NULL
        )
    ),
    CONSTRAINT device_remote_access_observations_rustdesk_nonconfigured_null CHECK (
        rustdesk_status = 'configured'
        OR (
            rustdesk_server_host IS NULL
            AND rustdesk_server_port IS NULL
            AND rustdesk_relay_host IS NULL
            AND rustdesk_public_key IS NULL
        )
    ),
    CONSTRAINT device_remote_access_observations_rustdesk_config_source_null CHECK (
        rustdesk_status NOT IN ('not_installed', 'unavailable')
        OR rustdesk_config_source IS NULL
    ),
    CONSTRAINT device_remote_access_observations_rustdesk_not_installed_extra CHECK (
        rustdesk_status <> 'not_installed'
        OR (rustdesk_client_id IS NULL AND rustdesk_service_version IS NULL)
    ),
    CONSTRAINT device_remote_access_observations_time_source CHECK (
        time_source IN ('server_estimate', 'device_wall_clock')
    )
);

-- Enable tenant isolation RLS for `<db>_web` (MT-18, MT-29, MT-31).
ALTER TABLE app.device_remote_access_observations ENABLE ROW LEVEL SECURITY;

DO $$
DECLARE
    web_role text := current_database() || '_web';
BEGIN
    EXECUTE format(
        'CREATE POLICY tenant_isolation ON app.device_remote_access_observations FOR ALL TO %I
             USING (tenant_id = app.current_tenant())
             WITH CHECK (tenant_id = app.current_tenant())',
        web_role
    );
END $$;
