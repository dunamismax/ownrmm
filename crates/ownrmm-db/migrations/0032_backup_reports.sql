-- Migration 32: the last `backup.report` of each device (`docs/spec/multi-tenancy.md`, `MT-220`;
-- `docs/spec/protocol.md`, `PR-260` to `PR-262`; `docs/spec/backup-monitoring.md`; `P4.2a`).
--
-- Forward-only and additive (`D-4`): one tenant-owned table and nothing else. A server that knows nothing of it goes on
-- as before.

CREATE TABLE app.device_backup_reports (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    report_id uuid NOT NULL,
    sequence bigint NOT NULL,
    collected_at timestamptz NOT NULL,
    time_source text NOT NULL,
    received_at timestamptz NOT NULL,
    report jsonb NOT NULL,
    CONSTRAINT device_backup_reports_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT device_backup_reports_tenant_device_key UNIQUE (tenant_id, device_id),
    CONSTRAINT device_backup_reports_device_fkey FOREIGN KEY (tenant_id, device_id)
        REFERENCES app.devices (tenant_id, id),
    CONSTRAINT device_backup_reports_sequence_range CHECK (sequence BETWEEN 1 AND 9007199254740991),
    CONSTRAINT device_backup_reports_time_source CHECK (time_source IN ('server_estimate', 'device_wall_clock')),
    -- `coalesce`, because a check whose answer is null lets the row in.
    CONSTRAINT device_backup_reports_form CHECK (
        coalesce(jsonb_typeof(report) = 'object' AND jsonb_typeof(report -> 'installations') = 'array', false)
    )
);

ALTER TABLE app.device_backup_reports ENABLE ROW LEVEL SECURITY;

DO $do$
BEGIN
    EXECUTE format(
        'CREATE POLICY tenant_isolation ON app.device_backup_reports FOR ALL TO %I '
        'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
        current_database() || '_web'
    );
END
$do$;
