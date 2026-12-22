-- Migration 20: what the server keeps of a device's `patch.report` (`docs/spec/multi-tenancy.md`, `MT-158`;
-- `docs/spec/protocol.md`, `PR-191` to `PR-193`; `docs/spec/patching.md`, `WU-21`, `WU-25`, `WU-35`; `P3.1b`).
--
-- Forward-only and additive (`D-4`): two tenant-owned tables and nothing else. A server that knows nothing of them
-- goes on as before.

-- The latest report of each device, without its outcomes. `snapshot_received_at` is the first time the server
-- received the snapshot in it (`WU-25`), which a report that repeats the snapshot does not move.
CREATE TABLE app.device_patch_reports (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    report_id uuid NOT NULL,
    sequence bigint NOT NULL,
    collected_at timestamptz NOT NULL,
    time_source text NOT NULL,
    received_at timestamptz NOT NULL,
    snapshot_received_at timestamptz,
    report jsonb NOT NULL,
    CONSTRAINT device_patch_reports_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT device_patch_reports_tenant_device_key UNIQUE (tenant_id, device_id),
    CONSTRAINT device_patch_reports_device_fkey FOREIGN KEY (tenant_id, device_id)
        REFERENCES app.devices (tenant_id, id),
    CONSTRAINT device_patch_reports_sequence_range CHECK (sequence BETWEEN 1 AND 9007199254740991),
    CONSTRAINT device_patch_reports_time_source CHECK (time_source IN ('server_estimate', 'device_wall_clock')),
    CONSTRAINT device_patch_reports_form CHECK (jsonb_typeof(report) = 'object' AND NOT report ? 'outcomes'),
    CONSTRAINT device_patch_reports_snapshot_receipt CHECK ((report ? 'snapshot') = (snapshot_received_at IS NOT NULL))
);

-- What became of each download and install that a device reported, once for each `outcome_id`. An agent forgets a
-- final outcome when the server confirms it, so this is its only copy.
CREATE TABLE app.device_patch_outcomes (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    outcome_id uuid NOT NULL,
    operation text NOT NULL,
    update_id uuid NOT NULL,
    revision integer NOT NULL,
    state text NOT NULL,
    started_at timestamptz NOT NULL,
    started_source text NOT NULL,
    changed_at timestamptz NOT NULL,
    changed_source text NOT NULL,
    licence_accepted boolean NOT NULL,
    hresult bigint,
    first_received_at timestamptz NOT NULL,
    last_received_at timestamptz NOT NULL,
    CONSTRAINT device_patch_outcomes_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT device_patch_outcomes_tenant_device_outcome_key UNIQUE (tenant_id, device_id, outcome_id),
    CONSTRAINT device_patch_outcomes_device_fkey FOREIGN KEY (tenant_id, device_id)
        REFERENCES app.devices (tenant_id, id),
    CONSTRAINT device_patch_outcomes_operation CHECK (operation IN ('download', 'install', 'observed')),
    CONSTRAINT device_patch_outcomes_revision_range CHECK (revision >= 0),
    CONSTRAINT device_patch_outcomes_state CHECK (
        state IN (
            'not_started',
            'downloaded',
            'failed',
            'unknown',
            'installed_unverified',
            'restart_pending',
            'verified',
            'not_installed',
            'superseded',
            'unresolved'
        )
    ),
    CONSTRAINT device_patch_outcomes_sources CHECK (
        started_source IN ('server_estimate', 'device_wall_clock')
        AND changed_source IN ('server_estimate', 'device_wall_clock')
    ),
    CONSTRAINT device_patch_outcomes_hresult_range CHECK (hresult BETWEEN 0 AND 4294967295),
    CONSTRAINT device_patch_outcomes_receipts CHECK (first_received_at <= last_received_at)
);
-- Finds the outcomes of one device that were received first, for the bound of `MT-158`, item 5.
CREATE INDEX device_patch_outcomes_tenant_device_received
    ON app.device_patch_outcomes (tenant_id, device_id, first_received_at, outcome_id);

ALTER TABLE app.device_patch_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.device_patch_outcomes ENABLE ROW LEVEL SECURITY;

DO $do$
DECLARE
    web text := current_database() || '_web';
    name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['device_patch_reports', 'device_patch_outcomes'] LOOP
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON app.%I FOR ALL TO %I '
            'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
            name, web
        );
    END LOOP;
END
$do$;
