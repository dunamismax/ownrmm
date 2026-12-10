-- Migration 2: the tables a tenant owns.
--
-- Built from docs/spec/multi-tenancy.md, sections 2, 3, 6 and 8. Every table here has `tenant_id uuid NOT NULL`
-- (`tenants` itself excepted, whose `id` plays that part), a server-made `id` as its primary key, and
-- `UNIQUE (tenant_id, id)`; every reference from one of them to another is a composite key that includes the
-- tenant, so the database itself refuses to link one tenant's row to another's (MT-8, MT-12, MT-13). No foreign
-- key cascades or sets null (MT-16). The block at the end turns row-level security on for each (MT-29, MT-31).
--
-- docs/schema.md explains every table and index. Never edit this file once it has been applied anywhere.

CREATE TABLE app.tenants (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    created_at timestamptz NOT NULL,
    archived_at timestamptz,
    CONSTRAINT tenants_name_length CHECK (octet_length(name) BETWEEN 1 AND 128)
);

-- One row for each tenant: `id` is the tenant's own.
CREATE TABLE app.tenant_settings (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    signed_script_mode boolean NOT NULL DEFAULT false,
    technician_terminals boolean NOT NULL DEFAULT false,
    output_retention_days integer NOT NULL DEFAULT 90,
    updated_at timestamptz NOT NULL,
    CONSTRAINT tenant_settings_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT tenant_settings_one_row CHECK (id = tenant_id),
    CONSTRAINT tenant_settings_retention_range CHECK (output_retention_days BETWEEN 1 AND 3650)
);

CREATE TABLE app.sites (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    name text NOT NULL,
    created_at timestamptz NOT NULL,
    CONSTRAINT sites_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT sites_tenant_name_key UNIQUE (tenant_id, name),
    CONSTRAINT sites_name_length CHECK (octet_length(name) BETWEEN 1 AND 128)
);

-- A tag's priority orders it in the policy cascade and is unique among its tenant's tags (MT-4, MT-52).
CREATE TABLE app.tags (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    name text NOT NULL,
    priority integer NOT NULL,
    created_at timestamptz NOT NULL,
    CONSTRAINT tags_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT tags_tenant_name_key UNIQUE (tenant_id, name),
    CONSTRAINT tags_tenant_priority_key UNIQUE (tenant_id, priority),
    CONSTRAINT tags_name_length CHECK (octet_length(name) BETWEEN 1 AND 64)
);

-- An operator's role in one tenant: at most one (MT-5). The operator is a platform row (MT-14).
CREATE TABLE app.operator_tenant_roles (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    operator_id uuid NOT NULL REFERENCES app.operators (id),
    role text NOT NULL,
    granted_by uuid NOT NULL REFERENCES app.operators (id),
    granted_at timestamptz NOT NULL,
    CONSTRAINT operator_tenant_roles_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT operator_tenant_roles_tenant_operator_key UNIQUE (tenant_id, operator_id),
    CONSTRAINT operator_tenant_roles_role CHECK (role IN ('tenant_admin', 'technician', 'auditor'))
);
CREATE INDEX operator_tenant_roles_operator ON app.operator_tenant_roles (operator_id);

-- An enrollment token is only ever compared, so only its SHA-256 is stored. The hash is unique across the whole
-- instance (MT-17). `last_refusal_audit_at` bounds the audit entries a refused token can cause (PR-125).
CREATE TABLE app.enrollment_tokens (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    site_id uuid NOT NULL,
    token_sha256 bytea NOT NULL,
    max_uses integer NOT NULL,
    uses integer NOT NULL DEFAULT 0,
    created_by uuid NOT NULL REFERENCES app.operators (id),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    last_refusal_audit_at timestamptz,
    CONSTRAINT enrollment_tokens_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT enrollment_tokens_token_key UNIQUE (token_sha256),
    CONSTRAINT enrollment_tokens_site_fkey FOREIGN KEY (tenant_id, site_id) REFERENCES app.sites (tenant_id, id),
    CONSTRAINT enrollment_tokens_token_length CHECK (octet_length(token_sha256) = 32),
    CONSTRAINT enrollment_tokens_uses_range CHECK (max_uses >= 1 AND uses BETWEEN 0 AND max_uses),
    CONSTRAINT enrollment_tokens_expiry_after_creation CHECK (expires_at > created_at)
);
CREATE INDEX enrollment_tokens_tenant_site ON app.enrollment_tokens (tenant_id, site_id);

-- A device belongs to one tenant and one of its sites, and is in one ring (MT-2, MT-3). What an agent says of
-- itself (`hostname` and the rest) is text from an endpoint: stored, shown, and trusted for nothing (PR-66).
-- `connected` counts only while `presence_epoch` is the server's current one (MT-40).
CREATE TABLE app.devices (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    site_id uuid NOT NULL,
    ring text NOT NULL DEFAULT 'standard',
    enrollment_token_id uuid,
    enrolled_at timestamptz NOT NULL,
    revoked_at timestamptz,
    hostname text,
    os_family text,
    os_version text,
    arch text,
    agent_version text,
    capabilities jsonb NOT NULL DEFAULT '{}',
    journal_id uuid,
    reported_policy_sha256 bytea,
    last_seen_at timestamptz,
    connected boolean NOT NULL DEFAULT false,
    presence_epoch bigint NOT NULL DEFAULT 0,
    policy_lease_until timestamptz,
    CONSTRAINT devices_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT devices_site_fkey FOREIGN KEY (tenant_id, site_id) REFERENCES app.sites (tenant_id, id),
    CONSTRAINT devices_enrollment_token_fkey FOREIGN KEY (tenant_id, enrollment_token_id)
        REFERENCES app.enrollment_tokens (tenant_id, id),
    CONSTRAINT devices_ring CHECK (ring IN ('canary', 'standard', 'critical')),
    CONSTRAINT devices_os_family CHECK (os_family IN ('windows', 'macos', 'linux')),
    CONSTRAINT devices_text_lengths CHECK (
        octet_length(hostname) <= 255 AND octet_length(os_version) <= 128 AND octet_length(arch) <= 32
        AND octet_length(agent_version) <= 32
    ),
    CONSTRAINT devices_capabilities_form CHECK (jsonb_typeof(capabilities) = 'object'),
    CONSTRAINT devices_policy_sha256_length CHECK (octet_length(reported_policy_sha256) = 32)
);
CREATE INDEX devices_tenant_site ON app.devices (tenant_id, site_id);
CREATE INDEX devices_tenant_token ON app.devices (tenant_id, enrollment_token_id);
CREATE INDEX devices_tenant_hostname ON app.devices (tenant_id, hostname);

-- A device's Ed25519 public key: the 32 bytes `ownrmm_proto::sign::PublicKey` accepts. One key for a device,
-- and one device for a key across the whole instance, revoked or not (MT-17, PR-36).
CREATE TABLE app.device_keys (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    public_key bytea NOT NULL,
    created_at timestamptz NOT NULL,
    CONSTRAINT device_keys_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT device_keys_tenant_device_key UNIQUE (tenant_id, device_id),
    CONSTRAINT device_keys_public_key_key UNIQUE (public_key),
    CONSTRAINT device_keys_device_fkey FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT device_keys_public_key_length CHECK (octet_length(public_key) = 32)
);

CREATE TABLE app.device_tags (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    tag_id uuid NOT NULL,
    CONSTRAINT device_tags_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT device_tags_tenant_device_tag_key UNIQUE (tenant_id, device_id, tag_id),
    CONSTRAINT device_tags_device_fkey FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT device_tags_tag_fkey FOREIGN KEY (tenant_id, tag_id) REFERENCES app.tags (tenant_id, id)
);
CREATE INDEX device_tags_tenant_tag ON app.device_tags (tenant_id, tag_id);

-- A tenant's own script library, shaped as the global one is (migration 1).
CREATE TABLE app.tenant_scripts (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    name text NOT NULL,
    description text NOT NULL DEFAULT '',
    created_by uuid NOT NULL REFERENCES app.operators (id),
    created_at timestamptz NOT NULL,
    archived_at timestamptz,
    CONSTRAINT tenant_scripts_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT tenant_scripts_tenant_name_key UNIQUE (tenant_id, name),
    CONSTRAINT tenant_scripts_name_length CHECK (octet_length(name) BETWEEN 1 AND 128),
    CONSTRAINT tenant_scripts_description_length CHECK (octet_length(description) <= 2048)
);

CREATE TABLE app.tenant_script_versions (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    script_id uuid NOT NULL,
    version integer NOT NULL,
    interpreter text NOT NULL,
    body text NOT NULL,
    body_sha256 bytea NOT NULL,
    parameters jsonb NOT NULL DEFAULT '[]',
    os_families text[] NOT NULL DEFAULT '{}',
    timeout_s integer NOT NULL,
    output_cap_bytes integer NOT NULL,
    approved_for_technicians boolean NOT NULL DEFAULT false,
    approved_by uuid REFERENCES app.operators (id),
    approved_at timestamptz,
    created_by uuid NOT NULL REFERENCES app.operators (id),
    created_at timestamptz NOT NULL,
    CONSTRAINT tenant_script_versions_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT tenant_script_versions_version_key UNIQUE (tenant_id, script_id, version),
    CONSTRAINT tenant_script_versions_script_fkey FOREIGN KEY (tenant_id, script_id)
        REFERENCES app.tenant_scripts (tenant_id, id),
    CONSTRAINT tenant_script_versions_version_range CHECK (version >= 1),
    CONSTRAINT tenant_script_versions_interpreter CHECK (
        interpreter IN ('powershell', 'cmd', 'bash', 'sh', 'zsh', 'python3', 'osascript')
    ),
    CONSTRAINT tenant_script_versions_body_length CHECK (octet_length(body) <= 262144),
    CONSTRAINT tenant_script_versions_sha256_length CHECK (octet_length(body_sha256) = 32),
    CONSTRAINT tenant_script_versions_parameters_form CHECK (jsonb_typeof(parameters) = 'array'),
    CONSTRAINT tenant_script_versions_os_families CHECK (os_families <@ ARRAY['windows', 'macos', 'linux']),
    CONSTRAINT tenant_script_versions_timeout_range CHECK (timeout_s BETWEEN 1 AND 86400),
    CONSTRAINT tenant_script_versions_output_cap_range CHECK (output_cap_bytes BETWEEN 0 AND 262144),
    CONSTRAINT tenant_script_versions_approval CHECK (
        approved_for_technicians = (approved_by IS NOT NULL) AND approved_for_technicians = (approved_at IS NOT NULL)
    )
);

-- A job: one script run on one device, at most once (docs/spec/protocol.md, section 10). It is also the queue:
-- a device's queued jobs are claimed FOR UPDATE SKIP LOCKED (MT-42).
--
-- The script it runs is a tenant's library version, a global one, or neither for an ad-hoc script: one nullable
-- column for each, never both (MT-15). The job keeps its own copy of what it runs, so a later edit of the
-- library changes nothing that already ran. Every job has an author (AGENTS.md, section 8): the operator, and
-- for a schedule or a trigger the rule as well (`rule_id`; its table arrives with P2.7).
--
-- `env` holds no secret value. The values of the names in `secret_env` are in `secret_env_sealed`, sealed under
-- a key that is not in the database, and that column is set to null when PR-144 says the value is erased.
CREATE TABLE app.jobs (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    tenant_script_version_id uuid,
    global_script_version_id uuid REFERENCES app.global_script_versions (id),
    author_operator_id uuid NOT NULL REFERENCES app.operators (id),
    rule_id uuid,
    state text NOT NULL DEFAULT 'queued',
    interpreter text NOT NULL,
    body text NOT NULL,
    body_sha256 bytea NOT NULL,
    args jsonb NOT NULL DEFAULT '[]',
    env jsonb NOT NULL DEFAULT '{}',
    stdin bytea,
    secret_env text[] NOT NULL DEFAULT '{}',
    secret_env_sealed bytea,
    secret_key_version integer,
    timeout_s integer NOT NULL,
    output_cap_bytes integer NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    sent_at timestamptz,
    acknowledged_at timestamptz,
    started_at timestamptz,
    finished_at timestamptz,
    exit_code bigint,
    refusal_reason text,
    output_bytes bigint,
    output_kept_bytes bigint NOT NULL DEFAULT 0,
    output_sha256 bytea,
    agent_output_sha256 bytea,
    output_mismatch boolean NOT NULL DEFAULT false,
    lease_until timestamptz,
    CONSTRAINT jobs_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT jobs_device_fkey FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT jobs_tenant_script_version_fkey FOREIGN KEY (tenant_id, tenant_script_version_id)
        REFERENCES app.tenant_script_versions (tenant_id, id),
    CONSTRAINT jobs_one_script_source CHECK (num_nonnulls(tenant_script_version_id, global_script_version_id) <= 1),
    CONSTRAINT jobs_state CHECK (
        state IN (
            'queued', 'sent', 'acknowledged', 'running',
            'finished', 'timed_out', 'cancelled', 'failed_to_start', 'interrupted', 'expired',
            'refused', 'lost', 'revoked'
        )
    ),
    CONSTRAINT jobs_interpreter CHECK (
        interpreter IN ('powershell', 'cmd', 'bash', 'sh', 'zsh', 'python3', 'osascript')
    ),
    CONSTRAINT jobs_body_length CHECK (octet_length(body) <= 262144),
    CONSTRAINT jobs_hash_lengths CHECK (
        octet_length(body_sha256) = 32 AND octet_length(output_sha256) = 32
        AND octet_length(agent_output_sha256) = 32
    ),
    CONSTRAINT jobs_args_form CHECK (jsonb_typeof(args) = 'array'),
    CONSTRAINT jobs_env_form CHECK (jsonb_typeof(env) = 'object'),
    CONSTRAINT jobs_stdin_length CHECK (octet_length(stdin) <= 65536),
    CONSTRAINT jobs_secret_env_count CHECK (cardinality(secret_env) <= 64),
    CONSTRAINT jobs_secret_sealed CHECK (
        (secret_env_sealed IS NULL) = (secret_key_version IS NULL) AND octet_length(secret_env_sealed) <= 524288
    ),
    CONSTRAINT jobs_timeout_range CHECK (timeout_s BETWEEN 1 AND 86400),
    CONSTRAINT jobs_output_cap_range CHECK (output_cap_bytes BETWEEN 0 AND 262144),
    CONSTRAINT jobs_output_counts CHECK (
        output_kept_bytes BETWEEN 0 AND output_cap_bytes AND (output_bytes IS NULL OR output_bytes >= output_kept_bytes)
    ),
    CONSTRAINT jobs_exit_code_range CHECK (exit_code BETWEEN -2147483648 AND 4294967295),
    CONSTRAINT jobs_refusal_reason_length CHECK (octet_length(refusal_reason) <= 64),
    CONSTRAINT jobs_expiry_after_creation CHECK (expires_at > created_at)
);
-- The queue: one device's queued jobs, oldest first.
CREATE INDEX jobs_queue ON app.jobs (tenant_id, device_id, created_at, id) WHERE state = 'queued';
-- One device's jobs, newest first, for its page.
CREATE INDEX jobs_tenant_device_created ON app.jobs (tenant_id, device_id, created_at DESC);
-- A tenant's jobs, newest first.
CREATE INDEX jobs_tenant_created ON app.jobs (tenant_id, created_at DESC);
-- The expiry sweep (MT-41) reads across tenants, so this index does not lead with the tenant.
CREATE INDEX jobs_unacknowledged_expiry ON app.jobs (expires_at) WHERE state IN ('queued', 'sent');
CREATE INDEX jobs_tenant_script_version ON app.jobs (tenant_id, tenant_script_version_id)
    WHERE tenant_script_version_id IS NOT NULL;

-- A job's kept output, in the pieces the agent sent: `offset_bytes` is the number of kept bytes before a piece
-- (PR-86, PR-87). Kept up to the cap, for the tenant's retention (Q-11).
CREATE TABLE app.job_output (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    job_id uuid NOT NULL,
    offset_bytes bigint NOT NULL,
    stream text NOT NULL,
    data bytea NOT NULL,
    received_at timestamptz NOT NULL,
    CONSTRAINT job_output_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT job_output_tenant_job_offset_key UNIQUE (tenant_id, job_id, offset_bytes),
    CONSTRAINT job_output_job_fkey FOREIGN KEY (tenant_id, job_id) REFERENCES app.jobs (tenant_id, id),
    CONSTRAINT job_output_offset_range CHECK (offset_bytes BETWEEN 0 AND 262144),
    CONSTRAINT job_output_stream CHECK (stream IN ('stdout', 'stderr')),
    CONSTRAINT job_output_data_length CHECK (octet_length(data) BETWEEN 1 AND 65536)
);

-- A policy: a named, versioned document that sets some settings of one family (MT-49).
CREATE TABLE app.policies (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    family text NOT NULL,
    name text NOT NULL,
    version bigint NOT NULL,
    document jsonb NOT NULL,
    updated_by uuid NOT NULL REFERENCES app.operators (id),
    updated_at timestamptz NOT NULL,
    CONSTRAINT policies_tenant_id_id_key UNIQUE (tenant_id, id),
    -- What an assignment references, so that an assignment's family is its policy's.
    CONSTRAINT policies_tenant_id_family_key UNIQUE (tenant_id, id, family),
    CONSTRAINT policies_tenant_family_name_key UNIQUE (tenant_id, family, name),
    CONSTRAINT policies_family_form CHECK (family ~ '^[a-z][a-z0-9_]{0,31}$'),
    CONSTRAINT policies_name_length CHECK (octet_length(name) BETWEEN 1 AND 128),
    CONSTRAINT policies_version_range CHECK (version >= 1),
    CONSTRAINT policies_document_form CHECK (jsonb_typeof(document) = 'object')
);

-- An assignment gives a policy one target at one level of the cascade (MT-50). A target has at most one
-- assignment for each family (MT-51): the five partial unique indexes below.
CREATE TABLE app.policy_assignments (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    policy_id uuid NOT NULL,
    family text NOT NULL,
    level text NOT NULL,
    site_id uuid,
    ring text,
    tag_id uuid,
    device_id uuid,
    assigned_by uuid NOT NULL REFERENCES app.operators (id),
    assigned_at timestamptz NOT NULL,
    CONSTRAINT policy_assignments_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT policy_assignments_policy_fkey FOREIGN KEY (tenant_id, policy_id, family)
        REFERENCES app.policies (tenant_id, id, family),
    CONSTRAINT policy_assignments_site_fkey FOREIGN KEY (tenant_id, site_id) REFERENCES app.sites (tenant_id, id),
    CONSTRAINT policy_assignments_tag_fkey FOREIGN KEY (tenant_id, tag_id) REFERENCES app.tags (tenant_id, id),
    CONSTRAINT policy_assignments_device_fkey FOREIGN KEY (tenant_id, device_id)
        REFERENCES app.devices (tenant_id, id),
    CONSTRAINT policy_assignments_ring CHECK (ring IN ('canary', 'standard', 'critical')),
    CONSTRAINT policy_assignments_target CHECK (
        CASE level
            WHEN 'tenant' THEN num_nonnulls(site_id, ring, tag_id, device_id) = 0
            WHEN 'site' THEN site_id IS NOT NULL AND num_nonnulls(ring, tag_id, device_id) = 0
            WHEN 'ring' THEN ring IS NOT NULL AND num_nonnulls(site_id, tag_id, device_id) = 0
            WHEN 'tag' THEN tag_id IS NOT NULL AND num_nonnulls(site_id, ring, device_id) = 0
            WHEN 'device' THEN device_id IS NOT NULL AND num_nonnulls(site_id, ring, tag_id) = 0
            ELSE false
        END
    )
);
CREATE UNIQUE INDEX policy_assignments_tenant_target ON app.policy_assignments (tenant_id, family)
    WHERE level = 'tenant';
CREATE UNIQUE INDEX policy_assignments_site_target ON app.policy_assignments (tenant_id, family, site_id)
    WHERE level = 'site';
CREATE UNIQUE INDEX policy_assignments_ring_target ON app.policy_assignments (tenant_id, family, ring)
    WHERE level = 'ring';
CREATE UNIQUE INDEX policy_assignments_tag_target ON app.policy_assignments (tenant_id, family, tag_id)
    WHERE level = 'tag';
CREATE UNIQUE INDEX policy_assignments_device_target ON app.policy_assignments (tenant_id, family, device_id)
    WHERE level = 'device';
CREATE INDEX policy_assignments_tenant_policy ON app.policy_assignments (tenant_id, policy_id);

-- The current effective policy of each device: the exact bytes that are sent, and their hash (MT-60 to MT-62).
-- The two versions say what it was compiled from, so a change at the `global` level is found (MT-86).
CREATE TABLE app.compiled_policies (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    version bigint NOT NULL,
    sha256 bytea NOT NULL,
    document bytea NOT NULL,
    global_policy_version bigint NOT NULL,
    builtin_policy_version bigint NOT NULL,
    compiled_at timestamptz NOT NULL,
    CONSTRAINT compiled_policies_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT compiled_policies_tenant_device_key UNIQUE (tenant_id, device_id),
    CONSTRAINT compiled_policies_device_fkey FOREIGN KEY (tenant_id, device_id)
        REFERENCES app.devices (tenant_id, id),
    CONSTRAINT compiled_policies_version_range CHECK (version >= 1),
    CONSTRAINT compiled_policies_sha256_length CHECK (octet_length(sha256) = 32),
    CONSTRAINT compiled_policies_document_length CHECK (octet_length(document) BETWEEN 2 AND 262144),
    CONSTRAINT compiled_policies_source_versions CHECK (global_policy_version >= 0 AND builtin_policy_version >= 0)
);

-- What a device last reported for one setting of one family: the compliance matrix reads this (P2.5).
CREATE TABLE app.compliance (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    family text NOT NULL,
    setting text NOT NULL,
    state text NOT NULL,
    reason text,
    reported_at timestamptz NOT NULL,
    CONSTRAINT compliance_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT compliance_tenant_device_setting_key UNIQUE (tenant_id, device_id, family, setting),
    CONSTRAINT compliance_device_fkey FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT compliance_family_form CHECK (family ~ '^[a-z][a-z0-9_]{0,31}$'),
    CONSTRAINT compliance_setting_form CHECK (setting ~ '^[a-z0-9][a-z0-9_.-]{0,95}$'),
    CONSTRAINT compliance_state CHECK (
        state IN ('compliant', 'drifted', 'repaired', 'not_applicable', 'managed_elsewhere', 'error')
    ),
    CONSTRAINT compliance_reason_length CHECK (octet_length(reason) <= 256)
);
CREATE INDEX compliance_tenant_family_state ON app.compliance (tenant_id, family, state);

-- What a device last reported for one update, and what an operator decided about it (P3.2).
CREATE TABLE app.patch_status (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    update_id text NOT NULL,
    title text NOT NULL DEFAULT '',
    category text,
    state text NOT NULL,
    reported_at timestamptz NOT NULL,
    CONSTRAINT patch_status_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT patch_status_tenant_device_update_key UNIQUE (tenant_id, device_id, update_id),
    CONSTRAINT patch_status_device_fkey FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT patch_status_text_lengths CHECK (
        octet_length(update_id) BETWEEN 1 AND 128 AND octet_length(title) <= 512 AND octet_length(category) <= 64
    ),
    CONSTRAINT patch_status_state CHECK (
        state IN ('missing', 'approved', 'declined', 'held', 'installing', 'installed', 'failed', 'not_applicable')
    )
);
CREATE INDEX patch_status_tenant_update ON app.patch_status (tenant_id, update_id);
CREATE INDEX patch_status_tenant_state ON app.patch_status (tenant_id, state);

-- Heartbeat figures: one row for each device and minute, kept 14 days (Q-12), in one partition for each UTC day.
-- A partitioned table's key must include the partition key, so this one's is (tenant_id, sampled_at, id) and
-- no other table references it (MT-84). Each partition is made, and given its own row-level security, by
-- app.x_roll_partitions() (migration 3).
CREATE TABLE app.metric_samples (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    sampled_at timestamptz NOT NULL,
    cpu_per_mille integer NOT NULL,
    memory_used_bytes bigint NOT NULL,
    memory_total_bytes bigint NOT NULL,
    disk_used_bytes bigint NOT NULL,
    disk_total_bytes bigint NOT NULL,
    CONSTRAINT metric_samples_pkey PRIMARY KEY (tenant_id, sampled_at, id),
    CONSTRAINT metric_samples_device_fkey FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT metric_samples_ranges CHECK (
        cpu_per_mille BETWEEN 0 AND 1000
        AND memory_used_bytes BETWEEN 0 AND memory_total_bytes
        AND disk_used_bytes BETWEEN 0 AND disk_total_bytes
    )
) PARTITION BY RANGE (sampled_at);
CREATE INDEX metric_samples_tenant_device_time ON app.metric_samples (tenant_id, device_id, sampled_at DESC);

-- Hourly rollups of the same figures, kept 13 months (Q-12), in one partition for each UTC month.
CREATE TABLE app.metric_rollups (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    hour timestamptz NOT NULL,
    samples integer NOT NULL,
    cpu_per_mille_avg integer NOT NULL,
    cpu_per_mille_max integer NOT NULL,
    memory_used_bytes_avg bigint NOT NULL,
    memory_used_bytes_max bigint NOT NULL,
    memory_total_bytes bigint NOT NULL,
    disk_used_bytes_max bigint NOT NULL,
    disk_total_bytes bigint NOT NULL,
    CONSTRAINT metric_rollups_pkey PRIMARY KEY (tenant_id, hour, id),
    CONSTRAINT metric_rollups_tenant_device_hour_key UNIQUE (tenant_id, device_id, hour),
    CONSTRAINT metric_rollups_device_fkey FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT metric_rollups_whole_hour CHECK (hour = date_trunc('hour', hour, 'UTC')),
    CONSTRAINT metric_rollups_ranges CHECK (
        samples BETWEEN 1 AND 3600
        AND cpu_per_mille_avg BETWEEN 0 AND 1000 AND cpu_per_mille_max BETWEEN 0 AND 1000
        AND memory_used_bytes_avg >= 0 AND memory_used_bytes_max >= 0 AND memory_total_bytes >= 0
        AND disk_used_bytes_max >= 0 AND disk_total_bytes >= 0
    )
) PARTITION BY RANGE (hour);

-- An alert: deduplicated by `dedup_key`, so one condition on one device is one open alert however often it is
-- seen (D-20). `notify_due_at` and `lease_until` are what the delivery sweep reads (MT-41).
CREATE TABLE app.alerts (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid,
    kind text NOT NULL,
    severity text NOT NULL,
    dedup_key text NOT NULL,
    state text NOT NULL DEFAULT 'open',
    title text NOT NULL,
    detail jsonb NOT NULL DEFAULT '{}',
    occurrences integer NOT NULL DEFAULT 1,
    opened_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    acknowledged_by uuid REFERENCES app.operators (id),
    acknowledged_at timestamptz,
    resolved_at timestamptz,
    notify_due_at timestamptz,
    lease_until timestamptz,
    CONSTRAINT alerts_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT alerts_device_fkey FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT alerts_kind_form CHECK (kind ~ '^[a-z][a-z0-9_.]{0,63}$'),
    CONSTRAINT alerts_severity CHECK (severity IN ('info', 'warning', 'high', 'critical')),
    CONSTRAINT alerts_state CHECK (state IN ('open', 'acknowledged', 'resolved')),
    CONSTRAINT alerts_text_lengths CHECK (
        octet_length(dedup_key) BETWEEN 1 AND 256 AND octet_length(title) BETWEEN 1 AND 256
    ),
    CONSTRAINT alerts_detail_form CHECK (jsonb_typeof(detail) = 'object'),
    CONSTRAINT alerts_occurrences_range CHECK (occurrences >= 1),
    CONSTRAINT alerts_acknowledgement CHECK ((acknowledged_by IS NULL) = (acknowledged_at IS NULL)),
    CONSTRAINT alerts_resolution CHECK ((state = 'resolved') = (resolved_at IS NOT NULL))
);
CREATE UNIQUE INDEX alerts_one_open_per_key ON app.alerts (tenant_id, dedup_key) WHERE state <> 'resolved';
CREATE INDEX alerts_tenant_state_opened ON app.alerts (tenant_id, state, opened_at DESC);
CREATE INDEX alerts_tenant_device ON app.alerts (tenant_id, device_id) WHERE device_id IS NOT NULL;
-- The delivery sweep reads across tenants.
CREATE INDEX alerts_notify_due ON app.alerts (notify_due_at) WHERE notify_due_at IS NOT NULL;

-- Where a tenant's alerts go (D-20). A channel's secret (an SMTP password, a webhook's signing secret) must be
-- read back, so it is stored sealed, never in `config`.
CREATE TABLE app.alert_routes (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    name text NOT NULL,
    channel text NOT NULL,
    min_severity text NOT NULL DEFAULT 'warning',
    enabled boolean NOT NULL DEFAULT true,
    config jsonb NOT NULL DEFAULT '{}',
    secret_sealed bytea,
    secret_key_version integer,
    updated_at timestamptz NOT NULL,
    CONSTRAINT alert_routes_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT alert_routes_tenant_name_key UNIQUE (tenant_id, name),
    CONSTRAINT alert_routes_name_length CHECK (octet_length(name) BETWEEN 1 AND 128),
    CONSTRAINT alert_routes_channel CHECK (channel IN ('smtp', 'webhook', 'discord', 'slack', 'ntfy', 'pushover')),
    CONSTRAINT alert_routes_min_severity CHECK (min_severity IN ('info', 'warning', 'high', 'critical')),
    CONSTRAINT alert_routes_config_form CHECK (jsonb_typeof(config) = 'object'),
    CONSTRAINT alert_routes_secret_sealed CHECK (
        (secret_sealed IS NULL) = (secret_key_version IS NULL) AND octet_length(secret_sealed) BETWEEN 28 AND 8192
    )
);

-- A tenant's audit chain (MT-45 to MT-47, MT-91). The columns are an entry's members, the two hashes, and an
-- `id` that is the first 16 bytes of the entry's hash. The two unique constraints on `seq` and `prev_hash` are
-- what make a fork impossible, whatever a writer does.
CREATE TABLE app.audit_events (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    v smallint NOT NULL DEFAULT 1,
    seq bigint NOT NULL,
    time_ms bigint NOT NULL,
    actor_kind text NOT NULL,
    actor_id uuid,
    action text NOT NULL,
    target_kind text,
    target_id uuid,
    detail json NOT NULL,
    prev_hash bytea NOT NULL,
    entry_hash bytea NOT NULL,
    CONSTRAINT audit_events_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT audit_events_tenant_seq_key UNIQUE (tenant_id, seq),
    CONSTRAINT audit_events_tenant_prev_hash_key UNIQUE (tenant_id, prev_hash),
    CONSTRAINT audit_events_format CHECK (v = 1),
    CONSTRAINT audit_events_seq_range CHECK (seq BETWEEN 1 AND 9007199254740991),
    CONSTRAINT audit_events_time_range CHECK (time_ms BETWEEN 0 AND 9007199254740991),
    CONSTRAINT audit_events_actor CHECK (
        actor_kind IN ('operator', 'device', 'rule', 'system') AND (actor_kind = 'system') = (actor_id IS NULL)
    ),
    CONSTRAINT audit_events_action_form CHECK (action ~ '^[a-z0-9._-]{1,64}$'),
    CONSTRAINT audit_events_target CHECK (
        (target_kind IS NULL AND target_id IS NULL) OR target_kind ~ '^[a-z0-9._-]{1,32}$'
    ),
    CONSTRAINT audit_events_detail_form CHECK (json_typeof(detail) = 'object'),
    CONSTRAINT audit_events_hash_lengths CHECK (octet_length(prev_hash) = 32 AND octet_length(entry_hash) = 32),
    CONSTRAINT audit_events_id_from_hash CHECK (id = encode(substring(entry_hash FROM 1 FOR 16), 'hex')::uuid)
);
CREATE INDEX audit_events_tenant_action_seq ON app.audit_events (tenant_id, action, seq DESC);
CREATE INDEX audit_events_tenant_target_seq ON app.audit_events (tenant_id, target_kind, target_id, seq DESC)
    WHERE target_id IS NOT NULL;

-- The head of each tenant's chain: one row for each tenant, whose `id` is the tenant's own, made in the
-- transaction that creates the tenant (MT-47).
CREATE TABLE app.audit_chain_heads (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    seq bigint NOT NULL DEFAULT 0,
    head_hash bytea NOT NULL DEFAULT '\x0000000000000000000000000000000000000000000000000000000000000000',
    CONSTRAINT audit_chain_heads_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT audit_chain_heads_one_row CHECK (id = tenant_id),
    CONSTRAINT audit_chain_heads_seq_range CHECK (seq >= 0),
    CONSTRAINT audit_chain_heads_hash_length CHECK (octet_length(head_hash) = 32)
);

-- Row-level security on every table above, with the one policy of MT-31, for the web role and every command.
-- With no tenant set the comparison is null: no row is seen and none can be written (MT-28).
DO $do$
DECLARE
    web name := current_database() || '_web';
    relation name;
BEGIN
    EXECUTE 'ALTER TABLE app.tenants ENABLE ROW LEVEL SECURITY';
    EXECUTE format(
        'CREATE POLICY tenant_isolation ON app.tenants FOR ALL TO %I '
        'USING (id = app.current_tenant()) WITH CHECK (id = app.current_tenant())',
        web
    );
    FOREACH relation IN ARRAY ARRAY[
        'tenant_settings', 'sites', 'tags', 'operator_tenant_roles', 'enrollment_tokens', 'devices', 'device_keys',
        'device_tags', 'tenant_scripts', 'tenant_script_versions', 'jobs', 'job_output', 'policies',
        'policy_assignments', 'compiled_policies', 'compliance', 'patch_status', 'metric_samples',
        'metric_rollups', 'alerts', 'alert_routes', 'audit_events', 'audit_chain_heads'
    ]::name[]
    LOOP
        EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', relation);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON app.%I FOR ALL TO %I '
            'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
            relation, web
        );
    END LOOP;

    -- Narrower than the default grant (MT-20): the audit log only grows; a tenant, its settings row and its
    -- chain head are never deleted through the server (MT-7); a script version and a piece of stored output are
    -- never rewritten.
    EXECUTE format('REVOKE UPDATE, DELETE ON app.audit_events FROM %I', web);
    EXECUTE format('REVOKE DELETE ON app.tenants FROM %I', web);
    EXECUTE format('REVOKE DELETE ON app.tenant_settings FROM %I', web);
    EXECUTE format('REVOKE DELETE ON app.audit_chain_heads FROM %I', web);
    EXECUTE format('REVOKE DELETE ON app.tenant_script_versions FROM %I', web);
    EXECUTE format('REVOKE UPDATE ON app.job_output FROM %I', web);
    EXECUTE format('REVOKE DELETE ON app.device_keys FROM %I', web);
END
$do$;
