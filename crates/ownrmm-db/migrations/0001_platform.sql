-- Migration 1: the tenant setting, and the tables that belong to no tenant.
--
-- Built from docs/spec/multi-tenancy.md (MT-10, MT-19 to MT-21, MT-30, MT-45, MT-47). docs/schema.md explains
-- every table and index.
--
-- Every migration runs as the owner role, reached with SET ROLE by `ownrmm_db::migrate`, so the owner's default
-- privileges give the web role SELECT, INSERT, UPDATE and DELETE on each table created here (MT-19). A migration
-- narrows that grant wherever a rule needs less (MT-20). The web role's name is built from the database's name
-- and never written down (MT-18).
--
-- Never edit this file once it has been applied anywhere: add a new migration (AGENTS.md, section 8).

-- The migration tool's own bookkeeping table is no business of the running server (MT-19).
DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    EXECUTE format('REVOKE ALL ON app._sqlx_migrations FROM %I', web);
END
$do$;

-- The tenant a statement works in (MT-24, MT-30). STABLE and never IMMUTABLE: an immutable result would be fixed
-- into a prepared statement's plan, and the next request on that connection would run as the previous tenant.
-- The nullif matters: after a transaction that set the value ends, the setting reads as '' and not as null.
CREATE FUNCTION app.current_tenant() RETURNS uuid
    LANGUAGE sql
    STABLE
    PARALLEL SAFE
    RETURN nullif(pg_catalog.current_setting('app.tenant_id', true), '')::uuid;

-- Operators belong to the platform, not to a tenant (MT-5).
CREATE TABLE app.operators (
    id uuid PRIMARY KEY,
    email text NOT NULL,
    display_name text NOT NULL,
    is_super_admin boolean NOT NULL DEFAULT false,
    disabled_at timestamptz,
    created_at timestamptz NOT NULL,
    CONSTRAINT operators_email_key UNIQUE (email),
    CONSTRAINT operators_email_form CHECK (email = lower(email) AND octet_length(email) BETWEEN 3 AND 254),
    CONSTRAINT operators_display_name_length CHECK (octet_length(display_name) BETWEEN 1 AND 128)
);

CREATE TABLE app.operator_passkeys (
    id uuid PRIMARY KEY,
    operator_id uuid NOT NULL REFERENCES app.operators (id),
    credential_id bytea NOT NULL,
    public_key bytea NOT NULL,
    sign_count bigint NOT NULL DEFAULT 0,
    label text NOT NULL,
    created_at timestamptz NOT NULL,
    last_used_at timestamptz,
    CONSTRAINT operator_passkeys_credential_key UNIQUE (credential_id),
    CONSTRAINT operator_passkeys_credential_length CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    CONSTRAINT operator_passkeys_public_key_length CHECK (octet_length(public_key) BETWEEN 1 AND 1024),
    CONSTRAINT operator_passkeys_sign_count_range CHECK (sign_count >= 0),
    CONSTRAINT operator_passkeys_label_length CHECK (octet_length(label) BETWEEN 1 AND 128)
);
CREATE INDEX operator_passkeys_operator ON app.operator_passkeys (operator_id);

-- A password is only ever compared, so only its Argon2id hash is stored (AGENTS.md, section 11).
CREATE TABLE app.operator_passwords (
    operator_id uuid PRIMARY KEY REFERENCES app.operators (id),
    password_hash text NOT NULL,
    changed_at timestamptz NOT NULL,
    CONSTRAINT operator_passwords_hash_form CHECK (
        password_hash LIKE '$argon2id$%' AND octet_length(password_hash) BETWEEN 32 AND 512
    )
);

-- A TOTP seed must be read back, so it is stored sealed: the bytes an authenticated cipher wrote, under a key
-- that is not in the database. `seed_key_version` says which key. P1.2 chooses the cipher.
CREATE TABLE app.operator_totp (
    operator_id uuid PRIMARY KEY REFERENCES app.operators (id),
    seed_sealed bytea NOT NULL,
    seed_key_version integer NOT NULL,
    confirmed_at timestamptz,
    last_step bigint,
    created_at timestamptz NOT NULL,
    CONSTRAINT operator_totp_sealed_length CHECK (octet_length(seed_sealed) BETWEEN 28 AND 512),
    CONSTRAINT operator_totp_key_version_range CHECK (seed_key_version >= 1)
);

-- A session token is only ever compared, so only its SHA-256 is stored.
CREATE TABLE app.sessions (
    id uuid PRIMARY KEY,
    operator_id uuid NOT NULL REFERENCES app.operators (id),
    token_sha256 bytea NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    last_seen_at timestamptz,
    step_up_at timestamptz,
    revoked_at timestamptz,
    CONSTRAINT sessions_token_key UNIQUE (token_sha256),
    CONSTRAINT sessions_token_length CHECK (octet_length(token_sha256) = 32),
    CONSTRAINT sessions_expiry_after_creation CHECK (expires_at > created_at)
);
CREATE INDEX sessions_operator ON app.sessions (operator_id);
CREATE INDEX sessions_expiry ON app.sessions (expires_at);

-- The global script library (MT-10). A version never changes once written; an edit makes a new one (MT-70).
CREATE TABLE app.global_scripts (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    description text NOT NULL DEFAULT '',
    created_by uuid NOT NULL REFERENCES app.operators (id),
    created_at timestamptz NOT NULL,
    archived_at timestamptz,
    CONSTRAINT global_scripts_name_key UNIQUE (name),
    CONSTRAINT global_scripts_name_length CHECK (octet_length(name) BETWEEN 1 AND 128),
    CONSTRAINT global_scripts_description_length CHECK (octet_length(description) <= 2048)
);

CREATE TABLE app.global_script_versions (
    id uuid PRIMARY KEY,
    script_id uuid NOT NULL REFERENCES app.global_scripts (id),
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
    CONSTRAINT global_script_versions_version_key UNIQUE (script_id, version),
    CONSTRAINT global_script_versions_version_range CHECK (version >= 1),
    CONSTRAINT global_script_versions_interpreter CHECK (
        interpreter IN ('powershell', 'cmd', 'bash', 'sh', 'zsh', 'python3', 'osascript')
    ),
    CONSTRAINT global_script_versions_body_length CHECK (octet_length(body) <= 262144),
    CONSTRAINT global_script_versions_sha256_length CHECK (octet_length(body_sha256) = 32),
    CONSTRAINT global_script_versions_parameters_form CHECK (jsonb_typeof(parameters) = 'array'),
    CONSTRAINT global_script_versions_os_families CHECK (os_families <@ ARRAY['windows', 'macos', 'linux']),
    CONSTRAINT global_script_versions_timeout_range CHECK (timeout_s BETWEEN 1 AND 86400),
    CONSTRAINT global_script_versions_output_cap_range CHECK (output_cap_bytes BETWEEN 0 AND 262144),
    CONSTRAINT global_script_versions_approval CHECK (
        approved_for_technicians = (approved_by IS NOT NULL) AND approved_for_technicians = (approved_at IS NOT NULL)
    )
);

-- The global policy: one document for each family, at the cascade's `global` level (MT-50, MT-51).
CREATE TABLE app.global_policies (
    id uuid PRIMARY KEY,
    family text NOT NULL,
    version bigint NOT NULL,
    document jsonb NOT NULL,
    updated_by uuid NOT NULL REFERENCES app.operators (id),
    updated_at timestamptz NOT NULL,
    CONSTRAINT global_policies_family_key UNIQUE (family),
    CONSTRAINT global_policies_family_form CHECK (family ~ '^[a-z][a-z0-9_]{0,31}$'),
    CONSTRAINT global_policies_version_range CHECK (version >= 1),
    CONSTRAINT global_policies_document_form CHECK (jsonb_typeof(document) = 'object')
);

CREATE TABLE app.server_settings (
    key text PRIMARY KEY,
    value jsonb NOT NULL,
    updated_by uuid REFERENCES app.operators (id),
    updated_at timestamptz NOT NULL,
    CONSTRAINT server_settings_key_form CHECK (key ~ '^[a-z][a-z0-9_.]{0,63}$')
);

-- One row of counters. `presence_epoch` is taken anew each time the server starts (MT-40); the two policy
-- versions are what a compiled policy is compared with (MT-86).
CREATE TABLE app.platform_state (
    singleton boolean PRIMARY KEY DEFAULT true,
    presence_epoch bigint NOT NULL DEFAULT 0,
    global_policy_version bigint NOT NULL DEFAULT 0,
    builtin_policy_version bigint NOT NULL DEFAULT 0,
    CONSTRAINT platform_state_one_row CHECK (singleton),
    CONSTRAINT platform_state_ranges CHECK (
        presence_epoch >= 0 AND global_policy_version >= 0 AND builtin_policy_version >= 0
    )
);
INSERT INTO app.platform_state DEFAULT VALUES;

-- The platform's audit chain (MT-45). Its columns are the members of an entry (MT-91), the two hashes, and an
-- `id` that is the first 16 bytes of the entry's hash, so that it is checked with the rest.
CREATE TABLE app.platform_audit_events (
    id uuid PRIMARY KEY,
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
    CONSTRAINT platform_audit_events_seq_key UNIQUE (seq),
    CONSTRAINT platform_audit_events_prev_hash_key UNIQUE (prev_hash),
    CONSTRAINT platform_audit_events_format CHECK (v = 1),
    CONSTRAINT platform_audit_events_seq_range CHECK (seq BETWEEN 1 AND 9007199254740991),
    CONSTRAINT platform_audit_events_time_range CHECK (time_ms BETWEEN 0 AND 9007199254740991),
    CONSTRAINT platform_audit_events_actor CHECK (
        actor_kind IN ('operator', 'device', 'rule', 'system') AND (actor_kind = 'system') = (actor_id IS NULL)
    ),
    CONSTRAINT platform_audit_events_action_form CHECK (action ~ '^[a-z0-9._-]{1,64}$'),
    CONSTRAINT platform_audit_events_target CHECK (
        (target_kind IS NULL AND target_id IS NULL) OR target_kind ~ '^[a-z0-9._-]{1,32}$'
    ),
    CONSTRAINT platform_audit_events_detail_form CHECK (json_typeof(detail) = 'object'),
    CONSTRAINT platform_audit_events_hash_lengths CHECK (
        octet_length(prev_hash) = 32 AND octet_length(entry_hash) = 32
    ),
    CONSTRAINT platform_audit_events_id_from_hash CHECK (
        id = encode(substring(entry_hash FROM 1 FOR 16), 'hex')::uuid
    )
);

-- The head of the platform chain: the row a writer locks to append without colliding (MT-47).
CREATE TABLE app.platform_audit_chain_head (
    singleton boolean PRIMARY KEY DEFAULT true,
    seq bigint NOT NULL DEFAULT 0,
    head_hash bytea NOT NULL DEFAULT '\x0000000000000000000000000000000000000000000000000000000000000000',
    CONSTRAINT platform_audit_chain_head_one_row CHECK (singleton),
    CONSTRAINT platform_audit_chain_head_seq_range CHECK (seq >= 0),
    CONSTRAINT platform_audit_chain_head_hash_length CHECK (octet_length(head_hash) = 32)
);
INSERT INTO app.platform_audit_chain_head DEFAULT VALUES;

-- One row for each session, view and hour in which a super_admin read across tenants: what makes MT-45's
-- "once for each session, view and hour" a constraint and not a habit.
CREATE TABLE app.sa_view_uses (
    session_id uuid NOT NULL REFERENCES app.sessions (id),
    view text NOT NULL,
    hour timestamptz NOT NULL,
    PRIMARY KEY (session_id, view, hour),
    CONSTRAINT sa_view_uses_view_form CHECK (view ~ '^[a-z][a-z0-9_]{0,31}$'),
    CONSTRAINT sa_view_uses_whole_hour CHECK (hour = date_trunc('hour', hour, 'UTC'))
);

DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    EXECUTE format('GRANT EXECUTE ON FUNCTION app.current_tenant() TO %I', web);
    -- The audit log only grows (MT-20, MT-45).
    EXECUTE format('REVOKE UPDATE, DELETE ON app.platform_audit_events FROM %I', web);
    -- A one-row table keeps its one row.
    EXECUTE format('REVOKE INSERT, DELETE ON app.platform_state FROM %I', web);
    EXECUTE format('REVOKE INSERT, DELETE ON app.platform_audit_chain_head FROM %I', web);
    -- A script version and a record of a cross-tenant read are never rewritten.
    EXECUTE format('REVOKE DELETE ON app.global_script_versions FROM %I', web);
    EXECUTE format('REVOKE UPDATE, DELETE ON app.sa_view_uses FROM %I', web);
END
$do$;
