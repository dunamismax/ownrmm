-- Migration 31: a job that installs Windows updates by name (`docs/spec/multi-tenancy.md`, `MT-195`, `MT-196`;
-- `docs/spec/protocol.md`, `PR-230` to `PR-232`; `docs/spec/patching.md`, `WU-92`; `P3.2b5`).
--
-- Forward-only. Every row there is becomes a job of the kind `script` and keeps everything it has. What only a script has
-- may be null from now on, and a constraint says that it is not for a script. A server that knows nothing of this goes on
-- as before until the first job of the other kind is made.

ALTER TABLE app.jobs
    ADD COLUMN kind text NOT NULL DEFAULT 'script',
    -- The names, in the order of `PR-230`: `[{"update_id": ..., "revision": ...}, ...]`.
    ADD COLUMN updates jsonb,
    -- What the device says became of each: the rows of `PR-232`.
    ADD COLUMN update_results jsonb,
    ALTER COLUMN interpreter DROP NOT NULL,
    ALTER COLUMN body DROP NOT NULL,
    ALTER COLUMN body_sha256 DROP NOT NULL,
    ALTER COLUMN timeout_s DROP NOT NULL,
    ADD CONSTRAINT jobs_kind CHECK (kind IN ('script', 'install_updates')),
    ADD CONSTRAINT jobs_script_has_a_script CHECK (
        kind <> 'script'
        OR (num_nulls(interpreter, body, body_sha256, timeout_s) = 0 AND num_nonnulls(updates, update_results) = 0)
    ),
    ADD CONSTRAINT jobs_install_has_names CHECK (
        kind <> 'install_updates'
        OR (
            updates IS NOT NULL
            AND request_id IS NOT NULL
            AND num_nonnulls(
                interpreter, body, body_sha256, timeout_s, stdin, secret_env_sealed, secret_key_version, statement,
                statement_salt_sealed, tenant_script_version_id, global_script_version_id, rule_id
            ) = 0
            AND args = '[]'::jsonb
            AND env = '{}'::jsonb
            AND cardinality(secret_env) = 0
            AND output_cap_bytes = 0
            AND expires_at <= created_at + interval '24 hours'
        )
    ),
    ADD CONSTRAINT jobs_updates_form CHECK (
        updates IS NULL OR CASE WHEN jsonb_typeof(updates) = 'array' THEN jsonb_array_length(updates) BETWEEN 1 AND 64 ELSE false END
    ),
    ADD CONSTRAINT jobs_update_results_form CHECK (
        update_results IS NULL
        OR CASE WHEN jsonb_typeof(update_results) = 'array' THEN jsonb_array_length(update_results) = jsonb_array_length(updates) ELSE false END
    );

-- Whether the last `hello` announced the feature (`PR-230`). Null until then, like `agent_updates`.
ALTER TABLE app.devices ADD COLUMN agent_installs boolean;
