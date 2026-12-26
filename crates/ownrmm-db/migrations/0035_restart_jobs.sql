-- A job that restarts a machine because an operator asked for it (`docs/spec/multi-tenancy.md`, `MT-260`;
-- `docs/spec/protocol.md`, `PR-300` to `PR-302`; `docs/spec/patching.md`, `WU-93`, `WU-172`; `P3.2d3`).
--
-- Forward-only, and additive. No row there is becomes such a job. A server that knows nothing of this goes on as before until
-- the first one is made.

ALTER TABLE app.jobs
    -- What somebody who is signed in and away does to it (`WU-77`).
    ADD COLUMN away_sessions text,
    -- What the device says came of it: the member of `PR-302`.
    ADD COLUMN restart_result jsonb,
    DROP CONSTRAINT jobs_kind,
    ADD CONSTRAINT jobs_kind CHECK (kind IN ('script', 'install_updates', 'restart')),
    -- Only a restart has these two, and it has nothing of the other kinds.
    ADD CONSTRAINT jobs_only_a_restart_has_people CHECK (
        kind = 'restart' OR num_nonnulls(away_sessions, restart_result) = 0
    ),
    ADD CONSTRAINT jobs_restart_has_nothing_else CHECK (
        kind <> 'restart'
        OR (
            away_sessions IN ('wait', 'after_notice')
            AND away_sessions IS NOT NULL
            AND request_id IS NOT NULL
            AND num_nonnulls(
                interpreter, body, body_sha256, timeout_s, stdin, secret_env_sealed, secret_key_version, statement,
                statement_salt_sealed, tenant_script_version_id, global_script_version_id, rule_id, updates, update_results
            ) = 0
            AND args = '[]'::jsonb
            AND env = '{}'::jsonb
            AND cardinality(secret_env) = 0
            AND output_cap_bytes = 0
            AND expires_at <= created_at + interval '24 hours'
        )
    ),
    ADD CONSTRAINT jobs_restart_result_form CHECK (
        restart_result IS NULL
        OR (jsonb_typeof(restart_result) = 'object' AND restart_result ? 'result' AND pg_column_size(restart_result) <= 2048)
    );

-- Whether the last `hello` announced the feature (`PR-300`). Null until then, like `agent_installs`.
ALTER TABLE app.devices ADD COLUMN agent_restarts boolean;
