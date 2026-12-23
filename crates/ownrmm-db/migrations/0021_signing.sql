-- Migration 21: a tenant's root key and key list, and the statement a job was signed with
-- (`docs/spec/multi-tenancy.md`, `MT-163`, `MT-164`; `docs/spec/signed-intent.md`, `SI-51`; `P4.6s`).
--
-- Forward-only and additive (`D-4`): six columns that are null for every row there is, their checks, and one trigger
-- that does nothing to a job without a statement. A server that knows nothing of them goes on as before.

-- Every value is public. The list is kept as the root key signed it: the envelope of `PR-23`, as text.
ALTER TABLE app.tenant_settings
    ADD COLUMN signing_root_key bytea,
    ADD COLUMN signing_key_list text,
    ADD COLUMN signing_list_serial bigint,
    ADD COLUMN signing_list_expires_at timestamptz,
    ADD CONSTRAINT tenant_settings_signing_whole CHECK (
        num_nonnulls(signing_root_key, signing_key_list, signing_list_serial, signing_list_expires_at) IN (0, 4)
    ),
    ADD CONSTRAINT tenant_settings_signing_form CHECK (
        octet_length(signing_root_key) = 32
        AND octet_length(signing_key_list) <= 262144
        AND signing_list_serial >= 1
    );

-- `statement` is the envelope of `PR-23`, as text. `statement_salt_sealed` is sealed under `secret_key_version`, as the
-- secrets beside it are, and is a secret as they are (`SI-18`).
ALTER TABLE app.jobs
    ADD COLUMN statement text,
    ADD COLUMN statement_salt_sealed bytea,
    ADD CONSTRAINT jobs_statement_length CHECK (octet_length(statement) <= 49152),
    ADD CONSTRAINT jobs_statement_salt CHECK (
        statement_salt_sealed IS NULL
        OR (
            octet_length(statement_salt_sealed) = 72
            AND secret_env_sealed IS NOT NULL
            AND statement IS NOT NULL
        )
    );

-- `SI-51`, item 4: the salt goes whenever the secrets go, and the statement when the job has ended. More than twenty
-- statements of the server do either, so the database does it for all of them.
CREATE FUNCTION app.erase_job_statement()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = app, pg_temp
AS $fn$
BEGIN
    IF NEW.secret_env_sealed IS NULL THEN
        NEW.statement_salt_sealed := NULL;
    END IF;
    IF NEW.state NOT IN ('queued', 'sent', 'acknowledged', 'granted', 'running') THEN
        NEW.statement_salt_sealed := NULL;
        NEW.statement := NULL;
    END IF;
    RETURN NEW;
END
$fn$;
REVOKE ALL ON FUNCTION app.erase_job_statement() FROM PUBLIC;

CREATE TRIGGER jobs_erase_statement
    BEFORE UPDATE ON app.jobs
    FOR EACH ROW
    WHEN (OLD.statement IS NOT NULL)
    EXECUTE FUNCTION app.erase_job_statement();
