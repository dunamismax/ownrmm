-- Migration 44: signed-script mode on by default for new tenants, durable script signer key identifier on jobs,
-- and additive cross-tenant tenant summary with signed-script mode (`docs/spec/multi-tenancy.md`, `MT-277`,
-- `MT-278`, `MT-279`, `MT-35`, `MT-36`, `MT-44`; `docs/spec/signed-intent.md`, `SI-35`; `D-4`, `D-13`, `TM-56`).
--
-- Forward-only and rolling-upgrade safe:
-- - Changes the default of `app.tenant_settings.signed_script_mode` to `true` without modifying any existing
--   tenant row (`SI-35`), so a pre-0044 server omitting the column during cutover fails safe into `true`.
-- - Adds nullable `app.jobs.signed_key_id` with a strict format CHECK (`^[0-9a-f]{16}$` for `kind = 'script'`),
--   intentionally omitting `CHECK (statement IS NULL OR signed_key_id IS NOT NULL)` so pre-0044 servers can
--   still call `store_job_signature` during rolling upgrades.
-- - Safely backfills `signed_key_id` for active/queued signed script jobs whose `statement` is valid JSON.
-- - Adds `app.x_sa_tenants_v2` alongside `app.x_sa_tenants`, keeping `app.x_sa_tenants` intact for rolling upgrades.

ALTER TABLE app.tenant_settings
    ALTER COLUMN signed_script_mode SET DEFAULT true;

ALTER TABLE app.jobs
    ADD COLUMN signed_key_id text,
    ADD CONSTRAINT jobs_signed_key_id_check CHECK (
        signed_key_id IS NULL
        OR (kind = 'script' AND signed_key_id ~ '^[0-9a-f]{16}$')
    );

UPDATE app.jobs
SET signed_key_id = (statement::jsonb)->>'key_id'
WHERE kind = 'script'
  AND signed_key_id IS NULL
  AND statement IS NOT NULL
  AND statement IS JSON OBJECT
  AND ((statement::jsonb)->>'key_id') ~ '^[0-9a-f]{16}$';

-- MT-44, MT-103, MT-277: every tenant with its counts and signed-script mode, for a super_admin, ordered by
-- (name ASC, id ASC). Additive sibling of `app.x_sa_tenants` (kept intact for rolling upgrades).
CREATE FUNCTION app.x_sa_tenants_v2(
    p_operator_id uuid,
    p_after_name text,
    p_after_id uuid,
    p_limit integer
)
    RETURNS TABLE (
        tenant_id uuid,
        name text,
        archived boolean,
        sites bigint,
        devices bigint,
        signed_script_mode boolean
    )
    LANGUAGE plpgsql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
DECLARE
    v_after_name text;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM app.operators AS o
        WHERE o.id = p_operator_id AND o.is_super_admin AND o.disabled_at IS NULL
    ) THEN
        RAISE EXCEPTION 'x_sa_tenants_v2: not an active super_admin' USING ERRCODE = '42501';
    END IF;

    IF p_after_id IS NOT NULL THEN
        IF p_after_name IS NULL THEN
            SELECT t.name INTO v_after_name FROM app.tenants AS t WHERE t.id = p_after_id;
            IF NOT FOUND THEN
                RETURN;
            END IF;
        ELSE
            v_after_name := p_after_name;
        END IF;
    END IF;

    RETURN QUERY
    SELECT t.id,
           t.name,
           t.archived_at IS NOT NULL,
           (SELECT count(*) FROM app.sites AS s WHERE s.tenant_id = t.id),
           (SELECT count(*) FROM app.devices AS d WHERE d.tenant_id = t.id AND d.revoked_at IS NULL),
           coalesce(ts.signed_script_mode, true)
    FROM app.tenants AS t
    LEFT JOIN app.tenant_settings AS ts ON ts.tenant_id = t.id AND ts.id = t.id
    WHERE p_after_id IS NULL OR (t.name, t.id) > (v_after_name, p_after_id)
    ORDER BY t.name, t.id
    LIMIT least(greatest(coalesce(p_limit, 0), 0), 200);
END
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    EXECUTE 'REVOKE ALL ON FUNCTION app.x_sa_tenants_v2(uuid, text, uuid, integer) FROM PUBLIC';
    EXECUTE format(
        'GRANT EXECUTE ON FUNCTION app.x_sa_tenants_v2(uuid, text, uuid, integer) TO %I',
        web
    );
END
$do$;
