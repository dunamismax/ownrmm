-- UP-36, MT-190. A bar can change a skipped row to rolled_back, and a later report can
-- supply the reason. Only evidence of participation on that row proves a legacy match.
ALTER TABLE app.agent_rollout_targets
    ADD COLUMN was_target boolean NOT NULL DEFAULT false,
    ADD COLUMN connection_rollback boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT agent_rollout_connection_target CHECK (NOT connection_rollback OR was_target);

UPDATE app.agent_rollout_targets
SET was_target = true,
    connection_rollback = state = 'rolled_back' AND reason IS NOT DISTINCT FROM 'timeout_connect'
WHERE offers > 0 OR offered_at IS NOT NULL OR installed_at IS NOT NULL
   OR state IN ('waiting', 'offered', 'installed', 'went_back', 'failed', 'refused', 'missing');

CREATE INDEX agent_rollout_connection_failures ON app.agent_rollout_targets (rollout_id) WHERE connection_rollback;
CREATE INDEX agent_rollout_proven_versions ON app.agent_rollouts (version) WHERE standard_opened_at IS NOT NULL;

-- MT-192. A higher committed opening can predate a late report (Q-258). For every
-- failed version above this one there must be proof above it. No opening cures a
-- failure of this exact version. Versions are triples of integers, compared in order.
CREATE FUNCTION app.x_agent_rollout_connection_stop(p_rollout_id uuid)
    RETURNS boolean
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    SELECT EXISTS (
        SELECT 1
        FROM app.agent_rollout_targets AS x
        JOIN app.agent_rollouts AS failed ON failed.id = x.rollout_id
        JOIN app.agent_rollouts AS wanted ON wanted.id = p_rollout_id
        WHERE x.connection_rollback
          AND (failed.version = wanted.version OR (
              failed.version > wanted.version AND NOT EXISTS (
                  SELECT 1 FROM app.agent_rollouts AS proof
                  WHERE proof.standard_opened_at IS NOT NULL AND proof.version > failed.version
              )
          ))
    )
$fn$;

CREATE FUNCTION app.x_sa_agent_rollout_connection_stop(p_operator_id uuid, p_rollout_id uuid)
    RETURNS boolean
    LANGUAGE plpgsql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM app.operators AS o
        WHERE o.id = p_operator_id AND o.is_super_admin AND o.disabled_at IS NULL
    ) THEN
        RAISE EXCEPTION 'x_sa_agent_rollout_connection_stop: not an active super_admin' USING ERRCODE = '42501';
    END IF;
    RETURN app.x_agent_rollout_connection_stop(p_rollout_id);
END
$fn$;

REVOKE ALL ON FUNCTION app.x_agent_rollout_connection_stop(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.x_sa_agent_rollout_connection_stop(uuid, uuid) FROM PUBLIC;
DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    EXECUTE format('GRANT EXECUTE ON FUNCTION app.x_agent_rollout_connection_stop(uuid) TO %I', web);
    EXECUTE format('GRANT EXECUTE ON FUNCTION app.x_sa_agent_rollout_connection_stop(uuid, uuid) TO %I', web);
END
$do$;
