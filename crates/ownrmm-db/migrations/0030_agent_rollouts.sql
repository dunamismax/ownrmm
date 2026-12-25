-- Migration 30: the rollout of a release of the agent, ring after ring (`docs/spec/multi-tenancy.md`, `MT-190` to `MT-192`;
-- `docs/spec/self-update.md`, `UP-32` to `UP-41`; `docs/spec/protocol.md`, `PR-227`; `P4.5d`).
--
-- Forward-only and additive (`D-4`): two tables, two columns that are null in every row there is, and four functions that
-- only read. A server that knows nothing of them goes on as before, and offers nothing.

-- ---------------------------------------------------------------------------------------------------------
-- 1. What the last `hello` said (`MT-191`)
-- ---------------------------------------------------------------------------------------------------------

ALTER TABLE app.devices
    ADD COLUMN agent_target text,
    ADD COLUMN agent_updates boolean,
    ADD CONSTRAINT devices_agent_target_length CHECK (octet_length(agent_target) BETWEEN 1 AND 64);

-- ---------------------------------------------------------------------------------------------------------
-- 2. The rollouts, which belong to no tenant (`MT-190`, item 1)
-- ---------------------------------------------------------------------------------------------------------

-- `programs` has the SHA-256 of the program for each target triple, in hexadecimal, as it was at the start. Who changed the
-- state last is null while nobody has, and when the server itself did.
CREATE TABLE app.agent_rollouts (
    id uuid PRIMARY KEY,
    version integer[] NOT NULL,
    programs jsonb NOT NULL,
    state text NOT NULL,
    waiting_ms bigint NOT NULL,
    reason text NOT NULL,
    started_by uuid NOT NULL REFERENCES app.operators (id),
    started_at timestamptz NOT NULL,
    standard_opened_at timestamptz,
    critical_opened_at timestamptz,
    changed_by uuid REFERENCES app.operators (id),
    changed_at timestamptz NOT NULL,
    CONSTRAINT agent_rollouts_version CHECK (
        array_ndims(version) = 1 AND cardinality(version) = 3 AND array_position(version, NULL) IS NULL
        AND 0 <= ALL (version) AND 65535 >= ALL (version)
    ),
    CONSTRAINT agent_rollouts_programs CHECK (jsonb_typeof(programs) = 'object' AND programs <> '{}'),
    CONSTRAINT agent_rollouts_state CHECK (state IN ('running', 'paused', 'finished', 'ended')),
    CONSTRAINT agent_rollouts_waiting CHECK (waiting_ms BETWEEN 0 AND 604800000),
    CONSTRAINT agent_rollouts_reason CHECK (
        char_length(reason) BETWEEN 1 AND 500 AND reason !~ '[\u0001-\u001F\u007F-\u009F]'
    ),
    CONSTRAINT agent_rollouts_rings CHECK (critical_opened_at IS NULL OR standard_opened_at IS NOT NULL)
);
-- At most one is open: every row that this index holds has the same key (`UP-32`, item 1).
CREATE UNIQUE INDEX agent_rollouts_one_open ON app.agent_rollouts ((true)) WHERE state IN ('running', 'paused');
CREATE INDEX agent_rollouts_started ON app.agent_rollouts (started_at DESC, id DESC);

-- ---------------------------------------------------------------------------------------------------------
-- 3. Their targets (`MT-190`, item 2)
-- ---------------------------------------------------------------------------------------------------------

CREATE TABLE app.agent_rollout_targets (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    rollout_id uuid NOT NULL REFERENCES app.agent_rollouts (id),
    device_id uuid NOT NULL,
    ring text NOT NULL,
    state text NOT NULL,
    reason text,
    offers smallint NOT NULL,
    offered_at timestamptz,
    asked_at timestamptz,
    answer text,
    installed_at timestamptz,
    aside_for text,
    aside_cause text,
    aside_by uuid REFERENCES app.operators (id),
    aside_at timestamptz,
    aside_reason text,
    CONSTRAINT agent_rollout_targets_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT agent_rollout_targets_one UNIQUE (tenant_id, rollout_id, device_id),
    CONSTRAINT agent_rollout_targets_device_fkey
        FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT agent_rollout_targets_ring CHECK (ring IN ('canary', 'standard', 'critical')),
    CONSTRAINT agent_rollout_targets_state CHECK (
        state IN ('waiting', 'offered', 'installed', 'failed', 'refused', 'missing', 'rolled_back', 'went_back',
                  'passed_over')
    ),
    CONSTRAINT agent_rollout_targets_reason CHECK (reason ~ '^[a-z0-9_]{1,64}$'),
    CONSTRAINT agent_rollout_targets_offers CHECK (offers BETWEEN 0 AND 3),
    -- A place is held from an offer to its end, and an answer is one to an offer.
    CONSTRAINT agent_rollout_targets_place CHECK (state <> 'offered' OR num_nonnulls(offered_at, asked_at) = 2),
    CONSTRAINT agent_rollout_targets_answer CHECK (
        answer IS NULL OR (answer IN ('began', 'busy') AND asked_at IS NOT NULL)
    ),
    CONSTRAINT agent_rollout_targets_installed CHECK (state <> 'installed' OR installed_at IS NOT NULL),
    CONSTRAINT agent_rollout_targets_aside_cause CHECK (
        aside_cause IS NULL OR (aside_cause ~ '^[a-z0-9_]{1,64}$' AND aside_for IS NOT NULL)
    ),
    CONSTRAINT agent_rollout_targets_aside CHECK (
        num_nonnulls(aside_for, aside_by, aside_at, aside_reason) IN (0, 4)
        AND aside_for IN ('waiting', 'offered', 'installed', 'failed', 'refused', 'missing', 'rolled_back', 'went_back')
        AND char_length(aside_reason) BETWEEN 1 AND 500 AND aside_reason !~ '[\u0001-\u001F\u007F-\u009F]'
    )
);
-- Every offer that is out, whatever became of its rollout (`UP-29`, `MT-192`).
CREATE INDEX agent_rollout_targets_offered ON app.agent_rollout_targets (offered_at) WHERE state = 'offered';
CREATE INDEX agent_rollout_targets_rollout ON app.agent_rollout_targets (rollout_id, tenant_id, device_id);
CREATE INDEX agent_rollout_targets_device ON app.agent_rollout_targets (tenant_id, device_id);

ALTER TABLE app.agent_rollout_targets ENABLE ROW LEVEL SECURITY;

DO $do$
DECLARE
    web text := current_database() || '_web';
BEGIN
    EXECUTE format(
        'CREATE POLICY tenant_isolation ON app.agent_rollout_targets FOR ALL TO %I '
        'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
        web
    );
    EXECUTE format('REVOKE DELETE ON app.agent_rollouts, app.agent_rollout_targets FROM %I', web);
END
$do$;

-- ---------------------------------------------------------------------------------------------------------
-- 4. What looks across tenants (`MT-192`)
-- ---------------------------------------------------------------------------------------------------------

-- The numbers of a rollout. An offer that is older than `p_offer_life_ms` reads as `missing` (`MT-190`, item 2). A PC that is
-- gone and never had an offer counts no more, and any other does (`UP-33`). `passed` is `UP-33`, items 1 to 4; `set_aside`
-- is `UP-35`; and `is_final` says that no offer can come any more.
CREATE FUNCTION app.x_agent_rollout_tally(
    p_rollout_id uuid, p_at_ms bigint, p_fresh_ms bigint, p_offer_life_ms bigint
)
    RETURNS TABLE (ring text, state text, set_aside boolean, passed boolean, is_final boolean, pcs bigint)
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    SELECT f.ring,
           f.state,
           -- A word counts while the PC is tried again, and for what it was said about.
           f.aside_for IS NOT NULL
               AND (
                   f.state IN ('waiting', 'offered')
                   OR (f.state = f.aside_for AND coalesce(f.reason, '') = coalesce(f.aside_cause, ''))
               ),
           coalesce(
               f.state = 'installed'
                   AND f.has_it
                   AND f.last_seen_at >= f.proven_at
                   AND (f.gone OR f.last_seen_at >= f.fresh_at),
               false
           ),
           f.gone
               OR f.state NOT IN ('waiting', 'offered', 'failed', 'missing')
               -- A PC that said only `busy` for all of its time has used one more up (`UP-39`).
               OR (
                   f.state IN ('failed', 'missing')
                   AND f.offers + (f.state = 'missing' AND coalesce(f.answer, '') = 'busy')::integer >= 3
               ),
           count(*)
    FROM (
        SELECT x.ring,
               CASE
                   WHEN x.state = 'offered'
                       AND x.offered_at
                           <= 'epoch'::timestamptz + (p_at_ms - p_offer_life_ms) * interval '1 millisecond'
                       THEN 'missing'
                   ELSE x.state
               END AS state,
               x.offers,
               x.answer,
               x.reason,
               x.aside_for,
               x.aside_cause,
               -- `UP-33`, item 2: the version of its last `hello`.
               CASE
                   WHEN d.agent_version ~ '^[0-9]{1,5}[.][0-9]{1,5}[.][0-9]{1,5}$'
                       THEN string_to_array(d.agent_version, '.')::integer[] >= r.version
                   ELSE false
               END AS has_it,
               d.last_seen_at,
               x.installed_at + r.waiting_ms * interval '1 millisecond' AS proven_at,
               'epoch'::timestamptz + (p_at_ms - p_fresh_ms) * interval '1 millisecond' AS fresh_at,
               d.revoked_at IS NOT NULL OR d.agent_removed_at IS NOT NULL OR t.archived_at IS NOT NULL AS gone
        FROM app.agent_rollout_targets AS x
        JOIN app.agent_rollouts AS r ON r.id = x.rollout_id
        JOIN app.devices AS d ON d.tenant_id = x.tenant_id AND d.id = x.device_id
        JOIN app.tenants AS t ON t.id = x.tenant_id
        WHERE x.rollout_id = p_rollout_id
    ) AS f
    WHERE NOT (f.gone AND f.offers = 0 AND f.state IN ('waiting', 'passed_over'))
    GROUP BY 1, 2, 3, 4, 5
$fn$;

-- How many PCs are between an offer and its outcome, over all rollouts, also those that ended (`UP-29`).
CREATE FUNCTION app.x_agent_rollout_places(p_at_ms bigint, p_offer_life_ms bigint)
    RETURNS bigint
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    SELECT count(*)
    FROM app.agent_rollout_targets AS x
    WHERE x.state = 'offered'
      AND x.offered_at > 'epoch'::timestamptz + (p_at_ms - p_offer_life_ms) * interval '1 millisecond'
$fn$;

-- The same numbers for an operator, whom it judges (`MT-44`).
CREATE FUNCTION app.x_sa_agent_rollout_tally(
    p_operator_id uuid, p_rollout_id uuid, p_at_ms bigint, p_fresh_ms bigint, p_offer_life_ms bigint
)
    RETURNS TABLE (ring text, state text, set_aside boolean, passed boolean, is_final boolean, pcs bigint)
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
        RAISE EXCEPTION 'x_sa_agent_rollout_tally: not an active super_admin' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY SELECT * FROM app.x_agent_rollout_tally(p_rollout_id, p_at_ms, p_fresh_ms, p_offer_life_ms);
END
$fn$;

-- The PCs of a rollout for an operator (`MT-193`), those of every tenant, a page after another. `p_blocking` gives those
-- that hold the next ring up, and `p_state` those in one state. `counts` is false for a PC that is gone and counts no more.
CREATE FUNCTION app.x_sa_agent_rollout_targets(
    p_operator_id uuid,
    p_rollout_id uuid,
    p_at_ms bigint,
    p_fresh_ms bigint,
    p_offer_life_ms bigint,
    p_blocking boolean,
    p_state text,
    p_after_tenant_id uuid,
    p_after_device_id uuid,
    p_limit integer
)
    RETURNS TABLE (
        tenant_id uuid,
        tenant_name text,
        device_id uuid,
        hostname text,
        agent_version text,
        last_seen_at timestamptz,
        gone boolean,
        counts boolean,
        ring text,
        state text,
        reason text,
        offers smallint,
        offered_at timestamptz,
        installed_at timestamptz,
        passed boolean,
        aside_for text,
        aside_by uuid,
        aside_at timestamptz,
        aside_reason text
    )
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
        RAISE EXCEPTION 'x_sa_agent_rollout_targets: not an active super_admin' USING ERRCODE = '42501';
    END IF;

    RETURN QUERY
    SELECT g.*
    FROM (
        SELECT f.tenant_id,
               f.tenant_name,
               f.device_id,
               f.hostname,
               f.agent_version,
               f.last_seen_at,
               f.gone,
               NOT (f.gone AND f.offers = 0 AND f.state IN ('waiting', 'passed_over')) AS counts,
               f.ring,
               f.state,
               f.reason,
               f.offers,
               f.offered_at,
               f.installed_at,
               coalesce(
                   f.state = 'installed'
                       AND f.has_it
                       AND f.last_seen_at >= f.installed_at + f.waiting_ms * interval '1 millisecond'
                       AND (
                           f.gone
                           OR f.last_seen_at
                               >= 'epoch'::timestamptz + (p_at_ms - p_fresh_ms) * interval '1 millisecond'
                       ),
                   false
               ) AS passed,
               CASE WHEN f.is_aside THEN f.aside_for END,
               CASE WHEN f.is_aside THEN f.aside_by END,
               CASE WHEN f.is_aside THEN f.aside_at END,
               CASE WHEN f.is_aside THEN f.aside_reason END
        FROM (
            SELECT e.*,
                   e.aside_for IS NOT NULL
                       AND (
                           e.state IN ('waiting', 'offered')
                           OR (e.state = e.aside_for AND coalesce(e.reason, '') = coalesce(e.aside_cause, ''))
                       ) AS is_aside
            FROM (
            SELECT x.tenant_id,
                   t.name AS tenant_name,
                   x.device_id,
                   d.hostname,
                   d.agent_version,
                   d.last_seen_at,
                   d.revoked_at IS NOT NULL OR d.agent_removed_at IS NOT NULL OR t.archived_at IS NOT NULL AS gone,
                   x.ring,
                   CASE
                       WHEN x.state = 'offered'
                           AND x.offered_at
                               <= 'epoch'::timestamptz + (p_at_ms - p_offer_life_ms) * interval '1 millisecond'
                           THEN 'missing'
                       ELSE x.state
                   END AS state,
                   x.reason,
                   x.offers,
                   x.offered_at,
                   x.installed_at,
                   r.waiting_ms,
                   CASE
                       WHEN d.agent_version ~ '^[0-9]{1,5}[.][0-9]{1,5}[.][0-9]{1,5}$'
                           THEN string_to_array(d.agent_version, '.')::integer[] >= r.version
                       ELSE false
                   END AS has_it,
                   x.aside_for,
                   x.aside_cause,
                   x.aside_by,
                   x.aside_at,
                   x.aside_reason
            FROM app.agent_rollout_targets AS x
            JOIN app.agent_rollouts AS r ON r.id = x.rollout_id
            JOIN app.devices AS d ON d.tenant_id = x.tenant_id AND d.id = x.device_id
            JOIN app.tenants AS t ON t.id = x.tenant_id
            WHERE x.rollout_id = p_rollout_id
              AND (
                  p_after_tenant_id IS NULL
                  OR (x.tenant_id, x.device_id) > (p_after_tenant_id, p_after_device_id)
              )
            ) AS e
        ) AS f
    ) AS g (
        tenant_id, tenant_name, device_id, hostname, agent_version, last_seen_at, gone, counts, ring, state, reason,
        offers, offered_at, installed_at, passed, aside_for, aside_by, aside_at, aside_reason
    )
    WHERE (p_state IS NULL OR g.state = p_state)
      AND (
          NOT coalesce(p_blocking, false)
          OR (g.counts AND NOT g.passed AND g.aside_for IS NULL AND g.state <> 'passed_over')
      )
    ORDER BY g.tenant_id, g.device_id
    LIMIT least(greatest(coalesce(p_limit, 0), 0), 100);
END
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
    signature text;
BEGIN
    FOREACH signature IN ARRAY ARRAY[
        'app.x_agent_rollout_tally(uuid, bigint, bigint, bigint)',
        'app.x_agent_rollout_places(bigint, bigint)',
        'app.x_sa_agent_rollout_tally(uuid, uuid, bigint, bigint, bigint)',
        'app.x_sa_agent_rollout_targets(uuid, uuid, bigint, bigint, bigint, boolean, text, uuid, uuid, integer)'
    ]
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', signature, web);
    END LOOP;
END
$do$;
