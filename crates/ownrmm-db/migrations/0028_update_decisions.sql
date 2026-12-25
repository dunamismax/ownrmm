-- Migration 28: decisions on Windows updates, exceptions, and the policy behind an install
-- (`docs/spec/multi-tenancy.md`, `MT-181`, `MT-182`; `docs/spec/patching.md`, `WU-59` to `WU-62`, `WU-107`, `WU-124`,
-- `WU-128`; `docs/spec/protocol.md`, `PR-213`; `P3.2b1`).
--
-- Forward-only and additive (`D-4`): five tables and one column that is null in every row there is. A server that knows
-- nothing of them goes on as before.

-- ---------------------------------------------------------------------------------------------------------
-- 1. The decisions in force (`MT-181`, items 1 and 3)
-- ---------------------------------------------------------------------------------------------------------

-- One for each key at each target. `update_key` is the text of `WU-60`, and an approval has the limit of its kind of key
-- (`WU-62`). A row is never changed: a decision that takes the place of another is a new row. No text that an operator
-- writes holds a control character.
CREATE TABLE app.update_decisions (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    level text NOT NULL,
    site_id uuid,
    ring text,
    tag_id uuid,
    device_id uuid,
    update_key text NOT NULL,
    decision text NOT NULL,
    through_revision integer,
    released_through_ms bigint,
    locked boolean NOT NULL,
    reason text NOT NULL,
    version bigint NOT NULL,
    decided_by uuid NOT NULL REFERENCES app.operators (id),
    decided_at timestamptz NOT NULL,
    CONSTRAINT update_decisions_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT update_decisions_one
        UNIQUE NULLS NOT DISTINCT (tenant_id, update_key, level, site_id, ring, tag_id, device_id),
    CONSTRAINT update_decisions_site_fkey FOREIGN KEY (tenant_id, site_id) REFERENCES app.sites (tenant_id, id),
    CONSTRAINT update_decisions_tag_fkey FOREIGN KEY (tenant_id, tag_id) REFERENCES app.tags (tenant_id, id),
    CONSTRAINT update_decisions_device_fkey FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT update_decisions_ring CHECK (ring IN ('canary', 'standard', 'critical')),
    CONSTRAINT update_decisions_target CHECK (
        CASE level
            WHEN 'tenant' THEN num_nonnulls(site_id, ring, tag_id, device_id) = 0
            WHEN 'site' THEN site_id IS NOT NULL AND num_nonnulls(ring, tag_id, device_id) = 0
            WHEN 'ring' THEN ring IS NOT NULL AND num_nonnulls(site_id, tag_id, device_id) = 0
            WHEN 'tag' THEN tag_id IS NOT NULL AND num_nonnulls(site_id, ring, device_id) = 0
            WHEN 'device' THEN device_id IS NOT NULL AND num_nonnulls(site_id, ring, tag_id) = 0
            ELSE false
        END
    ),
    CONSTRAINT update_decisions_key CHECK (
        CASE
            WHEN update_key ~ '^kb:[1-9][0-9]{0,9}$' THEN substr(update_key, 4)::bigint <= 4294967295
            ELSE update_key ~ '^update:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        END
    ),
    CONSTRAINT update_decisions_decision CHECK (
        CASE decision
            WHEN 'approve' THEN
                (through_revision IS NOT NULL) = starts_with(update_key, 'update:')
                AND (released_through_ms IS NOT NULL) = starts_with(update_key, 'kb:')
            WHEN 'hold' THEN num_nonnulls(through_revision, released_through_ms) = 0
            WHEN 'decline' THEN num_nonnulls(through_revision, released_through_ms) = 0
            ELSE false
        END
    ),
    CONSTRAINT update_decisions_limits CHECK (
        through_revision >= 0 AND released_through_ms BETWEEN 0 AND 9007199254740991
    ),
    CONSTRAINT update_decisions_reason CHECK (
        char_length(reason) BETWEEN 1 AND 500 AND reason !~ '[\u0001-\u001F\u007F-\u009F]'
    ),
    CONSTRAINT update_decisions_version CHECK (version BETWEEN 1 AND 9007199254740991)
);

-- Those of the `global` level. They belong to no tenant (`MT-10`).
CREATE TABLE app.global_update_decisions (
    id uuid PRIMARY KEY,
    update_key text NOT NULL,
    decision text NOT NULL,
    through_revision integer,
    released_through_ms bigint,
    locked boolean NOT NULL,
    reason text NOT NULL,
    version bigint NOT NULL,
    decided_by uuid NOT NULL REFERENCES app.operators (id),
    decided_at timestamptz NOT NULL,
    CONSTRAINT global_update_decisions_one UNIQUE (update_key),
    CONSTRAINT global_update_decisions_key CHECK (
        CASE
            WHEN update_key ~ '^kb:[1-9][0-9]{0,9}$' THEN substr(update_key, 4)::bigint <= 4294967295
            ELSE update_key ~ '^update:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        END
    ),
    CONSTRAINT global_update_decisions_decision CHECK (
        CASE decision
            WHEN 'approve' THEN
                (through_revision IS NOT NULL) = starts_with(update_key, 'update:')
                AND (released_through_ms IS NOT NULL) = starts_with(update_key, 'kb:')
            WHEN 'hold' THEN num_nonnulls(through_revision, released_through_ms) = 0
            WHEN 'decline' THEN num_nonnulls(through_revision, released_through_ms) = 0
            ELSE false
        END
    ),
    CONSTRAINT global_update_decisions_limits CHECK (
        through_revision >= 0 AND released_through_ms BETWEEN 0 AND 9007199254740991
    ),
    CONSTRAINT global_update_decisions_reason CHECK (
        char_length(reason) BETWEEN 1 AND 500 AND reason !~ '[\u0001-\u001F\u007F-\u009F]'
    ),
    CONSTRAINT global_update_decisions_version CHECK (version BETWEEN 1 AND 9007199254740991)
);

-- ---------------------------------------------------------------------------------------------------------
-- 2. Those that ended, and the exceptions (`MT-181`, items 2 to 4)
-- ---------------------------------------------------------------------------------------------------------

-- `target` references nothing: a tag or a site can be gone, and what was decided for it still counts as evidence.
CREATE TABLE app.update_decision_history (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    level text NOT NULL,
    target text,
    update_key text NOT NULL,
    decision text NOT NULL,
    through_revision integer,
    released_through_ms bigint,
    locked boolean NOT NULL,
    reason text NOT NULL,
    version bigint NOT NULL,
    decided_by uuid NOT NULL REFERENCES app.operators (id),
    decided_at timestamptz NOT NULL,
    ended text NOT NULL,
    ended_by uuid NOT NULL REFERENCES app.operators (id),
    ended_at timestamptz NOT NULL,
    ended_reason text,
    CONSTRAINT update_decision_history_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT update_decision_history_target CHECK (
        level IN ('tenant', 'site', 'ring', 'tag', 'device') AND (level = 'tenant') = (target IS NULL)
    ),
    CONSTRAINT update_decision_history_decision CHECK (decision IN ('approve', 'hold', 'decline')),
    CONSTRAINT update_decision_history_ended CHECK (
        ended IN ('withdrawn', 'replaced') OR (ended = 'target_deleted' AND level = 'tag')
    ),
    -- Somebody says why a decision is withdrawn. One that takes its place has a reason of its own.
    CONSTRAINT update_decision_history_ended_reason CHECK (
        (ended = 'withdrawn') = (ended_reason IS NOT NULL) AND char_length(ended_reason) BETWEEN 1 AND 500
        AND ended_reason !~ '[\u0001-\u001F\u007F-\u009F]'
    )
);
CREATE INDEX update_decision_history_tenant_ended ON app.update_decision_history (tenant_id, ended_at DESC, id DESC);

CREATE TABLE app.global_update_decision_history (
    id uuid PRIMARY KEY,
    update_key text NOT NULL,
    decision text NOT NULL,
    through_revision integer,
    released_through_ms bigint,
    locked boolean NOT NULL,
    reason text NOT NULL,
    version bigint NOT NULL,
    decided_by uuid NOT NULL REFERENCES app.operators (id),
    decided_at timestamptz NOT NULL,
    ended text NOT NULL,
    ended_by uuid NOT NULL REFERENCES app.operators (id),
    ended_at timestamptz NOT NULL,
    ended_reason text,
    CONSTRAINT global_update_decision_history_decision CHECK (decision IN ('approve', 'hold', 'decline')),
    CONSTRAINT global_update_decision_history_ended CHECK (ended IN ('withdrawn', 'replaced')),
    CONSTRAINT global_update_decision_history_ended_reason CHECK (
        (ended = 'withdrawn') = (ended_reason IS NOT NULL) AND char_length(ended_reason) BETWEEN 1 AND 500
        AND ended_reason !~ '[\u0001-\u001F\u007F-\u009F]'
    )
);
CREATE INDEX global_update_decision_history_ended_at
    ON app.global_update_decision_history (ended_at DESC, id DESC);

-- Why an update was late or absent (`WU-107`). Written once.
CREATE TABLE app.update_exceptions (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    level text NOT NULL,
    target text,
    update_key text NOT NULL,
    reason text NOT NULL,
    recorded_by uuid NOT NULL REFERENCES app.operators (id),
    recorded_at timestamptz NOT NULL,
    CONSTRAINT update_exceptions_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT update_exceptions_target CHECK (
        level IN ('tenant', 'site', 'device') AND (level = 'tenant') = (target IS NULL)
    ),
    CONSTRAINT update_exceptions_key CHECK (
        CASE
            WHEN update_key ~ '^kb:[1-9][0-9]{0,9}$' THEN substr(update_key, 4)::bigint <= 4294967295
            ELSE update_key ~ '^update:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        END
    ),
    CONSTRAINT update_exceptions_reason CHECK (
        char_length(reason) BETWEEN 1 AND 500 AND reason !~ '[\u0001-\u001F\u007F-\u009F]'
    )
);
CREATE INDEX update_exceptions_tenant_recorded ON app.update_exceptions (tenant_id, recorded_at DESC, id DESC);

-- ---------------------------------------------------------------------------------------------------------
-- 3. The policy that allowed an install (`PR-213`)
-- ---------------------------------------------------------------------------------------------------------

ALTER TABLE app.device_patch_outcomes
    ADD COLUMN policy_sha256 bytea,
    ADD CONSTRAINT device_patch_outcomes_policy CHECK (
        policy_sha256 IS NULL OR (octet_length(policy_sha256) = 32 AND operation <> 'observed')
    );

-- ---------------------------------------------------------------------------------------------------------
-- 4. Row-level security and privileges (`MT-29`, `MT-31`, `WU-100`)
-- ---------------------------------------------------------------------------------------------------------

ALTER TABLE app.update_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.update_decision_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.update_exceptions ENABLE ROW LEVEL SECURITY;

DO $do$
DECLARE
    web text := current_database() || '_web';
    name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['update_decisions', 'update_decision_history', 'update_exceptions'] LOOP
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON app.%I FOR ALL TO %I '
            'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
            name, web
        );
    END LOOP;
    EXECUTE format('REVOKE UPDATE ON app.update_decisions, app.global_update_decisions FROM %I', web);
    EXECUTE format(
        'REVOKE UPDATE, DELETE ON app.update_decision_history, app.global_update_decision_history, '
        'app.update_exceptions FROM %I',
        web
    );
END
$do$;
