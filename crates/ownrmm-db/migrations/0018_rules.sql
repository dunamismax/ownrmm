-- Migration 18: rules (schedules, enrollment scripts and triggered remediations), their occurrences, and the
-- key of `jobs.rule_id` (`docs/spec/multi-tenancy.md`, `MT-9`, `MT-89`, `MT-146` to `MT-151`;
-- `docs/spec/protocol.md`, `PR-144`, item 6; `P2.7a`).
--
-- Forward-only, expand-and-contract (`D-4`): two new tables, two new sweeps, and one nullable column with its
-- constraints on `app.jobs`. No server has ever written `jobs.rule_id`, so every row that exists satisfies them,
-- and a server that knows nothing of rules goes on inserting jobs without one.

-- ---------------------------------------------------------------------------------------------------------
-- 1. Rules (`MT-146`, item 1)
-- ---------------------------------------------------------------------------------------------------------

CREATE TABLE app.rules (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    name text NOT NULL,
    tenant_script_version_id uuid,
    global_script_version_id uuid REFERENCES app.global_script_versions (id),
    parameters jsonb NOT NULL DEFAULT '{}',
    trigger text NOT NULL,
    weekdays smallint,
    local_minute smallint,
    time_zone text,
    alert_kind text,
    level text NOT NULL,
    site_id uuid,
    ring text,
    tag_id uuid,
    device_id uuid,
    cooldown_s integer NOT NULL,
    cutoff_runs integer NOT NULL,
    late_limit_s integer NOT NULL,
    job_life_s integer NOT NULL,
    enabled boolean NOT NULL,
    stop_reason text,
    stopped_at timestamptz,
    next_due_at timestamptz,
    lease_until timestamptz,
    revision bigint NOT NULL DEFAULT 1,
    created_by uuid NOT NULL REFERENCES app.operators (id),
    created_at timestamptz NOT NULL,
    author_operator_id uuid NOT NULL REFERENCES app.operators (id),
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    CONSTRAINT rules_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT rules_tenant_script_version_fkey FOREIGN KEY (tenant_id, tenant_script_version_id)
        REFERENCES app.tenant_script_versions (tenant_id, id),
    CONSTRAINT rules_site_fkey FOREIGN KEY (tenant_id, site_id) REFERENCES app.sites (tenant_id, id),
    CONSTRAINT rules_tag_fkey FOREIGN KEY (tenant_id, tag_id) REFERENCES app.tags (tenant_id, id),
    CONSTRAINT rules_device_fkey FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT rules_name_length CHECK (octet_length(name) BETWEEN 1 AND 128),
    CONSTRAINT rules_one_script_version CHECK (
        num_nonnulls(tenant_script_version_id, global_script_version_id) = 1
    ),
    CONSTRAINT rules_parameters_form CHECK (
        jsonb_typeof(parameters) = 'object' AND octet_length(parameters::text) <= 131072
    ),
    CONSTRAINT rules_trigger CHECK (
        CASE trigger
            WHEN 'schedule' THEN
                num_nonnulls(weekdays, local_minute, time_zone) = 3 AND alert_kind IS NULL
            WHEN 'enrollment' THEN
                num_nonnulls(weekdays, local_minute, time_zone, alert_kind) = 0 AND level IN ('tenant', 'site')
            WHEN 'alert' THEN
                num_nonnulls(weekdays, local_minute, time_zone) = 0 AND alert_kind IS NOT NULL
            ELSE false
        END
    ),
    CONSTRAINT rules_weekdays_mask CHECK (weekdays BETWEEN 1 AND 127),
    CONSTRAINT rules_local_minute_range CHECK (local_minute BETWEEN 0 AND 1439),
    -- `CET` and its like are also abbreviations, which `AT TIME ZONE` reads first, as a fixed offset (MT-147).
    CONSTRAINT rules_time_zone_form CHECK (
        octet_length(time_zone) <= 64
        AND (time_zone = 'UTC' OR time_zone ~ '^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){1,2}$')
        AND time_zone !~ '^(posix|right)/'
    ),
    -- A stop raises an alert of the kind `rule_stopped` (`MT-148`), which never sets off a rule. The other two
    -- name no device that a job could reach (`MT-146`).
    CONSTRAINT rules_alert_kind_form CHECK (
        alert_kind ~ '^[a-z][a-z0-9_.]{0,63}$'
        AND alert_kind NOT IN ('rule_stopped', 'device_offline', 'agent_removed')
    ),
    CONSTRAINT rules_ring CHECK (ring IN ('canary', 'standard', 'critical')),
    -- A deleted rule keeps its level and lets go of what it pointed at (`MT-146`, item 1).
    CONSTRAINT rules_target CHECK (
        CASE
            WHEN deleted_at IS NOT NULL THEN
                num_nonnulls(site_id, tag_id, device_id) = 0
                AND level IN ('tenant', 'site', 'ring', 'tag', 'device')
            WHEN level = 'tenant' THEN num_nonnulls(site_id, ring, tag_id, device_id) = 0
            WHEN level = 'site' THEN site_id IS NOT NULL AND num_nonnulls(ring, tag_id, device_id) = 0
            WHEN level = 'ring' THEN ring IS NOT NULL AND num_nonnulls(site_id, tag_id, device_id) = 0
            WHEN level = 'tag' THEN tag_id IS NOT NULL AND num_nonnulls(site_id, ring, device_id) = 0
            WHEN level = 'device' THEN device_id IS NOT NULL AND num_nonnulls(site_id, ring, tag_id) = 0
            ELSE false
        END
    ),
    CONSTRAINT rules_cooldown_range CHECK (
        cooldown_s BETWEEN 0 AND 604800 AND (trigger <> 'alert' OR cooldown_s >= 300)
        AND (trigger <> 'schedule' OR cooldown_s <= 43200)
    ),
    CONSTRAINT rules_cutoff_range CHECK (cutoff_runs BETWEEN 2 AND 100),
    CONSTRAINT rules_late_limit_range CHECK (late_limit_s BETWEEN 300 AND 86400),
    CONSTRAINT rules_job_life_range CHECK (job_life_s BETWEEN 60 AND 2592000),
    CONSTRAINT rules_stop CHECK (
        (stop_reason IS NULL) = (stopped_at IS NULL) AND NOT (enabled AND stop_reason IS NOT NULL)
        AND (stop_reason IS NULL OR stop_reason IN (
            'author_disabled', 'author_not_permitted', 'version_not_approved', 'script_archived', 'loop_cutoff',
            'time_zone_unknown', 'parameters_refused', 'refused_by_server'
        ))
    ),
    CONSTRAINT rules_next_due CHECK ((next_due_at IS NOT NULL) = (enabled AND trigger = 'schedule')),
    CONSTRAINT rules_deleted_is_disabled CHECK (deleted_at IS NULL OR NOT enabled),
    CONSTRAINT rules_revision_range CHECK (revision BETWEEN 1 AND 9007199254740991)
);

CREATE UNIQUE INDEX rules_tenant_name ON app.rules (tenant_id, name) WHERE deleted_at IS NULL;
-- `x_due_schedules` reads across tenants, so this index does not lead with the tenant.
CREATE INDEX rules_due ON app.rules (next_due_at, id) WHERE next_due_at IS NOT NULL;
-- The rules an enrollment or an alert sets off.
CREATE INDEX rules_tenant_trigger ON app.rules (tenant_id, trigger, alert_kind) WHERE enabled;

-- ---------------------------------------------------------------------------------------------------------
-- 2. Occurrences (`MT-146`, items 2 and 3)
-- ---------------------------------------------------------------------------------------------------------

CREATE TABLE app.rule_occurrences (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    rule_id uuid NOT NULL,
    rule_revision bigint NOT NULL,
    trigger text NOT NULL,
    scheduled_for timestamptz,
    first_missed_for timestamptz,
    superseded_at timestamptz,
    device_id uuid,
    alert_id uuid,
    alert_event_id uuid,
    created_at timestamptz NOT NULL,
    deadline_at timestamptz NOT NULL,
    status text NOT NULL DEFAULT 'pending',
    after_device_id uuid,
    devices_considered integer NOT NULL DEFAULT 0,
    jobs_made integer NOT NULL DEFAULT 0,
    skipped_cooldown integer NOT NULL DEFAULT 0,
    skipped_ineligible integer NOT NULL DEFAULT 0,
    closed_at timestamptz,
    -- When it began to wait for its next batch: the sweep's order (MT-154).
    waiting_since timestamptz NOT NULL,
    lease_until timestamptz,
    CONSTRAINT rule_occurrences_tenant_id_id_key UNIQUE (tenant_id, id),
    -- What a job references, so that its occurrence is one of its own rule.
    CONSTRAINT rule_occurrences_tenant_rule_id_key UNIQUE (tenant_id, rule_id, id),
    CONSTRAINT rule_occurrences_rule_fkey FOREIGN KEY (tenant_id, rule_id) REFERENCES app.rules (tenant_id, id),
    CONSTRAINT rule_occurrences_device_fkey FOREIGN KEY (tenant_id, device_id)
        REFERENCES app.devices (tenant_id, id),
    CONSTRAINT rule_occurrences_alert_fkey FOREIGN KEY (tenant_id, alert_id)
        REFERENCES app.alerts (tenant_id, id),
    CONSTRAINT rule_occurrences_alert_event_fkey FOREIGN KEY (tenant_id, alert_id, alert_event_id)
        REFERENCES app.alert_events (tenant_id, alert_id, id),
    CONSTRAINT rule_occurrences_revision_range CHECK (rule_revision BETWEEN 1 AND 9007199254740991),
    CONSTRAINT rule_occurrences_trigger CHECK (
        CASE trigger
            WHEN 'schedule' THEN
                num_nonnulls(scheduled_for, superseded_at) = 2 AND num_nonnulls(device_id, alert_id, alert_event_id) = 0
            WHEN 'enrollment' THEN
                device_id IS NOT NULL
                AND num_nonnulls(scheduled_for, first_missed_for, superseded_at, alert_id, alert_event_id) = 0
            WHEN 'alert' THEN
                num_nonnulls(device_id, alert_id, alert_event_id) = 3
                AND num_nonnulls(scheduled_for, first_missed_for, superseded_at) = 0
            ELSE false
        END
    ),
    CONSTRAINT rule_occurrences_first_missed CHECK (first_missed_for < scheduled_for),
    -- PR-81: a schedule's jobs do not outlive its next slot.
    CONSTRAINT rule_occurrences_superseded CHECK (superseded_at > scheduled_for AND superseded_at >= deadline_at),
    CONSTRAINT rule_occurrences_status CHECK (
        status IN ('pending', 'dispatched', 'missed', 'stopped', 'cancelled')
    ),
    CONSTRAINT rule_occurrences_closed CHECK (
        (status = 'pending') = (closed_at IS NULL) AND (status = 'pending' OR lease_until IS NULL)
    ),
    CONSTRAINT rule_occurrences_counts CHECK (
        jobs_made >= 0 AND skipped_cooldown >= 0 AND skipped_ineligible >= 0
        AND devices_considered = jobs_made + skipped_cooldown + skipped_ineligible
    )
);

-- MT-146, item 3: what makes an occurrence unique, for each trigger.
CREATE UNIQUE INDEX rule_occurrences_one_per_slot
    ON app.rule_occurrences (tenant_id, rule_id, scheduled_for) WHERE trigger = 'schedule';
CREATE UNIQUE INDEX rule_occurrences_one_per_enrollment
    ON app.rule_occurrences (tenant_id, rule_id, device_id) WHERE trigger = 'enrollment';
CREATE UNIQUE INDEX rule_occurrences_one_per_alert_event
    ON app.rule_occurrences (tenant_id, rule_id, alert_event_id) WHERE trigger = 'alert';
-- `x_due_rule_occurrences` reads across tenants, so this index does not lead with the tenant.
CREATE INDEX rule_occurrences_waiting ON app.rule_occurrences (waiting_since, id) WHERE status = 'pending';
-- A rule's occurrences, newest first, for its page.
CREATE INDEX rule_occurrences_tenant_rule_created
    ON app.rule_occurrences (tenant_id, rule_id, created_at DESC, id DESC);

-- ---------------------------------------------------------------------------------------------------------
-- 3. The jobs a rule makes (`MT-146`, item 4; `MT-151`)
-- ---------------------------------------------------------------------------------------------------------

ALTER TABLE app.jobs
    ADD COLUMN rule_occurrence_id uuid,
    ADD CONSTRAINT jobs_rule_fkey FOREIGN KEY (tenant_id, rule_id) REFERENCES app.rules (tenant_id, id),
    ADD CONSTRAINT jobs_rule_occurrence_fkey FOREIGN KEY (tenant_id, rule_id, rule_occurrence_id)
        REFERENCES app.rule_occurrences (tenant_id, rule_id, id),
    ADD CONSTRAINT jobs_rule_has_occurrence CHECK ((rule_id IS NULL) = (rule_occurrence_id IS NULL)),
    ADD CONSTRAINT jobs_rule_runs_a_library_version CHECK (
        rule_id IS NULL
        OR (num_nonnulls(tenant_script_version_id, global_script_version_id) = 1 AND request_id IS NULL)
    ),
    -- PR-144, item 6 (Q-39): only a job an operator starts directly may carry a secret parameter.
    ADD CONSTRAINT jobs_rule_has_no_secret CHECK (
        rule_id IS NULL OR (cardinality(secret_env) = 0 AND secret_env_sealed IS NULL)
    );

-- One job for an occurrence and a device, whatever a worker does.
CREATE UNIQUE INDEX jobs_one_per_rule_occurrence_device
    ON app.jobs (tenant_id, rule_occurrence_id, device_id) WHERE rule_occurrence_id IS NOT NULL;
-- The cooldown and the cutoff count one rule's jobs for one device (`MT-150`).
CREATE INDEX jobs_tenant_rule_device_created
    ON app.jobs (tenant_id, rule_id, device_id, created_at) WHERE rule_id IS NOT NULL;

-- ---------------------------------------------------------------------------------------------------------
-- 4. Row-level security and narrowed privileges (`MT-29`, `MT-31`, `MT-146`)
-- ---------------------------------------------------------------------------------------------------------

DO $do$
DECLARE
    web name := current_database() || '_web';
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['rules', 'rule_occurrences']
    LOOP
        EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON app.%I FOR ALL TO %I '
            'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
            tbl, web
        );
        -- Jobs point at both for ever: a rule is deleted by a mark, and an occurrence never.
        EXECUTE format('REVOKE DELETE ON app.%I FROM %I', tbl, web);
    END LOOP;
END
$do$;

-- ---------------------------------------------------------------------------------------------------------
-- 5. The two sweeps (`MT-35`, `MT-36`, `MT-93`, `MT-147`, `MT-148`)
-- ---------------------------------------------------------------------------------------------------------

CREATE FUNCTION app.x_due_schedules(p_limit integer)
    RETURNS TABLE (tenant_id uuid, id uuid)
    LANGUAGE sql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    WITH due AS MATERIALIZED (
        SELECT r.tenant_id, r.id
        FROM app.rules AS r
        JOIN app.tenants AS t ON t.id = r.tenant_id
        WHERE t.archived_at IS NULL
          -- The second is a time that a clock set far ahead left behind (MT-147).
          AND (r.next_due_at <= now() OR r.next_due_at > now() + interval '9 days')
          AND (r.lease_until IS NULL OR r.lease_until <= now())
        ORDER BY r.next_due_at ASC, r.id ASC
        LIMIT least(greatest(coalesce(p_limit, 0), 0), 500)
        FOR NO KEY UPDATE OF r SKIP LOCKED
    )
    UPDATE app.rules AS r
    SET lease_until = now() + interval '1 minute'
    FROM due
    WHERE r.tenant_id = due.tenant_id AND r.id = due.id
    RETURNING r.tenant_id, r.id
$fn$;

CREATE FUNCTION app.x_due_rule_occurrences(p_limit integer)
    RETURNS TABLE (tenant_id uuid, id uuid)
    LANGUAGE sql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    WITH due AS MATERIALIZED (
        SELECT o.tenant_id, o.id
        FROM app.rule_occurrences AS o
        JOIN app.tenants AS t ON t.id = o.tenant_id
        WHERE t.archived_at IS NULL
          AND o.status = 'pending'
          AND (o.lease_until IS NULL OR o.lease_until <= now())
        ORDER BY o.waiting_since ASC, o.id ASC
        LIMIT least(greatest(coalesce(p_limit, 0), 0), 500)
        FOR NO KEY UPDATE OF o SKIP LOCKED
    )
    UPDATE app.rule_occurrences AS o
    SET lease_until = now() + interval '1 minute'
    FROM due
    WHERE o.tenant_id = due.tenant_id AND o.id = due.id
    RETURNING o.tenant_id, o.id
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    REVOKE ALL ON FUNCTION app.x_due_schedules(integer) FROM PUBLIC;
    REVOKE ALL ON FUNCTION app.x_due_rule_occurrences(integer) FROM PUBLIC;
    EXECUTE format('GRANT EXECUTE ON FUNCTION app.x_due_schedules(integer) TO %I', web);
    EXECUTE format('GRANT EXECUTE ON FUNCTION app.x_due_rule_occurrences(integer) TO %I', web);
END
$do$;
