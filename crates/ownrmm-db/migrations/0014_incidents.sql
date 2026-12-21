-- Incident tracking, built-in monitor state machines, immutable alert event history, site-level
-- device-offline grouping, and cross-tenant sweeps/views
-- (`P2.6c`; docs/spec/alerting.md AL-1 to AL-21; docs/spec/multi-tenancy.md MT-9, MT-20, MT-35, MT-36,
-- MT-41, MT-44, MT-93, MT-94, MT-95, MT-130 to MT-134).

-- ---------------------------------------------------------------------------------------------------------
-- 1. Expand app.alerts (expand-and-contract safe for live acb6749 writers) and app.sites (MT-130.1, MT-130.2)
-- ---------------------------------------------------------------------------------------------------------

ALTER TABLE app.alerts
    ADD COLUMN site_id uuid,
    ADD COLUMN flapping boolean NOT NULL DEFAULT false,
    ADD COLUMN flapping_since timestamptz,
    ADD COLUMN reopen_count integer NOT NULL DEFAULT 0,
    ADD COLUMN last_reopened_at timestamptz,
    ADD COLUMN acknowledged_note text,
    ADD COLUMN resolved_reason text,
    ADD COLUMN observation_stale boolean NOT NULL DEFAULT false,
    ADD COLUMN observation_stale_at timestamptz,
    ADD COLUMN last_event_seq bigint NOT NULL DEFAULT 0,
    ADD COLUMN last_event_id uuid,
    ADD COLUMN delivery_watermark_seq bigint NOT NULL DEFAULT 0,
    ADD COLUMN version bigint NOT NULL DEFAULT 1;

UPDATE app.alerts AS a
SET site_id = d.site_id
FROM app.devices AS d
WHERE a.tenant_id = d.tenant_id
  AND a.device_id = d.id
  AND a.site_id IS NULL;

ALTER TABLE app.alerts
    ADD CONSTRAINT alerts_site_fkey
        FOREIGN KEY (tenant_id, site_id) REFERENCES app.sites (tenant_id, id),
    ADD CONSTRAINT alerts_flapping_shape
        CHECK (flapping = (flapping_since IS NOT NULL) AND NOT (state = 'resolved' AND flapping)),
    ADD CONSTRAINT alerts_reopen_shape
        CHECK (reopen_count >= 0 AND (reopen_count > 0) = (last_reopened_at IS NOT NULL)),
    ADD CONSTRAINT alerts_acknowledged_note_shape
        CHECK (
            acknowledged_note IS NULL
            OR (acknowledged_at IS NOT NULL AND octet_length(acknowledged_note) BETWEEN 1 AND 512)
        ),
    ADD CONSTRAINT alerts_resolved_reason_shape
        CHECK (
            resolved_reason IS NULL
            OR (
                state = 'resolved'
                AND resolved_reason IN (
                    'recovered',
                    'device_revoked',
                    'tenant_archived',
                    'monitor_disabled',
                    'stale_quiet_window'
                )
            )
        ),
    ADD CONSTRAINT alerts_observation_stale_shape
        CHECK (
            observation_stale = (observation_stale_at IS NOT NULL)
            AND NOT (state = 'resolved' AND observation_stale)
        ),
    ADD CONSTRAINT alerts_event_seq_shape
        CHECK (
            last_event_seq BETWEEN 0 AND 9007199254740991
            AND (last_event_seq = 0) = (last_event_id IS NULL)
        ),
    ADD CONSTRAINT alerts_delivery_watermark_range
        CHECK (delivery_watermark_seq BETWEEN 0 AND 9007199254740991),
    ADD CONSTRAINT alerts_version_range
        CHECK (version BETWEEN 1 AND 9007199254740991);

CREATE INDEX alerts_tenant_opened_id ON app.alerts (tenant_id, opened_at DESC, id DESC);
CREATE INDEX alerts_opened_id ON app.alerts (opened_at DESC, id DESC);
CREATE INDEX alerts_tenant_site_state ON app.alerts (tenant_id, site_id, state, opened_at DESC)
    WHERE site_id IS NOT NULL;
CREATE INDEX alerts_tenant_kind_state ON app.alerts (tenant_id, kind, state, opened_at DESC);

ALTER TABLE app.sites
    ADD COLUMN site_offline_lease_until timestamptz;

-- ---------------------------------------------------------------------------------------------------------
-- 2. Immutable alert event log (app.alert_events, MT-9, MT-12, MT-13, MT-20, MT-130.3)
-- ---------------------------------------------------------------------------------------------------------

CREATE TABLE app.alert_events (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    alert_id uuid NOT NULL,
    seq bigint NOT NULL,
    event_kind text NOT NULL,
    state_after text NOT NULL,
    severity text NOT NULL,
    flapping boolean NOT NULL DEFAULT false,
    suppressed boolean NOT NULL DEFAULT false,
    actor_kind text NOT NULL,
    actor_id uuid,
    detail jsonb NOT NULL DEFAULT '{}',
    occurred_at timestamptz NOT NULL,
    notify_eligible boolean NOT NULL DEFAULT false,
    CONSTRAINT alert_events_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT alert_events_alert_fkey
        FOREIGN KEY (tenant_id, alert_id) REFERENCES app.alerts (tenant_id, id),
    CONSTRAINT alert_events_alert_seq_key UNIQUE (tenant_id, alert_id, seq),
    CONSTRAINT alert_events_seq_range CHECK (seq BETWEEN 1 AND 9007199254740991),
    CONSTRAINT alert_events_kind CHECK (
        event_kind IN (
            'opened',
            'reopened',
            'acknowledged',
            'flapping_suppressed',
            'flap_cleared',
            'authority_changed',
            'recovered',
            'resolved',
            'stale_marked',
            'stale_cleared',
            'site_group_updated'
        )
    ),
    CONSTRAINT alert_events_state_after CHECK (state_after IN ('open', 'acknowledged', 'resolved')),
    CONSTRAINT alert_events_severity CHECK (severity IN ('info', 'warning', 'high', 'critical')),
    CONSTRAINT alert_events_actor CHECK (
        (actor_kind = 'system' AND actor_id IS NULL)
        OR (actor_kind IN ('operator', 'device', 'rule') AND actor_id IS NOT NULL)
    ),
    CONSTRAINT alert_events_detail_form CHECK (jsonb_typeof(detail) = 'object')
);
CREATE INDEX alert_events_tenant_alert_seq ON app.alert_events (tenant_id, alert_id, seq DESC);

-- ---------------------------------------------------------------------------------------------------------
-- 3. Persistent monitor evaluation state (app.monitor_states, MT-9, MT-12, MT-13, MT-130.4)
-- ---------------------------------------------------------------------------------------------------------

CREATE TABLE app.monitor_states (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid,
    site_id uuid,
    kind text NOT NULL,
    dedup_key text NOT NULL,
    phase text NOT NULL DEFAULT 'healthy',
    incident_epoch bigint NOT NULL DEFAULT 0,
    alert_id uuid,
    last_resolved_alert_id uuid,
    last_resolved_at timestamptz,
    last_resolved_reason text,
    consecutive_fail integer NOT NULL DEFAULT 0,
    first_fail_at timestamptz,
    consecutive_ok integer NOT NULL DEFAULT 0,
    first_ok_at timestamptz,
    flapping boolean NOT NULL DEFAULT false,
    flapping_since timestamptz,
    flap_stable_since timestamptz,
    flap_transitions_ms bigint[] NOT NULL DEFAULT '{}',
    last_observed_at timestamptz,
    last_observation_key text,
    last_sample_failing boolean,
    last_severity text,
    last_detail jsonb NOT NULL DEFAULT '{}',
    last_owners_digest text,
    stale_due_at timestamptz,
    lease_until timestamptz,
    updated_at timestamptz NOT NULL,
    CONSTRAINT monitor_states_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT monitor_states_tenant_dedup_key UNIQUE (tenant_id, dedup_key),
    CONSTRAINT monitor_states_device_fkey
        FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT monitor_states_site_fkey
        FOREIGN KEY (tenant_id, site_id) REFERENCES app.sites (tenant_id, id),
    CONSTRAINT monitor_states_alert_fkey
        FOREIGN KEY (tenant_id, alert_id) REFERENCES app.alerts (tenant_id, id),
    CONSTRAINT monitor_states_last_resolved_alert_fkey
        FOREIGN KEY (tenant_id, last_resolved_alert_id) REFERENCES app.alerts (tenant_id, id),
    CONSTRAINT monitor_states_kind_form CHECK (kind ~ '^[a-z][a-z0-9_.]{0,63}$'),
    CONSTRAINT monitor_states_dedup_key_length CHECK (octet_length(dedup_key) BETWEEN 1 AND 256),
    CONSTRAINT monitor_states_phase CHECK (phase IN ('healthy', 'debouncing', 'open', 'recovering')),
    CONSTRAINT monitor_states_active_alert_shape CHECK ((phase IN ('open', 'recovering')) = (alert_id IS NOT NULL)),
    CONSTRAINT monitor_states_debounce_shape CHECK (
        consecutive_fail >= 0
        AND (consecutive_fail > 0) = (first_fail_at IS NOT NULL)
        AND (phase = 'debouncing') = (consecutive_fail > 0)
    ),
    CONSTRAINT monitor_states_recovery_shape CHECK (
        consecutive_ok >= 0
        AND (consecutive_ok > 0) = (first_ok_at IS NOT NULL)
        AND (phase = 'recovering') = (consecutive_ok > 0)
    ),
    CONSTRAINT monitor_states_epoch_range CHECK (incident_epoch BETWEEN 0 AND 9007199254740991),
    CONSTRAINT monitor_states_flapping_shape CHECK (
        flapping = (flapping_since IS NOT NULL)
        AND flapping = (flap_stable_since IS NOT NULL)
        AND NOT (flapping AND phase <> 'open')
    ),
    CONSTRAINT monitor_states_flap_array_shape CHECK (
        cardinality(flap_transitions_ms) <= 32
        AND array_position(flap_transitions_ms, NULL) IS NULL
        AND (cardinality(flap_transitions_ms) = 0 OR array_ndims(flap_transitions_ms) = 1)
    ),
    CONSTRAINT monitor_states_last_severity_check CHECK (
        last_severity IS NULL OR last_severity IN ('info', 'warning', 'high', 'critical')
    ),
    CONSTRAINT monitor_states_last_resolved_shape CHECK (
        (last_resolved_alert_id IS NULL) = (last_resolved_at IS NULL)
        AND (last_resolved_reason IS NULL OR last_resolved_alert_id IS NOT NULL)
        AND (
            last_resolved_reason IS NULL
            OR last_resolved_reason IN (
                'recovered',
                'device_revoked',
                'tenant_archived',
                'monitor_disabled',
                'stale_quiet_window'
            )
        )
    ),
    CONSTRAINT monitor_states_last_detail_form CHECK (jsonb_typeof(last_detail) = 'object'),
    CONSTRAINT monitor_states_observation_key_length CHECK (
        last_observation_key IS NULL OR octet_length(last_observation_key) BETWEEN 1 AND 128
    ),
    CONSTRAINT monitor_states_owners_digest_length CHECK (
        last_owners_digest IS NULL OR octet_length(last_owners_digest) BETWEEN 1 AND 64
    )
);
CREATE INDEX monitor_states_stale_due ON app.monitor_states (stale_due_at) WHERE stale_due_at IS NOT NULL;
CREATE INDEX monitor_states_tenant_device ON app.monitor_states (tenant_id, device_id) WHERE device_id IS NOT NULL;
CREATE INDEX monitor_states_tenant_site ON app.monitor_states (tenant_id, site_id) WHERE site_id IS NOT NULL;

-- ---------------------------------------------------------------------------------------------------------
-- 4. Site-grouped offline membership (app.site_offline_members, MT-9, MT-12, MT-13, MT-130.5, AL-17)
-- ---------------------------------------------------------------------------------------------------------

CREATE TABLE app.site_offline_members (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    alert_id uuid NOT NULL,
    site_id uuid NOT NULL,
    device_id uuid NOT NULL,
    offline_since timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    recovered_at timestamptz,
    drop_count integer NOT NULL DEFAULT 1,
    CONSTRAINT site_offline_members_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT site_offline_members_alert_device_key UNIQUE (tenant_id, alert_id, device_id),
    CONSTRAINT site_offline_members_alert_fkey
        FOREIGN KEY (tenant_id, alert_id) REFERENCES app.alerts (tenant_id, id),
    CONSTRAINT site_offline_members_site_fkey
        FOREIGN KEY (tenant_id, site_id) REFERENCES app.sites (tenant_id, id),
    CONSTRAINT site_offline_members_device_fkey
        FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT site_offline_members_drop_count_range CHECK (drop_count >= 1)
);
CREATE UNIQUE INDEX site_offline_members_one_active_per_device
    ON app.site_offline_members (tenant_id, device_id)
    WHERE recovered_at IS NULL;
CREATE INDEX site_offline_members_tenant_alert_active
    ON app.site_offline_members (tenant_id, alert_id, (recovered_at IS NOT NULL), offline_since DESC, device_id ASC);

-- ---------------------------------------------------------------------------------------------------------
-- 5. Row-level security and narrowed privileges (MT-20, MT-29, MT-31)
-- ---------------------------------------------------------------------------------------------------------

DO $do$
DECLARE
    web name := current_database() || '_web';
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['alert_events', 'monitor_states', 'site_offline_members']
    LOOP
        EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON app.%I FOR ALL TO %I '
            'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
            tbl, web
        );
    END LOOP;

    -- MT-20: alert_events is strictly append-only for the web role.
    EXECUTE format('REVOKE UPDATE, DELETE ON app.alert_events FROM %I', web);
END
$do$;

-- ---------------------------------------------------------------------------------------------------------
-- 6. Cross-tenant sweeps (MT-35, MT-36, MT-41, MT-93, MT-95, MT-132)
-- ---------------------------------------------------------------------------------------------------------

-- MT-132.1: alerts now has incoming foreign keys, so lock FOR NO KEY UPDATE SKIP LOCKED.
CREATE OR REPLACE FUNCTION app.x_due_alert_delivery(p_limit integer)
    RETURNS TABLE (tenant_id uuid, id uuid)
    LANGUAGE sql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    WITH due AS MATERIALIZED (
        SELECT a.tenant_id, a.id
        FROM app.alerts AS a
        JOIN app.tenants AS t ON t.id = a.tenant_id
        WHERE a.notify_due_at IS NOT NULL
          AND a.notify_due_at <= now()
          AND (a.lease_until IS NULL OR a.lease_until <= now())
          AND t.archived_at IS NULL
        ORDER BY a.notify_due_at, a.id
        LIMIT least(greatest(coalesce(p_limit, 0), 0), 500)
        FOR NO KEY UPDATE OF a SKIP LOCKED
    )
    UPDATE app.alerts AS a
    SET lease_until = now() + interval '5 minutes'
    FROM due
    WHERE a.tenant_id = due.tenant_id AND a.id = due.id
    RETURNING a.tenant_id, a.id
$fn$;

-- MT-132.2: sites with pending offline drops, recoveries, or flap/zero-member reconciliation.
CREATE FUNCTION app.x_due_offline_sites(p_limit integer)
    RETURNS TABLE (tenant_id uuid, id uuid)
    LANGUAGE sql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    WITH due AS MATERIALIZED (
        SELECT s.tenant_id, s.id
        FROM app.sites AS s
        JOIN app.tenants AS t ON t.id = s.tenant_id
        WHERE t.archived_at IS NULL
          AND (s.site_offline_lease_until IS NULL OR s.site_offline_lease_until <= now())
          AND (
              EXISTS (
                  SELECT 1
                  FROM app.devices AS d
                  WHERE d.tenant_id = s.tenant_id
                    AND d.site_id = s.id
                    AND d.revoked_at IS NULL
                    AND d.last_seen_at IS NOT NULL
                    AND d.last_seen_at <= now() - interval '180 seconds'
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app.site_offline_members AS m
                        WHERE m.tenant_id = d.tenant_id
                          AND m.device_id = d.id
                          AND m.recovered_at IS NULL
                    )
              )
              OR EXISTS (
                  SELECT 1
                  FROM app.site_offline_members AS m
                  JOIN app.devices AS d
                    ON d.tenant_id = m.tenant_id AND d.id = m.device_id
                  WHERE m.tenant_id = s.tenant_id
                    AND m.site_id = s.id
                    AND m.recovered_at IS NULL
                    AND (
                        d.revoked_at IS NOT NULL
                        OR d.site_id <> m.site_id
                        OR d.last_seen_at > now() - interval '180 seconds'
                    )
              )
              OR EXISTS (
                  SELECT 1
                  FROM app.alerts AS a
                  WHERE a.tenant_id = s.tenant_id
                    AND a.site_id = s.id
                    AND a.kind = 'device_offline'
                    AND a.state <> 'resolved'
                    AND (
                        NOT EXISTS (
                            SELECT 1
                            FROM app.site_offline_members AS m
                            WHERE m.tenant_id = a.tenant_id
                              AND m.alert_id = a.id
                              AND m.recovered_at IS NULL
                        )
                        OR (
                            a.flapping
                            AND EXISTS (
                                SELECT 1
                                FROM app.monitor_states AS ms
                                WHERE ms.tenant_id = a.tenant_id
                                  AND ms.alert_id = a.id
                                  AND ms.flapping
                                  AND ms.flap_stable_since <= now() - interval '15 minutes'
                            )
                        )
                    )
              )
          )
        ORDER BY s.id ASC
        LIMIT least(greatest(coalesce(p_limit, 0), 0), 500)
        FOR NO KEY UPDATE OF s SKIP LOCKED
    )
    UPDATE app.sites AS s
    SET site_offline_lease_until = now() + interval '5 minutes'
    FROM due
    WHERE s.tenant_id = due.tenant_id AND s.id = due.id
    RETURNING s.tenant_id, s.id
$fn$;

-- MT-132.3: monitor_states rows whose stale_due_at has elapsed.
CREATE FUNCTION app.x_due_stale_monitors(p_limit integer)
    RETURNS TABLE (tenant_id uuid, id uuid)
    LANGUAGE sql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    WITH due AS MATERIALIZED (
        SELECT m.tenant_id, m.id
        FROM app.monitor_states AS m
        JOIN app.tenants AS t ON t.id = m.tenant_id
        WHERE t.archived_at IS NULL
          AND m.stale_due_at IS NOT NULL
          AND m.stale_due_at <= now()
          AND (m.lease_until IS NULL OR m.lease_until <= now())
        ORDER BY m.stale_due_at ASC, m.id ASC
        LIMIT least(greatest(coalesce(p_limit, 0), 0), 500)
        FOR NO KEY UPDATE OF m SKIP LOCKED
    )
    UPDATE app.monitor_states AS m
    SET lease_until = now() + interval '5 minutes'
    FROM due
    WHERE m.tenant_id = due.tenant_id AND m.id = due.id
    RETURNING m.tenant_id, m.id
$fn$;

-- ---------------------------------------------------------------------------------------------------------
-- 7. Cross-tenant super_admin alert views (MT-35, MT-36, MT-44, MT-94, MT-133)
-- ---------------------------------------------------------------------------------------------------------

CREATE FUNCTION app.x_sa_alerts(
    p_operator_id uuid,
    p_tenant_id uuid,
    p_site_id uuid,
    p_device_id uuid,
    p_state text,
    p_status text,
    p_severity text,
    p_kind text,
    p_after_opened_at timestamptz,
    p_after_id uuid,
    p_limit integer
)
    RETURNS TABLE (
        id uuid,
        tenant_id uuid,
        tenant_name text,
        site_id uuid,
        site_name text,
        device_id uuid,
        device_hostname text,
        kind text,
        severity text,
        state text,
        flapping boolean,
        flapping_since timestamptz,
        observation_stale boolean,
        observation_stale_at timestamptz,
        title text,
        occurrences integer,
        reopen_count integer,
        opened_at timestamptz,
        last_seen_at timestamptz,
        acknowledged_by uuid,
        acknowledged_at timestamptz,
        resolved_at timestamptz,
        resolved_reason text,
        last_event_id uuid,
        last_event_seq bigint,
        version bigint,
        offline_member_count bigint
    )
    LANGUAGE plpgsql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
DECLARE
    v_limit integer := least(greatest(coalesce(p_limit, 0), 0), 201);
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM app.operators AS o
        WHERE o.id = p_operator_id
          AND o.is_super_admin
          AND o.disabled_at IS NULL
    ) THEN
        RAISE EXCEPTION 'super_admin required' USING ERRCODE = '42501';
    END IF;

    IF p_state IS NOT NULL AND p_state NOT IN ('open', 'acknowledged', 'resolved') THEN
        RAISE EXCEPTION 'invalid state filter' USING ERRCODE = '22023';
    END IF;
    IF p_status IS NOT NULL AND p_status NOT IN ('open', 'acknowledged', 'suppressed', 'resolved') THEN
        RAISE EXCEPTION 'invalid status filter' USING ERRCODE = '22023';
    END IF;
    IF p_severity IS NOT NULL AND p_severity NOT IN ('info', 'warning', 'high', 'critical') THEN
        RAISE EXCEPTION 'invalid severity filter' USING ERRCODE = '22023';
    END IF;
    IF p_kind IS NOT NULL AND p_kind !~ '^[a-z][a-z0-9_.]{0,63}$' THEN
        RAISE EXCEPTION 'invalid kind filter' USING ERRCODE = '22023';
    END IF;
    IF (p_after_opened_at IS NULL) <> (p_after_id IS NULL) THEN
        RAISE EXCEPTION 'cursor requires both opened_at and id' USING ERRCODE = '22023';
    END IF;
    IF p_after_opened_at IS NOT NULL AND NOT isfinite(p_after_opened_at) THEN
        RAISE EXCEPTION 'cursor timestamp must be finite' USING ERRCODE = '22023';
    END IF;

    IF p_tenant_id IS NOT NULL AND NOT EXISTS (
        SELECT 1
        FROM app.tenants AS t
        WHERE t.id = p_tenant_id AND t.archived_at IS NULL
    ) THEN
        RAISE EXCEPTION 'scope not found' USING ERRCODE = 'P0002';
    END IF;

    IF p_site_id IS NOT NULL AND NOT EXISTS (
        SELECT 1
        FROM app.sites AS s
        JOIN app.tenants AS t ON t.id = s.tenant_id
        WHERE s.id = p_site_id
          AND t.archived_at IS NULL
          AND (p_tenant_id IS NULL OR s.tenant_id = p_tenant_id)
    ) THEN
        RAISE EXCEPTION 'scope not found' USING ERRCODE = 'P0002';
    END IF;

    IF p_device_id IS NOT NULL AND NOT EXISTS (
        SELECT 1
        FROM app.devices AS d
        JOIN app.tenants AS t ON t.id = d.tenant_id
        WHERE d.id = p_device_id
          AND t.archived_at IS NULL
          AND (p_tenant_id IS NULL OR d.tenant_id = p_tenant_id)
          AND (p_site_id IS NULL OR d.site_id = p_site_id)
    ) THEN
        RAISE EXCEPTION 'scope not found' USING ERRCODE = 'P0002';
    END IF;

    RETURN QUERY
    SELECT
        a.id,
        a.tenant_id,
        t.name AS tenant_name,
        coalesce(a.site_id, d.site_id) AS site_id,
        s.name AS site_name,
        a.device_id,
        d.hostname AS device_hostname,
        a.kind,
        a.severity,
        a.state,
        a.flapping,
        a.flapping_since,
        a.observation_stale,
        a.observation_stale_at,
        a.title,
        a.occurrences,
        a.reopen_count,
        a.opened_at,
        a.last_seen_at,
        a.acknowledged_by,
        a.acknowledged_at,
        a.resolved_at,
        a.resolved_reason,
        a.last_event_id,
        a.last_event_seq,
        a.version,
        CASE
            WHEN a.kind = 'device_offline' THEN (
                SELECT count(*)::bigint
                FROM app.site_offline_members AS m
                WHERE m.tenant_id = a.tenant_id
                  AND m.alert_id = a.id
                  AND m.recovered_at IS NULL
            )
            ELSE 0::bigint
        END AS offline_member_count
    FROM app.alerts AS a
    JOIN app.tenants AS t ON t.id = a.tenant_id
    LEFT JOIN app.devices AS d ON d.tenant_id = a.tenant_id AND d.id = a.device_id
    LEFT JOIN app.sites AS s ON s.tenant_id = a.tenant_id AND s.id = coalesce(a.site_id, d.site_id)
    WHERE t.archived_at IS NULL
      AND (p_tenant_id IS NULL OR a.tenant_id = p_tenant_id)
      AND (p_site_id IS NULL OR coalesce(a.site_id, d.site_id) = p_site_id)
      AND (p_device_id IS NULL OR a.device_id = p_device_id)
      AND (p_state IS NULL OR a.state = p_state)
      AND (
          p_status IS NULL
          OR (p_status = 'open' AND a.state = 'open' AND NOT a.flapping)
          OR (p_status = 'acknowledged' AND a.state = 'acknowledged' AND NOT a.flapping)
          OR (p_status = 'suppressed' AND a.state <> 'resolved' AND a.flapping)
          OR (p_status = 'resolved' AND a.state = 'resolved')
      )
      AND (p_severity IS NULL OR a.severity = p_severity)
      AND (p_kind IS NULL OR a.kind = p_kind)
      AND (
          p_after_opened_at IS NULL
          OR (a.opened_at, a.id) < (p_after_opened_at, p_after_id)
      )
    ORDER BY a.opened_at DESC, a.id DESC
    LIMIT v_limit;
END
$fn$;

CREATE FUNCTION app.x_sa_alert_totals(
    p_operator_id uuid,
    p_tenant_id uuid,
    p_site_id uuid,
    p_device_id uuid,
    p_severity text,
    p_kind text
)
    RETURNS TABLE (
        open_count bigint,
        acknowledged_count bigint,
        suppressed_count bigint,
        resolved_count bigint
    )
    LANGUAGE plpgsql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM app.operators AS o
        WHERE o.id = p_operator_id
          AND o.is_super_admin
          AND o.disabled_at IS NULL
    ) THEN
        RAISE EXCEPTION 'super_admin required' USING ERRCODE = '42501';
    END IF;

    IF p_severity IS NOT NULL AND p_severity NOT IN ('info', 'warning', 'high', 'critical') THEN
        RAISE EXCEPTION 'invalid severity filter' USING ERRCODE = '22023';
    END IF;
    IF p_kind IS NOT NULL AND p_kind !~ '^[a-z][a-z0-9_.]{0,63}$' THEN
        RAISE EXCEPTION 'invalid kind filter' USING ERRCODE = '22023';
    END IF;

    IF p_tenant_id IS NOT NULL AND NOT EXISTS (
        SELECT 1
        FROM app.tenants AS t
        WHERE t.id = p_tenant_id AND t.archived_at IS NULL
    ) THEN
        RAISE EXCEPTION 'scope not found' USING ERRCODE = 'P0002';
    END IF;

    IF p_site_id IS NOT NULL AND NOT EXISTS (
        SELECT 1
        FROM app.sites AS s
        JOIN app.tenants AS t ON t.id = s.tenant_id
        WHERE s.id = p_site_id
          AND t.archived_at IS NULL
          AND (p_tenant_id IS NULL OR s.tenant_id = p_tenant_id)
    ) THEN
        RAISE EXCEPTION 'scope not found' USING ERRCODE = 'P0002';
    END IF;

    IF p_device_id IS NOT NULL AND NOT EXISTS (
        SELECT 1
        FROM app.devices AS d
        JOIN app.tenants AS t ON t.id = d.tenant_id
        WHERE d.id = p_device_id
          AND t.archived_at IS NULL
          AND (p_tenant_id IS NULL OR d.tenant_id = p_tenant_id)
          AND (p_site_id IS NULL OR d.site_id = p_site_id)
    ) THEN
        RAISE EXCEPTION 'scope not found' USING ERRCODE = 'P0002';
    END IF;

    RETURN QUERY
    SELECT
        count(*) FILTER (WHERE a.state = 'open' AND NOT a.flapping)::bigint AS open_count,
        count(*) FILTER (WHERE a.state = 'acknowledged' AND NOT a.flapping)::bigint AS acknowledged_count,
        count(*) FILTER (WHERE a.state <> 'resolved' AND a.flapping)::bigint AS suppressed_count,
        count(*) FILTER (WHERE a.state = 'resolved')::bigint AS resolved_count
    FROM app.alerts AS a
    JOIN app.tenants AS t ON t.id = a.tenant_id
    LEFT JOIN app.devices AS d ON d.tenant_id = a.tenant_id AND d.id = a.device_id
    WHERE t.archived_at IS NULL
      AND (p_tenant_id IS NULL OR a.tenant_id = p_tenant_id)
      AND (p_site_id IS NULL OR coalesce(a.site_id, d.site_id) = p_site_id)
      AND (p_device_id IS NULL OR a.device_id = p_device_id)
      AND (p_severity IS NULL OR a.severity = p_severity)
      AND (p_kind IS NULL OR a.kind = p_kind);
END
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
    signature text;
BEGIN
    FOREACH signature IN ARRAY ARRAY[
        'app.x_due_alert_delivery(integer)',
        'app.x_due_offline_sites(integer)',
        'app.x_due_stale_monitors(integer)',
        'app.x_sa_alerts(uuid,uuid,uuid,uuid,text,text,text,text,timestamptz,uuid,integer)',
        'app.x_sa_alert_totals(uuid,uuid,uuid,uuid,text,text)'
    ]
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', signature, web);
    END LOOP;
END
$do$;
