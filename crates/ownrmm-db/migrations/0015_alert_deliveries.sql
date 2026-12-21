-- Outbound alert delivery queue, retry state, permanent-failure visibility, and cross-tenant attempt sweep
-- (`P2.6d`; docs/spec/alerting.md AL-22 to AL-30; docs/spec/multi-tenancy.md MT-9, MT-13, MT-16, MT-29,
-- MT-31, MT-35, MT-36, MT-41, MT-93, MT-95, MT-135 to MT-137).

-- ---------------------------------------------------------------------------------------------------------
-- 1. Expand app.alert_routes, app.alerts, and app.alert_events (expand-and-contract safe, MT-135.1, MT-135.2)
-- ---------------------------------------------------------------------------------------------------------

ALTER TABLE app.alert_routes
    ADD COLUMN last_delivery_status text,
    ADD COLUMN last_delivery_at timestamptz,
    ADD COLUMN last_permanent_failure_at timestamptz,
    ADD COLUMN consecutive_failures integer NOT NULL DEFAULT 0,
    ADD COLUMN permanent_failure_count integer NOT NULL DEFAULT 0,
    ADD COLUMN last_error_code text,
    ADD COLUMN last_error_summary text;

ALTER TABLE app.alert_routes
    ADD CONSTRAINT alert_routes_last_delivery_status_check
        CHECK (
            last_delivery_status IS NULL
            OR last_delivery_status IN ('delivered', 'retrying', 'permanent_failure')
        ),
    ADD CONSTRAINT alert_routes_failure_counts_non_negative
        CHECK (consecutive_failures >= 0 AND permanent_failure_count >= 0),
    ADD CONSTRAINT alert_routes_permanent_failure_time_shape
        CHECK ((permanent_failure_count > 0) = (last_permanent_failure_at IS NOT NULL)),
    ADD CONSTRAINT alert_routes_last_error_code_form
        CHECK (last_error_code IS NULL OR last_error_code ~ '^[a-z][a-z0-9_]{0,63}$'),
    ADD CONSTRAINT alert_routes_last_error_summary_length
        CHECK (last_error_summary IS NULL OR octet_length(last_error_summary) BETWEEN 1 AND 256),
    ADD CONSTRAINT alert_routes_last_error_pair
        CHECK ((last_error_code IS NULL) = (last_error_summary IS NULL)),
    ADD CONSTRAINT alert_routes_delivered_clean
        CHECK (
            NOT (
                last_delivery_status = 'delivered'
                AND (last_error_code IS NOT NULL OR last_error_summary IS NOT NULL)
            )
        );

ALTER TABLE app.alerts
    ADD COLUMN delivery_permanent_failures integer NOT NULL DEFAULT 0;

ALTER TABLE app.alerts
    ADD CONSTRAINT alerts_delivery_permanent_failures_non_negative
        CHECK (delivery_permanent_failures >= 0);

ALTER TABLE app.alert_events
    ADD CONSTRAINT alert_events_tenant_alert_id_key UNIQUE (tenant_id, alert_id, id);

-- ---------------------------------------------------------------------------------------------------------
-- 2. Per-route alert delivery queue and outcome history (app.alert_deliveries, MT-9, MT-13, MT-16, MT-135.3)
-- ---------------------------------------------------------------------------------------------------------

CREATE TABLE app.alert_deliveries (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    alert_id uuid NOT NULL,
    alert_event_id uuid NOT NULL,
    alert_route_id uuid NOT NULL,
    status text NOT NULL DEFAULT 'pending',
    attempt_count integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 5,
    rate_limit_deferrals integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz,
    lease_until timestamptz,
    last_http_status smallint,
    last_error_code text,
    last_error_summary text,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    completed_at timestamptz,
    CONSTRAINT alert_deliveries_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT alert_deliveries_event_route_key UNIQUE (tenant_id, alert_event_id, alert_route_id),
    CONSTRAINT alert_deliveries_alert_fkey
        FOREIGN KEY (tenant_id, alert_id) REFERENCES app.alerts (tenant_id, id),
    CONSTRAINT alert_deliveries_event_fkey
        FOREIGN KEY (tenant_id, alert_id, alert_event_id) REFERENCES app.alert_events (tenant_id, alert_id, id),
    CONSTRAINT alert_deliveries_route_fkey
        FOREIGN KEY (tenant_id, alert_route_id) REFERENCES app.alert_routes (tenant_id, id),
    CONSTRAINT alert_deliveries_status_check
        CHECK (status IN ('pending', 'retrying', 'delivered', 'permanent_failure', 'cancelled')),
    CONSTRAINT alert_deliveries_counts_range
        CHECK (
            attempt_count >= 0
            AND max_attempts BETWEEN 1 AND 10
            AND attempt_count <= max_attempts
            AND rate_limit_deferrals >= 0
        ),
    CONSTRAINT alert_deliveries_http_status_range
        CHECK (last_http_status IS NULL OR last_http_status BETWEEN 100 AND 599),
    CONSTRAINT alert_deliveries_error_code_form
        CHECK (last_error_code IS NULL OR last_error_code ~ '^[a-z][a-z0-9_]{0,63}$'),
    CONSTRAINT alert_deliveries_error_summary_length
        CHECK (last_error_summary IS NULL OR octet_length(last_error_summary) BETWEEN 1 AND 256),
    CONSTRAINT alert_deliveries_error_pair
        CHECK ((last_error_code IS NULL) = (last_error_summary IS NULL)),
    CONSTRAINT alert_deliveries_pending_initial
        CHECK (
            status <> 'pending'
            OR (attempt_count = 0 AND rate_limit_deferrals = 0 AND last_error_code IS NULL)
        ),
    CONSTRAINT alert_deliveries_active_schedule
        CHECK ((status IN ('pending', 'retrying')) = (next_attempt_at IS NOT NULL)),
    CONSTRAINT alert_deliveries_terminal_completed
        CHECK ((status IN ('delivered', 'permanent_failure', 'cancelled')) = (completed_at IS NOT NULL)),
    CONSTRAINT alert_deliveries_terminal_no_lease
        CHECK (NOT (status IN ('delivered', 'permanent_failure', 'cancelled') AND lease_until IS NOT NULL)),
    CONSTRAINT alert_deliveries_delivered_clean
        CHECK (NOT (status = 'delivered' AND (last_error_code IS NOT NULL OR last_error_summary IS NOT NULL))),
    CONSTRAINT alert_deliveries_permanent_has_error
        CHECK (NOT (status = 'permanent_failure' AND (last_error_code IS NULL OR last_error_summary IS NULL)))
);

CREATE INDEX alert_deliveries_due
    ON app.alert_deliveries (next_attempt_at, id)
    WHERE status IN ('pending', 'retrying');
CREATE INDEX alert_deliveries_tenant_active
    ON app.alert_deliveries (tenant_id, created_at)
    WHERE status IN ('pending', 'retrying');
CREATE INDEX alert_deliveries_tenant_alert
    ON app.alert_deliveries (tenant_id, alert_id, created_at DESC, id DESC);
CREATE INDEX alert_deliveries_tenant_route_status
    ON app.alert_deliveries (tenant_id, alert_route_id, status, updated_at DESC, id DESC);

-- ---------------------------------------------------------------------------------------------------------
-- 3. Row-level security (MT-29, MT-31)
-- ---------------------------------------------------------------------------------------------------------

DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    ALTER TABLE app.alert_deliveries ENABLE ROW LEVEL SECURITY;
    EXECUTE format(
        'CREATE POLICY tenant_isolation ON app.alert_deliveries FOR ALL TO %I '
        'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
        web
    );
END
$do$;

-- ---------------------------------------------------------------------------------------------------------
-- 4. Cross-tenant alert delivery attempt sweep (MT-35, MT-36, MT-41, MT-93, MT-137)
-- ---------------------------------------------------------------------------------------------------------

CREATE FUNCTION app.x_due_alert_delivery_attempts(p_limit integer)
    RETURNS TABLE (tenant_id uuid, id uuid)
    LANGUAGE sql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    WITH due AS MATERIALIZED (
        SELECT d.tenant_id, d.id
        FROM app.alert_deliveries AS d
        JOIN app.tenants AS t ON t.id = d.tenant_id
        WHERE d.status IN ('pending', 'retrying')
          AND d.next_attempt_at IS NOT NULL
          AND d.next_attempt_at <= now()
          AND (d.lease_until IS NULL OR d.lease_until <= now())
          AND t.archived_at IS NULL
        ORDER BY d.next_attempt_at, d.id
        LIMIT least(greatest(coalesce(p_limit, 0), 0), 500)
        FOR NO KEY UPDATE OF d SKIP LOCKED
    )
    UPDATE app.alert_deliveries AS d
    SET lease_until = now() + interval '5 minutes'
    FROM due
    WHERE d.tenant_id = due.tenant_id AND d.id = due.id
    RETURNING d.tenant_id, d.id
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    REVOKE ALL ON FUNCTION app.x_due_alert_delivery_attempts(integer) FROM PUBLIC;
    EXECUTE format('GRANT EXECUTE ON FUNCTION app.x_due_alert_delivery_attempts(integer) TO %I', web);
END
$do$;
