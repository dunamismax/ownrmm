-- MT-135.5, Q-257. Earlier deliveries did not record which route settings were used.
ALTER TABLE app.alert_routes
    ADD COLUMN route_revision bigint NOT NULL DEFAULT 1 CHECK (route_revision > 0);
ALTER TABLE app.alert_deliveries
    ADD COLUMN group_route_revision bigint CHECK (group_route_revision > 0);

-- Nearest boundary in either direction, including suppressed transitions (AL-17.2).
CREATE INDEX alert_events_cycle_boundary ON app.alert_events (tenant_id, alert_id, seq)
    WHERE event_kind IN ('opened', 'reopened', 'recovered', 'resolved');
