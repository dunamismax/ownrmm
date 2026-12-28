-- Migration 42: per-event notification hold (`alert_events.notify_after`) and site-offline open-incident
-- count-divergence sweep reconciliation (`docs/spec/alerting.md`, `AL-6.3`, `AL-17.2`, `AL-29.2`;
-- `docs/spec/multi-tenancy.md`, `MT-130.3`, `MT-131.3`, `MT-131.4`, `MT-132.2`; `D-4`, `TM-56`).
--
-- Forward-only and additive:
-- - `app.alert_events.notify_after`: nullable `timestamptz` (NULL = immediately eligible; set on `opened` /
--   `reopened` when `coalesce_ms > 0` and `notify_eligible = true`). `app.alert_events` stays strictly
--   append-only (`MT-20`, `catalog::mt_78`).
-- - `app.x_due_offline_sites(integer)`: signature-preserving `CREATE OR REPLACE` update preserving `0016`'s
--   `agent_removed_at` exclusion (`MT-142`) and adding Condition 3(b) count-divergence reconciliation so open
--   `device_offline` incidents downgrade promptly when synchronous member closure (revocation, confirmed
--   uninstall, or site move) leaves `>= 1` offline device remaining.

ALTER TABLE app.alert_events
    ADD COLUMN notify_after timestamptz;

CREATE OR REPLACE FUNCTION app.x_due_offline_sites(p_limit integer)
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
                    AND d.agent_removed_at IS NULL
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
                        OR d.agent_removed_at IS NOT NULL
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
                        OR coalesce(a.detail->>'offline_device_count', '') <> (
                            SELECT count(*)::text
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

DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    EXECUTE format('REVOKE ALL ON FUNCTION app.x_due_offline_sites(integer) FROM PUBLIC');
    EXECUTE format('GRANT EXECUTE ON FUNCTION app.x_due_offline_sites(integer) TO %I', web);
END
$do$;
