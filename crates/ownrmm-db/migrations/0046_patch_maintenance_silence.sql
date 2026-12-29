-- Migration 46: planned patch maintenance alert silencing (`P3.2` criterion 1;
-- `docs/spec/alerting.md`, `AL-21.1` to `AL-21.6`, `AL-29.2`;
-- `docs/spec/patching.md`, `WU-99`; `docs/spec/multi-tenancy.md`, `MT-130.1`, `MT-131.3`, `MT-131.4`).
--
-- Forward-only and strictly additive (`D-4`):
-- - Adds nullable `app.alerts.maintenance_silenced_until timestamptz` (default NULL) constrained strictly
--   to `kind = 'device_offline'` so non-availability alerts (Defender, local admin, disk, service,
--   remote access, etc.) can never carry a maintenance silence.
-- - Intentionally omits `state <> 'resolved'` from the CHECK constraint so a pre-`0046` writer rolling
--   back can still resolve an alert without a `23514` check violation.

ALTER TABLE app.alerts
    ADD COLUMN maintenance_silenced_until timestamptz,
    ADD CONSTRAINT alerts_maintenance_silenced_until_kind CHECK (
        maintenance_silenced_until IS NULL OR kind = 'device_offline'
    );
