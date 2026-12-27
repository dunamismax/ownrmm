-- Migration 39: `backup.v2` fixed error categories and zero free text (`docs/spec/multi-tenancy.md`, `MT-220`;
-- `docs/spec/protocol.md`, `PR-260` to `PR-262`; `docs/spec/backup-monitoring.md`, `BK-6`, `BK-11` to `BK-13`;
-- `P4.2a`, `D-19`, `Q-247`, `PR-149`, `TM-56`).
--
-- Forward-only cleanup and CHECK constraint: deletes any pre-repair `backup.v1` development rows so no legacy job
-- names or free-form error text remain on disk, closes the deploy-handover write window against pre-0039 servers, and
-- leaves `device_backup_reports_v2_no_free_text` as the `pg_catalog` witness checked by `Db::check_candidate_readiness`.

DELETE FROM app.device_backup_reports;

ALTER TABLE app.device_backup_reports
    ADD CONSTRAINT device_backup_reports_v2_no_free_text CHECK (
        NOT coalesce(
            jsonb_path_exists(
                report,
                '$.installations[*].jobs[*] ? (exists(@.name) || exists(@.name_withheld) || exists(@.last_error.text) || (exists(@.last_error) && @.last_error.type() != "null" && !(exists(@.last_error.category) && @.last_error.category.type() == "string")))'
            ),
            true
        )
    );
