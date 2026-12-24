-- Migration 23: why the check of a signature refused a job (`docs/spec/multi-tenancy.md`, `MT-167`;
-- `docs/spec/protocol.md`, `PR-204`, `PR-205`; `P4.6c1`).
--
-- Forward-only and additive (`D-4`): two columns that are null for every row there is. A server that knows nothing of
-- them goes on as before.

-- Both are the device's own words: names that decide nothing.
ALTER TABLE app.jobs
    ADD COLUMN check_reason text,
    ADD COLUMN check_detail text,
    ADD CONSTRAINT jobs_check_names CHECK (
        (check_reason IS NULL OR check_reason ~ '^[a-z_]{1,32}$')
        AND (check_detail IS NULL OR (check_reason IS NOT NULL AND check_detail ~ '^[a-z_]{1,32}$'))
    );
