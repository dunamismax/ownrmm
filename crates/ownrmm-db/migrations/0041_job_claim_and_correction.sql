-- Migration 41: per-job agent finalization tracking and unreadable-secret retry backoff (`docs/spec/protocol.md`,
-- `PR-83`, `PR-145`, `PR-148`, `PR-156`, `PR-157`; `D-4`, `TM-56`).
--
-- Forward-only and additive: two nullable `timestamptz` columns on `app.jobs`, null in every existing row.
-- - `agent_finalized_at`: first timestamp at which the agent itself reported a final state (via final duplicate
--   `job.ack` or `job.result`), so late same-label `cancelled`/`expired` reports over server-ended jobs emit
--   exactly one correction audit marker without double-reporting on `job.ack` -> `job.result`.
-- - `secret_retry_after`: temporary per-job backoff when a queued job's sealed secret cannot be opened during
--   claim, allowing bounded claim passes to make forward progress past arbitrarily many unreadable jobs while
--   leaving `x_due_job_expiry` (`PR-84`) and `x_waiting_job_tenants` (`MT-157`) untouched.

ALTER TABLE app.jobs
    ADD COLUMN agent_finalized_at timestamptz,
    ADD COLUMN secret_retry_after timestamptz;
