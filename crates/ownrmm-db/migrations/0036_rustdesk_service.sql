-- What a PC says of its RustDesk service, and why it could not say its ID (`docs/spec/multi-tenancy.md`, `MT-270`;
-- `docs/spec/protocol.md`, `PR-311`, `PR-312`; `P4.1a`).
--
-- Forward-only, and additive: both are null in every row there is, and stay so for an agent that does not say them. A server
-- that knows nothing of this goes on as before. If one is put back in place, it writes an ID and leaves a problem from before
-- beside it. So no constraint forbids the two together, and the reader takes the ID.

ALTER TABLE app.device_remote_access_observations
    ADD COLUMN rustdesk_service_state text,
    ADD COLUMN rustdesk_client_id_problem text,
    ADD CONSTRAINT device_remote_access_observations_service_state CHECK (
        rustdesk_service_state IS NULL
        OR rustdesk_service_state IN (
            'not_registered', 'running', 'stopped', 'start_pending', 'stop_pending', 'paused', 'unknown'
        )
    ),
    ADD CONSTRAINT device_remote_access_observations_client_id_problem CHECK (
        rustdesk_client_id_problem IS NULL
        OR rustdesk_client_id_problem IN ('no_service', 'not_trusted', 'no_answer', 'not_canonical')
    );
