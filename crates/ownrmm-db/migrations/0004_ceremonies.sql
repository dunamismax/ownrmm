-- Migration 4: setup tokens, ceremonies, and what a passkey's record was missing.
--
-- Built from docs/spec/operator-accounts.md (OA-6, OA-10 to OA-19, OA-25 to OA-27, OA-78) and
-- docs/spec/multi-tenancy.md (MT-10, MT-95). docs/schema.md explains every table and index.
--
-- Both tables belong to the platform (MT-10): no tenant_id and no row-level security.
--
-- Never edit this file once it has been applied anywhere: add a new migration (AGENTS.md, section 8).

-- A passkey's backup flags (OA-6, OA-53). BE is set once, when the credential is made; BS may change at
-- each use. BS without BE is a combination WebAuthn does not allow. No function wrote this table before
-- this migration, so the default is for form only, and is dropped at once.
ALTER TABLE app.operator_passkeys
    ADD COLUMN backup_eligible boolean NOT NULL DEFAULT false,
    ADD COLUMN backup_state boolean NOT NULL DEFAULT false;
ALTER TABLE app.operator_passkeys
    ALTER COLUMN backup_eligible DROP DEFAULT,
    ALTER COLUMN backup_state DROP DEFAULT,
    ADD CONSTRAINT operator_passkeys_backup_flags CHECK (backup_eligible OR NOT backup_state),
    -- A label is 1 to 64 bytes (OA-37), and the counter is the four bytes of authenticator data (OA-50).
    DROP CONSTRAINT operator_passkeys_label_length,
    ADD CONSTRAINT operator_passkeys_label_length CHECK (octet_length(label) BETWEEN 1 AND 64),
    DROP CONSTRAINT operator_passkeys_sign_count_range,
    ADD CONSTRAINT operator_passkeys_sign_count_range CHECK (sign_count BETWEEN 0 AND 4294967295);

-- What a ceremony's composite foreign key points at: a ceremony of a session is its operator's (OA-12).
ALTER TABLE app.sessions ADD CONSTRAINT sessions_id_operator_key UNIQUE (id, operator_id);

-- A setup token is only ever compared, so only its SHA-256 is stored (OA-25). A row is never removed: a
-- token that is spent or replaced stays, so that a refusal can say which (OA-28).
CREATE TABLE app.operator_setup_tokens (
    id uuid PRIMARY KEY,
    operator_id uuid NOT NULL REFERENCES app.operators (id),
    token_sha256 bytea NOT NULL,
    -- Nobody, for `ownrmm-cli` (OA-34).
    issued_by uuid REFERENCES app.operators (id),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    spent_at timestamptz,
    replaced_at timestamptz,
    CONSTRAINT operator_setup_tokens_token_key UNIQUE (token_sha256),
    CONSTRAINT operator_setup_tokens_id_operator_key UNIQUE (id, operator_id),
    CONSTRAINT operator_setup_tokens_token_length CHECK (octet_length(token_sha256) = 32),
    CONSTRAINT operator_setup_tokens_expiry_after_issue CHECK (expires_at > issued_at),
    CONSTRAINT operator_setup_tokens_one_end CHECK (spent_at IS NULL OR replaced_at IS NULL)
);
-- At most one token of an operator is neither spent nor replaced (OA-26, OA-78).
CREATE UNIQUE INDEX operator_setup_tokens_one_live ON app.operator_setup_tokens (operator_id)
    WHERE spent_at IS NULL AND replaced_at IS NULL;
CREATE INDEX operator_setup_tokens_operator ON app.operator_setup_tokens (operator_id);

-- What the server remembers between the two requests of a ceremony (OA-10). The purpose fixes what a row is
-- bound to and what it carries, and the constraints hold each combination. A challenge is not a secret and is
-- stored as it is (OA-15); the browser's cookie is stored as its SHA-256 (OA-17); a pending seed is sealed for
-- this row, and a pending password is an Argon2id hash (OA-18).
CREATE TABLE app.ceremonies (
    id uuid PRIMARY KEY,
    purpose text NOT NULL,
    challenge bytea,
    browser_sha256 bytea NOT NULL,
    session_id uuid,
    operator_id uuid REFERENCES app.operators (id),
    setup_token_id uuid,
    begun_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    candidate_credential_id bytea,
    candidate_public_key bytea,
    candidate_sign_count bigint,
    candidate_backup_eligible boolean,
    candidate_backup_state boolean,
    candidate_label text,
    pending_seed_sealed bytea,
    pending_seed_key_version integer,
    pending_password_hash text,
    CONSTRAINT ceremonies_challenge_key UNIQUE (challenge),
    CONSTRAINT ceremonies_session_fkey FOREIGN KEY (session_id, operator_id)
        REFERENCES app.sessions (id, operator_id),
    CONSTRAINT ceremonies_setup_token_fkey FOREIGN KEY (setup_token_id, operator_id)
        REFERENCES app.operator_setup_tokens (id, operator_id),
    CONSTRAINT ceremonies_purpose CHECK (
        purpose IN ('sign_in', 'step_up', 'passkey_register', 'passkey_confirm', 'setup_register',
                    'setup_confirm', 'setup_password', 'totp_replace')
    ),
    -- The two purposes that prove a TOTP seed use no WebAuthn and have no challenge.
    CONSTRAINT ceremonies_challenge CHECK (
        (purpose IN ('setup_password', 'totp_replace')) = (challenge IS NULL)
        AND (challenge IS NULL OR octet_length(challenge) = 32)
    ),
    CONSTRAINT ceremonies_browser_length CHECK (octet_length(browser_sha256) = 32),
    -- OA-12: the session where there is one, the setup token for the three setup purposes, and the operator
    -- for every purpose but `sign_in`.
    CONSTRAINT ceremonies_binding CHECK (
        (session_id IS NOT NULL) = (purpose IN ('step_up', 'passkey_register', 'passkey_confirm', 'totp_replace'))
        AND (setup_token_id IS NOT NULL) = (purpose IN ('setup_register', 'setup_confirm', 'setup_password'))
        AND (operator_id IS NOT NULL) = (purpose <> 'sign_in')
    ),
    CONSTRAINT ceremonies_expiry_after_beginning CHECK (expires_at > begun_at),
    -- OA-18: a candidate for the two purposes that confirm one, whole or not at all.
    CONSTRAINT ceremonies_candidate CHECK (
        (purpose IN ('passkey_confirm', 'setup_confirm')) = (candidate_credential_id IS NOT NULL)
        AND num_nonnulls(candidate_credential_id, candidate_public_key, candidate_sign_count,
                         candidate_backup_eligible, candidate_backup_state, candidate_label) IN (0, 6)
    ),
    CONSTRAINT ceremonies_candidate_form CHECK (
        candidate_credential_id IS NULL
        OR (octet_length(candidate_credential_id) BETWEEN 1 AND 1023
            AND octet_length(candidate_public_key) BETWEEN 1 AND 1024
            AND candidate_sign_count BETWEEN 0 AND 4294967295
            AND octet_length(candidate_label) BETWEEN 1 AND 64
            AND (candidate_backup_eligible OR NOT candidate_backup_state))
    ),
    -- OA-18: a sealed pending seed for the two purposes that prove one, and with it a password's hash for
    -- `setup_password` alone.
    CONSTRAINT ceremonies_pending CHECK (
        (purpose IN ('setup_password', 'totp_replace')) = (pending_seed_sealed IS NOT NULL)
        AND (pending_seed_sealed IS NOT NULL) = (pending_seed_key_version IS NOT NULL)
        AND (purpose = 'setup_password') = (pending_password_hash IS NOT NULL)
    ),
    CONSTRAINT ceremonies_pending_form CHECK (
        (pending_seed_sealed IS NULL
            OR (octet_length(pending_seed_sealed) BETWEEN 28 AND 512 AND pending_seed_key_version >= 1))
        AND (pending_password_hash IS NULL
            OR (pending_password_hash LIKE '$argon2id$%' AND octet_length(pending_password_hash) BETWEEN 32 AND 512))
    )
);
-- OA-16's bounds are counted for one session, one setup token or one browser, and one purpose.
CREATE INDEX ceremonies_session_purpose ON app.ceremonies (session_id, purpose, begun_at)
    WHERE session_id IS NOT NULL;
CREATE INDEX ceremonies_setup_token_purpose ON app.ceremonies (setup_token_id, purpose, begun_at)
    WHERE setup_token_id IS NOT NULL;
CREATE INDEX ceremonies_browser_sign_in ON app.ceremonies (browser_sha256, begun_at) WHERE purpose = 'sign_in';
-- The oldest of those that have no session, for the bound on how many the server holds.
CREATE INDEX ceremonies_without_session ON app.ceremonies (begun_at, id) WHERE session_id IS NULL;
-- Those that are no longer open, for the cleanup.
CREATE INDEX ceremonies_expiry ON app.ceremonies (expires_at);

DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    -- A setup token's row is never removed through the server.
    EXECUTE format('REVOKE DELETE ON app.operator_setup_tokens FROM %I', web);
END
$do$;
