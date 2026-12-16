-- Additive per-tenant policy cascade revision counter (MT-117, P2.5a).
-- Zero-downtime safe: pre-P2.5a releases insert explicit columns and receive DEFAULT 0,
-- and existing SELECT queries list explicit columns.
ALTER TABLE app.tenants
    ADD COLUMN policy_revision bigint NOT NULL DEFAULT 0,
    ADD CONSTRAINT tenants_policy_revision_range CHECK (policy_revision BETWEEN 0 AND 9007199254740991);
