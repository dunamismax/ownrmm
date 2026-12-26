-- Migration 33: the record of the interactive terminals (`docs/spec/multi-tenancy.md`, `MT-160`, `MT-161`;
-- `docs/spec/terminal.md`, `RT-39`, `RT-42`, `RT-48`; `P4.3c`).
--
-- Forward-only and additive (`D-4`): one table and one function that only reads. A server that knows nothing of them goes on
-- as before.

-- One row for each terminal. It holds nothing that was typed or printed, no session, no address and no size (`RT-40`). A row
-- is made open and ended once.
CREATE TABLE app.terminals (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES app.tenants (id),
    device_id uuid NOT NULL,
    operator_id uuid NOT NULL REFERENCES app.operators (id),
    shell text NOT NULL,
    -- The epoch of the server that opened it (`MT-40`).
    epoch bigint NOT NULL,
    opened_at timestamptz NOT NULL,
    ended_at timestamptz,
    end_reason text,
    -- The agent's own reason, with `refused` only.
    end_detail text,
    exit_code bigint,
    tree_left_at timestamptz,
    CONSTRAINT terminals_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT terminals_device_fkey FOREIGN KEY (tenant_id, device_id) REFERENCES app.devices (tenant_id, id),
    CONSTRAINT terminals_shell CHECK (shell IN ('powershell', 'cmd')),
    CONSTRAINT terminals_epoch CHECK (epoch BETWEEN 1 AND 9007199254740991),
    -- The list of `RT-48`.
    CONSTRAINT terminals_reason CHECK (
        end_reason IN (
            'operator_closed', 'browser_lost', 'exited', 'idle', 'life_over', 'lease_expired', 'failed', 'agent_stopping',
            'suspended', 'server_error', 'protocol_error', 'agent_lost', 'refused', 'no_answer', 'server_stopping',
            'server_restart', 'operator_changed', 'signed_out', 'session_expired', 'role_lost', 'terminals_disabled',
            'signed_mode', 'tenant_archived', 'device_revoked', 'agent_removed'
        )
    ),
    CONSTRAINT terminals_end CHECK (
        (ended_at IS NULL) = (end_reason IS NULL)
        -- Written so that a row without a reason fails them, and does not pass with NULL.
        AND (end_detail IS NULL OR (coalesce(end_reason, '') = 'refused' AND end_detail ~ '^[a-z_]{1,32}$'))
        AND (exit_code IS NULL OR (coalesce(end_reason, '') = 'exited' AND exit_code BETWEEN -9007199254740991 AND 9007199254740991))
    )
);

ALTER TABLE app.terminals ENABLE ROW LEVEL SECURITY;

-- Those that are open: at most sixteen, and what a dead server left.
CREATE INDEX terminals_open ON app.terminals (epoch, id) WHERE ended_at IS NULL;
CREATE INDEX terminals_tenant_open ON app.terminals (tenant_id, id) WHERE ended_at IS NULL;

-- `MT-161`: open rows of this epoch or a lower one, and nothing for a server whose epoch is no longer the platform's.
CREATE FUNCTION app.x_due_lost_terminals(p_epoch bigint, p_limit integer)
    RETURNS TABLE (tenant_id uuid, id uuid, epoch bigint)
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = app, pg_temp
AS $fn$
    SELECT t.tenant_id, t.id, t.epoch
    FROM app.terminals AS t
    WHERE t.ended_at IS NULL
      AND t.epoch <= p_epoch
      AND p_epoch = (SELECT s.presence_epoch FROM app.platform_state AS s WHERE s.singleton)
    ORDER BY t.epoch, t.id
    LIMIT least(greatest(coalesce(p_limit, 0), 0), 500)
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    EXECUTE format(
        'CREATE POLICY tenant_isolation ON app.terminals FOR ALL TO %I '
        'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
        web
    );
    EXECUTE format('REVOKE UPDATE, DELETE ON app.terminals FROM %I', web);
    EXECUTE format(
        'GRANT UPDATE (ended_at, end_reason, end_detail, exit_code, tree_left_at) ON app.terminals TO %I', web
    );
    REVOKE ALL ON FUNCTION app.x_due_lost_terminals(bigint, integer) FROM PUBLIC;
    EXECUTE format('GRANT EXECUTE ON FUNCTION app.x_due_lost_terminals(bigint, integer) TO %I', web);
END
$do$;
