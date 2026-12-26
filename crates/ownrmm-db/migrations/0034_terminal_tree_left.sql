-- Migration 34: finds the terminals of a device whose processes were not all seen to end (`docs/spec/multi-tenancy.md`, `MT-243`;
-- `docs/spec/terminal.md`, `RT-39`, item 4; `P4.3`). The page of a device asks for the latest one every time it is read.
--
-- Forward-only and additive (`D-4`): one partial index over rows that hardly ever exist.
CREATE INDEX terminals_tree_left ON app.terminals (tenant_id, device_id, tree_left_at) WHERE tree_left_at IS NOT NULL;
