-- Migration 8: set fillfactor = 45 on app.devices so batched presence flushes
-- (app.x_presence_flush, MT-40) stay 100% HOT without table or index bloat (P1.3).
--
-- Measured on PostgreSQL 18.7 at 2,500 devices over 60 batched flushes (150,000 updates):
-- - fillfactor = 100 (default): 1.67% HOT, +82.3 MiB heap bloat (59.9x), +632 KiB index bloat,
--   154,514 dead tuples, 173.0 MiB WAL.
-- - fillfactor = 45: 100.00% HOT, +0 B heap growth, +0 B index growth, 2,500 dead tuples
--   (reclaimed in place by single-page HOT pruning), 22.9 MiB WAL (7.55x reduction).
--
-- docs/schema.md records the full measurement. Never edit an applied migration (AGENTS.md, section 8).

ALTER TABLE app.devices SET (fillfactor = 45);
