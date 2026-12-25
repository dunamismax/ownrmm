-- Migration 29: devices' compiled policies are stored with `lz4` (`docs/schema.md`; `P3.2b3`).
--
-- A change that reaches a whole tenant writes one document for each device while it holds the tenant's row, and most of that
-- time went into compressing them. `lz4` compresses a little less and takes much less time.
--
-- Forward-only, and no row is rewritten: a document that is stored now stays as it is and reads as before, and the next one
-- of that device is written with `lz4`.
--
-- **PostgreSQL can be built without `lz4`,** and people who host this themselves bring their own. Such a server answers this
-- statement with `feature_not_supported`. The column then keeps the method it has, and nothing else is different. Any other
-- error, a lock that did not come in time for example, fails the migration as always (`TM-56`).
DO $do$
BEGIN
    ALTER TABLE app.compiled_policies ALTER COLUMN document SET COMPRESSION lz4;
EXCEPTION
    WHEN feature_not_supported THEN
        RAISE NOTICE 'this PostgreSQL has no lz4: compiled policies keep their compression';
END
$do$;
