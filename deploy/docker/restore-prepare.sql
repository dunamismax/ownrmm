-- TM-74. On the fresh, armed kit target only. Never repair an existing restore in place.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL ROLE ownrmm_owner;
SET LOCAL search_path = pg_catalog;
DO $$
BEGIN
    IF current_database() <> 'ownrmm' OR session_user <> 'ownrmm_migration'
       OR NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'app' AND nspowner = current_user::regrole)
       OR EXISTS (SELECT FROM pg_class WHERE relnamespace = 'app'::regnamespace)
       OR EXISTS (SELECT FROM pg_proc WHERE pronamespace = 'app'::regnamespace)
       OR EXISTS (SELECT FROM pg_type WHERE typnamespace = 'app'::regnamespace) THEN
        RAISE EXCEPTION 'expected migration login and fresh kit schema';
    END IF;
END $$;
-- Restore will reapply each object's ACL, followed by the owner's schema defaults.
-- Leave the global PUBLIC revocations and schema USAGE untouched.
ALTER DEFAULT PRIVILEGES IN SCHEMA app REVOKE ALL ON TABLES FROM ownrmm_web;
ALTER DEFAULT PRIVILEGES IN SCHEMA app REVOKE ALL ON SEQUENCES FROM ownrmm_web;
ALTER DEFAULT PRIVILEGES IN SCHEMA app REVOKE ALL ON TYPES FROM ownrmm_web;
COMMIT;
