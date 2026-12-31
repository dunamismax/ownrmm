-- TM-22, TM-63, MT-13, MT-18..23. Only in the disposable integration project.
BEGIN;
DO $$
BEGIN
  ASSERT current_setting('server_version_num')::int / 10000 = 18;
  ASSERT current_setting('max_connections') = '500';
  ASSERT current_setting('server_encoding') = 'UTF8';
  ASSERT (SELECT datcollate = 'C' AND datdba = 'ownrmm_owner'::regrole FROM pg_database WHERE datname = 'ownrmm');
  ASSERT (SELECT nspowner = 'ownrmm_owner'::regrole FROM pg_namespace WHERE nspname = 'app');
  ASSERT NOT EXISTS (SELECT FROM app.operators);
  ASSERT (SELECT count(*) >= 52 AND bool_and(success) FROM app._sqlx_migrations);
  ASSERT (SELECT count(*) = 3 AND bool_and(NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
          FROM pg_roles WHERE rolname IN ('ownrmm_owner', 'ownrmm_migration', 'ownrmm_web'));
  ASSERT NOT (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'ownrmm_owner');
  ASSERT (SELECT count(*) = 2 FROM pg_authid WHERE rolname IN ('ownrmm_web', 'ownrmm_migration')
          AND rolcanlogin AND NOT rolinherit AND rolconnlimit = 12 AND rolpassword LIKE 'SCRAM-SHA-256$%');
  ASSERT NOT EXISTS (SELECT FROM pg_auth_members WHERE member = 'ownrmm_web'::regrole);
  ASSERT (SELECT set_option AND NOT inherit_option AND NOT admin_option FROM pg_auth_members
          WHERE member = 'ownrmm_migration'::regrole AND roleid = 'ownrmm_owner'::regrole);
  ASSERT (SELECT setconfig @> ARRAY['search_path=app, pg_catalog', 'idle_in_transaction_session_timeout=30s', 'statement_timeout=30s']
          FROM pg_db_role_setting WHERE setrole = 'ownrmm_web'::regrole AND setdatabase = (SELECT oid FROM pg_database WHERE datname = 'ownrmm'));
  ASSERT (SELECT setconfig @> ARRAY['search_path=app, pg_catalog', 'idle_in_transaction_session_timeout=30s']
          FROM pg_db_role_setting WHERE setrole = 'ownrmm_migration'::regrole AND setdatabase = (SELECT oid FROM pg_database WHERE datname = 'ownrmm'));
  ASSERT NOT has_schema_privilege('ownrmm_web', 'public', 'CREATE,USAGE');
  ASSERT NOT has_schema_privilege('ownrmm_migration', 'app', 'CREATE');
  ASSERT NOT has_table_privilege('ownrmm_web', 'app._sqlx_migrations', 'SELECT,INSERT,UPDATE,DELETE');
  ASSERT NOT has_table_privilege('ownrmm_web', 'app.audit_events', 'UPDATE,DELETE');
  ASSERT EXISTS (SELECT FROM pg_constraint WHERE contype = 'f' AND connamespace = 'app'::regnamespace AND cardinality(conkey) = 2);
END $$;
SET SESSION AUTHORIZATION ownrmm_migration;
SET ROLE ownrmm_owner;
CREATE TABLE app.kit_probe (id int);
CREATE SEQUENCE app.kit_seq;
CREATE TYPE app.kit_type AS ENUM ('probe');
CREATE FUNCTION app.kit_fn() RETURNS int LANGUAGE sql AS 'SELECT 1';
RESET ROLE;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION ownrmm_web;
INSERT INTO app.kit_probe VALUES (1);
UPDATE app.kit_probe SET id = 2;
SELECT id FROM app.kit_probe;
DELETE FROM app.kit_probe;
DO $$
BEGIN
  ASSERT has_sequence_privilege('app.kit_seq', 'USAGE') AND has_sequence_privilege('app.kit_seq', 'SELECT');
  ASSERT NOT has_sequence_privilege('app.kit_seq', 'UPDATE');
  ASSERT has_type_privilege('app.kit_type', 'USAGE');
  ASSERT NOT has_function_privilege('app.kit_fn()', 'EXECUTE');
  ASSERT NOT has_table_privilege('app.kit_probe', 'TRUNCATE,REFERENCES,TRIGGER');
  BEGIN
    CREATE TABLE app.forbidden (id int);
    RAISE EXCEPTION 'web DDL succeeded';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END $$;
RESET SESSION AUTHORIZATION;
DO $$
BEGIN
  ASSERT NOT has_type_privilege('ownrmm_migration', 'app.kit_type', 'USAGE');
  ASSERT NOT has_function_privilege('ownrmm_migration', 'app.kit_fn()', 'EXECUTE');
END $$;
ROLLBACK;
