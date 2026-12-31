-- MT-323.5 / TM-74. Only after inventory parity on the quarantined target.
-- Make the owner's effective defaults visible, including implicit PUBLIC grants.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL ROLE ownrmm_owner;
SET LOCAL search_path = pg_catalog;
SET LOCAL lock_timeout = '5s';
DO $$
BEGIN
    IF current_database() <> 'ownrmm' OR session_user <> 'ownrmm_migration'
       OR NOT has_schema_privilege('ownrmm_web', 'app', 'USAGE')
       OR has_schema_privilege('ownrmm_web', 'app', 'CREATE')
       OR EXISTS (SELECT FROM pg_roles WHERE rolname IN ('ownrmm_web','ownrmm_migration','ownrmm_owner')
                  AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls OR rolreplication))
       OR EXISTS (SELECT FROM pg_auth_members WHERE member = 'ownrmm_web'::regrole) THEN
        RAISE EXCEPTION 'unexpected recovery role or schema privileges';
    END IF;
END $$;
CREATE TABLE app.restore_probe (id integer);
CREATE SEQUENCE app.restore_probe_seq;
CREATE TYPE app.restore_probe_type AS ENUM ('probe');
CREATE FUNCTION app.restore_probe_fn() RETURNS integer LANGUAGE sql AS 'SELECT 1';

DO $$
DECLARE
    actual text[];
BEGIN
    WITH probes(kind, acl) AS (
        SELECT 'table', coalesce(relacl, acldefault('r', relowner))
          FROM pg_class WHERE oid = 'app.restore_probe'::regclass
        UNION ALL
        SELECT 'sequence', coalesce(relacl, acldefault('s', relowner))
          FROM pg_class WHERE oid = 'app.restore_probe_seq'::regclass
        UNION ALL
        SELECT 'type', coalesce(typacl, acldefault('T', typowner))
          FROM pg_type WHERE oid = 'app.restore_probe_type'::regtype
        UNION ALL
        SELECT 'function', coalesce(proacl, acldefault('f', proowner))
          FROM pg_proc WHERE oid = 'app.restore_probe_fn()'::regprocedure
    )
    SELECT array_agg(kind || ' ' || privilege_type ORDER BY kind COLLATE "C", privilege_type COLLATE "C")
      INTO actual
      FROM probes CROSS JOIN LATERAL aclexplode(acl)
     WHERE grantee <> current_user::regrole
    HAVING bool_and(grantee = 'ownrmm_web'::regrole AND NOT is_grantable);
    IF actual IS DISTINCT FROM ARRAY['sequence SELECT','sequence USAGE','table DELETE',
            'table INSERT','table SELECT','table UPDATE','type USAGE'] THEN
        RAISE EXCEPTION 'unexpected owner defaults on fresh objects';
    END IF;
END $$;
ROLLBACK;
