-- TM-74. Run with psql -XqAtw before backup and immediately after restore.
-- Only names and permissions leave the catalog. No data or cluster-local OIDs.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL ROLE ownrmm_owner;
SET LOCAL search_path = pg_catalog;
DO $$
DECLARE
    item regclass;
BEGIN
    IF current_database() <> 'ownrmm' OR has_schema_privilege('ownrmm_web', 'app', 'CREATE') THEN
        RAISE EXCEPTION 'unexpected kit database or schema permissions';
    END IF;
    FOREACH item IN ARRAY ARRAY['app.audit_events'::regclass, 'app.platform_audit_events'::regclass] LOOP
        IF NOT has_table_privilege('ownrmm_web', item, 'SELECT')
           OR NOT has_table_privilege('ownrmm_web', item, 'INSERT')
           OR has_table_privilege('ownrmm_web', item, 'DELETE,TRUNCATE')
           OR has_any_column_privilege('ownrmm_web', item, 'UPDATE') THEN
            RAISE EXCEPTION 'unexpected audit permissions';
        END IF;
    END LOOP;
    FOR item IN SELECT oid FROM pg_class WHERE relnamespace = 'app'::regnamespace
        AND (oid = 'app._sqlx_migrations'::regclass OR (relispartition AND relkind IN ('r','p')))
    LOOP
        IF has_table_privilege('ownrmm_web', item, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
           OR has_any_column_privilege('ownrmm_web', item, 'SELECT,INSERT,UPDATE,REFERENCES') THEN
            RAISE EXCEPTION 'unexpected direct partition or migration permissions';
        END IF;
    END LOOP;
END $$;

WITH objects(kind, label, owner_id, permissions) AS (
    SELECT 'schema', nspname::text, nspowner, coalesce(nspacl, acldefault('n', nspowner))
      FROM pg_namespace WHERE nspname = 'app'
    UNION ALL
    SELECT relkind::text, relname, relowner,
           coalesce(relacl, acldefault(CASE WHEN relkind = 'S' THEN 's' ELSE 'r' END::"char", relowner))
      FROM pg_class WHERE relnamespace = 'app'::regnamespace AND relkind IN ('r','p','S','v','m','f')
    UNION ALL
    SELECT 'column', format('%I.%I', relname, attname), relowner, attacl
      FROM pg_attribute JOIN pg_class ON attrelid = pg_class.oid
     WHERE relnamespace = 'app'::regnamespace AND NOT attisdropped AND attacl IS NOT NULL
    UNION ALL
    SELECT 'routine', oid::regprocedure::text, proowner, coalesce(proacl, acldefault('f', proowner))
      FROM pg_proc WHERE pronamespace = 'app'::regnamespace
    UNION ALL
    SELECT 'type', typname, typowner, coalesce(typacl, acldefault('T', typowner))
      FROM pg_type WHERE typnamespace = 'app'::regnamespace
    UNION ALL
    SELECT 'default', CASE WHEN defaclnamespace = 0 THEN 'global ' ELSE 'app ' END || defaclobjtype::text,
           defaclrole, defaclacl
      FROM pg_default_acl WHERE defaclrole = 'ownrmm_owner'::regrole
       AND defaclnamespace IN (0, 'app'::regnamespace)
)
SELECT json_build_array(kind, label, owner_id::regrole::text, grantor::regrole::text,
          CASE WHEN grantee = 0 THEN 'PUBLIC' ELSE grantee::regrole::text END,
          privilege_type, is_grantable)::text COLLATE "C"
  FROM objects LEFT JOIN LATERAL aclexplode(permissions) ON true
 ORDER BY 1;
COMMIT;
