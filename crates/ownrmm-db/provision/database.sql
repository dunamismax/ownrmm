-- Development and test provisioning, part 2 of 2: schema `app` and the owner's default privileges, as the
-- owner's host makes them. Run by a superuser connected to {db}, after cluster.sql.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA app AUTHORIZATION {db}_owner;
ALTER DEFAULT PRIVILEGES FOR ROLE {db}_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE {db}_owner REVOKE USAGE ON TYPES FROM PUBLIC;
GRANT USAGE ON SCHEMA app TO {db}_web;
ALTER DEFAULT PRIVILEGES FOR ROLE {db}_owner IN SCHEMA app GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {db}_web;
ALTER DEFAULT PRIVILEGES FOR ROLE {db}_owner IN SCHEMA app GRANT USAGE ON TYPES TO {db}_web;
ALTER DEFAULT PRIVILEGES FOR ROLE {db}_owner IN SCHEMA app GRANT USAGE, SELECT ON SEQUENCES TO {db}_web;
