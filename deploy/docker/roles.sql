-- MT-18..23. Only the offline initializer runs this, via a peer-authenticated socket.
-- Password values arrive from stdin, never psql -v or a command line.
CREATE ROLE ownrmm_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE DATABASE ownrmm OWNER ownrmm_owner TEMPLATE template0 ENCODING 'UTF8';
REVOKE ALL ON DATABASE ownrmm FROM PUBLIC;
CREATE ROLE ownrmm_web LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 12 PASSWORD :'web';
CREATE ROLE ownrmm_migration LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 12 PASSWORD :'migration';
GRANT CONNECT ON DATABASE ownrmm TO ownrmm_web, ownrmm_migration;
ALTER ROLE ownrmm_web IN DATABASE ownrmm SET search_path = app, pg_catalog;
ALTER ROLE ownrmm_web IN DATABASE ownrmm SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE ownrmm_web IN DATABASE ownrmm SET statement_timeout = '30s';
ALTER ROLE ownrmm_migration IN DATABASE ownrmm SET search_path = app, pg_catalog;
ALTER ROLE ownrmm_migration IN DATABASE ownrmm SET idle_in_transaction_session_timeout = '30s';
GRANT ownrmm_owner TO ownrmm_migration WITH INHERIT FALSE, SET TRUE;
\connect ownrmm
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA app AUTHORIZATION ownrmm_owner;
ALTER DEFAULT PRIVILEGES FOR ROLE ownrmm_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE ownrmm_owner REVOKE USAGE ON TYPES FROM PUBLIC;
GRANT USAGE ON SCHEMA app TO ownrmm_web;
ALTER DEFAULT PRIVILEGES FOR ROLE ownrmm_owner IN SCHEMA app GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ownrmm_web;
ALTER DEFAULT PRIVILEGES FOR ROLE ownrmm_owner IN SCHEMA app GRANT USAGE ON TYPES TO ownrmm_web;
ALTER DEFAULT PRIVILEGES FOR ROLE ownrmm_owner IN SCHEMA app GRANT USAGE, SELECT ON SEQUENCES TO ownrmm_web;
