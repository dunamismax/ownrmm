-- Development and test provisioning, part 1 of 2: the three roles and the database, as the owner's host makes
-- them (its platform contract, section 7, and bin/provision-app-database, read 2026-12-10). Run by a superuser
-- connected to any other database, one statement at a time: CREATE DATABASE cannot share a transaction.
--
-- {db} is the database's name; the role names are derived from it (docs/spec/multi-tenancy.md, MT-18).
-- {web_password} and {migration_password} are throwaway values. A production database is provisioned by the
-- host's own tool, or by the Docker Compose kit (P5.3), never by this file.
CREATE ROLE {db}_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE DATABASE {db} OWNER {db}_owner TEMPLATE template0 ENCODING 'UTF8';
REVOKE ALL ON DATABASE {db} FROM PUBLIC;
CREATE ROLE {db}_web LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 12 PASSWORD '{web_password}';
GRANT CONNECT ON DATABASE {db} TO {db}_web;
ALTER ROLE {db}_web IN DATABASE {db} SET search_path = app, pg_catalog;
ALTER ROLE {db}_web IN DATABASE {db} SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE {db}_web IN DATABASE {db} SET statement_timeout = '30s';
CREATE ROLE {db}_migration LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 12 PASSWORD '{migration_password}';
GRANT CONNECT ON DATABASE {db} TO {db}_migration;
ALTER ROLE {db}_migration IN DATABASE {db} SET search_path = app, pg_catalog;
ALTER ROLE {db}_migration IN DATABASE {db} SET idle_in_transaction_session_timeout = '30s';
GRANT {db}_owner TO {db}_migration WITH INHERIT FALSE, SET TRUE;
