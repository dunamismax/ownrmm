-- Migration 50: bounded stale authentication data purge (`P6.3a`, `MT-313`, `MT-314`, `TM-53`, `TM-56`).
--
-- Forward-only and strictly additive (`D-4`, `TM-56`):
-- - Adds `operator_setup_tokens_expiry` index on `app.operator_setup_tokens (expires_at, id)` for bounded
--   expiration scans alongside existing `sessions_expiry` and `ceremonies_expiry`.
-- - Adds `app.x_purge_stale_auth_data(integer)` (`SECURITY DEFINER`, `EXECUTE` granted to `<db>_web` alone)
--   to delete expired ceremonies (> 24 h), long-expired sessions (> 30 d, removing dependent expired ceremonies
--   and `sa_view_uses` hourly deduplication rows in the same transaction while leaving `audit_events` and
--   `platform_audit_events` untouched), and long-expired `operator_setup_tokens` (> 30 d, removing dependent
--   expired ceremonies first while keeping `DELETE` revoked on `operator_setup_tokens` and `sa_view_uses`).
-- - Every foreign key remains `NO ACTION` (`MT-16`, `MT-90`); every row lock uses `SKIP LOCKED` (`MT-95`).

CREATE INDEX operator_setup_tokens_expiry
    ON app.operator_setup_tokens (expires_at, id);

CREATE FUNCTION app.x_purge_stale_auth_data(p_limit integer)
    RETURNS TABLE (
        ceremonies_deleted integer,
        sa_view_uses_deleted integer,
        sessions_deleted integer,
        setup_tokens_deleted integer
    )
    LANGUAGE plpgsql
    VOLATILE
    SECURITY DEFINER
    SET search_path = app, pg_temp
    SET lock_timeout = '5s'
AS $fn$
DECLARE
    v_now timestamptz := now();
    v_ceremony_cutoff timestamptz := v_now - make_interval(hours => 24);
    v_session_cutoff timestamptz := v_now - make_interval(hours => 30 * 24);
    v_token_cutoff timestamptz := v_session_cutoff;
    v_remaining integer := least(greatest(coalesce(p_limit, 0), 0), 1000);
    v_child_limit constant integer := 10000;
    v_deleted integer := 0;
    v_ceremonies_total integer := 0;
    v_sa_views_total integer := 0;
    v_sessions_total integer := 0;
    v_tokens_total integer := 0;
    v_session_ids uuid[];
    v_sessions_no_ceremonies uuid[];
    v_deletable_sessions uuid[];
    v_token_ids uuid[];
    v_deletable_tokens uuid[];
BEGIN
    IF v_remaining = 0 THEN
        RETURN QUERY SELECT 0, 0, 0, 0;
        RETURN;
    END IF;

    -- (a) Standalone expired ceremonies past 24 hours.
    WITH due AS MATERIALIZED (
        SELECT c.id
        FROM app.ceremonies AS c
        WHERE c.expires_at <= v_ceremony_cutoff
          AND c.begun_at <= v_ceremony_cutoff
        ORDER BY c.expires_at, c.id
        LIMIT v_remaining
        FOR UPDATE OF c SKIP LOCKED
    )
    DELETE FROM app.ceremonies AS c
    USING due
    WHERE c.id = due.id;

    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    v_ceremonies_total := v_ceremonies_total + v_deleted;
    v_remaining := v_remaining - v_deleted;

    -- (b) Long-expired sessions past 30 days, after removing dependent expired ceremonies and sa_view_uses.
    IF v_remaining > 0 THEN
        WITH due AS MATERIALIZED (
            SELECT s.id
            FROM app.sessions AS s
            WHERE s.expires_at <= v_session_cutoff
              AND s.created_at <= v_session_cutoff
              AND (s.last_seen_at IS NULL OR s.last_seen_at <= v_session_cutoff)
              AND (s.step_up_at IS NULL OR s.step_up_at <= v_session_cutoff)
              AND NOT EXISTS (
                  SELECT 1
                  FROM app.ceremonies AS c
                  WHERE c.session_id = s.id
                    AND (c.expires_at > v_ceremony_cutoff OR c.begun_at > v_ceremony_cutoff)
              )
              AND NOT EXISTS (
                  SELECT 1
                  FROM app.sa_view_uses AS u
                  WHERE u.session_id = s.id
                    AND u.hour > v_session_cutoff
              )
            ORDER BY s.expires_at, s.id
            LIMIT v_remaining
            FOR UPDATE OF s SKIP LOCKED
        )
        SELECT coalesce(array_agg(d.id), '{}'::uuid[])
        INTO v_session_ids
        FROM due AS d;

        IF cardinality(v_session_ids) > 0 THEN
            WITH due AS MATERIALIZED (
                SELECT c.id
                FROM app.ceremonies AS c
                WHERE c.session_id = ANY(v_session_ids)
                  AND c.expires_at <= v_ceremony_cutoff
                  AND c.begun_at <= v_ceremony_cutoff
                ORDER BY c.id
                LIMIT v_child_limit
                FOR UPDATE OF c SKIP LOCKED
            )
            DELETE FROM app.ceremonies AS c
            USING due
            WHERE c.id = due.id;

            GET DIAGNOSTICS v_deleted = ROW_COUNT;
            v_ceremonies_total := v_ceremonies_total + v_deleted;

            SELECT coalesce(array_agg(s_id), '{}'::uuid[])
            INTO v_sessions_no_ceremonies
            FROM unnest(v_session_ids) AS s_id
            WHERE NOT EXISTS (
                SELECT 1
                FROM app.ceremonies AS c
                WHERE c.session_id = s_id
            );

            IF cardinality(v_sessions_no_ceremonies) > 0 THEN
                WITH due AS MATERIALIZED (
                    SELECT u.session_id, u.view, u.hour
                    FROM app.sa_view_uses AS u
                    WHERE u.session_id = ANY(v_sessions_no_ceremonies)
                    ORDER BY u.session_id, u.view, u.hour
                    LIMIT v_child_limit
                    FOR UPDATE OF u SKIP LOCKED
                )
                DELETE FROM app.sa_view_uses AS u
                USING due
                WHERE u.session_id = due.session_id
                  AND u.view = due.view
                  AND u.hour = due.hour;

                GET DIAGNOSTICS v_deleted = ROW_COUNT;
                v_sa_views_total := v_sa_views_total + v_deleted;

                SELECT coalesce(array_agg(s_id), '{}'::uuid[])
                INTO v_deletable_sessions
                FROM unnest(v_sessions_no_ceremonies) AS s_id
                WHERE NOT EXISTS (
                    SELECT 1
                    FROM app.sa_view_uses AS u
                    WHERE u.session_id = s_id
                );

                IF cardinality(v_deletable_sessions) > 0 THEN
                    DELETE FROM app.sessions AS s
                    WHERE s.id = ANY(v_deletable_sessions);

                    GET DIAGNOSTICS v_deleted = ROW_COUNT;
                    v_sessions_total := v_sessions_total + v_deleted;
                    v_remaining := v_remaining - v_deleted;
                END IF;
            END IF;
        END IF;
    END IF;

    -- (c) Long-expired setup tokens past 30 days, after removing dependent expired ceremonies.
    IF v_remaining > 0 THEN
        WITH due AS MATERIALIZED (
            SELECT t.id
            FROM app.operator_setup_tokens AS t
            WHERE t.expires_at <= v_token_cutoff
              AND t.issued_at <= v_token_cutoff
              AND (t.spent_at IS NULL OR t.spent_at <= v_token_cutoff)
              AND NOT EXISTS (
                  SELECT 1
                  FROM app.ceremonies AS c
                  WHERE c.setup_token_id = t.id
                    AND (c.expires_at > v_ceremony_cutoff OR c.begun_at > v_ceremony_cutoff)
              )
            ORDER BY t.expires_at, t.id
            LIMIT v_remaining
            FOR UPDATE OF t SKIP LOCKED
        )
        SELECT coalesce(array_agg(d.id), '{}'::uuid[])
        INTO v_token_ids
        FROM due AS d;

        IF cardinality(v_token_ids) > 0 THEN
            WITH due AS MATERIALIZED (
                SELECT c.id
                FROM app.ceremonies AS c
                WHERE c.setup_token_id = ANY(v_token_ids)
                  AND c.expires_at <= v_ceremony_cutoff
                  AND c.begun_at <= v_ceremony_cutoff
                ORDER BY c.id
                LIMIT v_child_limit
                FOR UPDATE OF c SKIP LOCKED
            )
            DELETE FROM app.ceremonies AS c
            USING due
            WHERE c.id = due.id;

            GET DIAGNOSTICS v_deleted = ROW_COUNT;
            v_ceremonies_total := v_ceremonies_total + v_deleted;

            SELECT coalesce(array_agg(t_id), '{}'::uuid[])
            INTO v_deletable_tokens
            FROM unnest(v_token_ids) AS t_id
            WHERE NOT EXISTS (
                SELECT 1
                FROM app.ceremonies AS c
                WHERE c.setup_token_id = t_id
            );

            IF cardinality(v_deletable_tokens) > 0 THEN
                DELETE FROM app.operator_setup_tokens AS t
                WHERE t.id = ANY(v_deletable_tokens);

                GET DIAGNOSTICS v_deleted = ROW_COUNT;
                v_tokens_total := v_tokens_total + v_deleted;
            END IF;
        END IF;
    END IF;

    RETURN QUERY SELECT v_ceremonies_total, v_sa_views_total, v_sessions_total, v_tokens_total;
END
$fn$;

DO $do$
DECLARE
    web name := current_database() || '_web';
BEGIN
    EXECUTE 'REVOKE ALL ON FUNCTION app.x_purge_stale_auth_data(integer) FROM PUBLIC';
    EXECUTE format('GRANT EXECUTE ON FUNCTION app.x_purge_stale_auth_data(integer) TO %I', web);
END
$do$;
