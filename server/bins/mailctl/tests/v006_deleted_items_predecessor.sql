-- #922. Test-only catalog preimage from ee3958ca2, after the current
-- reducer replay and DB-local provisioning. Never invoke this historical body.
SET LOCAL search_path = pg_catalog, public;
SET LOCAL lock_timeout = '2s';
DO $fixture$
BEGIN
    IF current_database() !~ '^(gofree_[a-zA-Z0-9_]+|[a-zA-Z0-9_]+_test)$'
       OR current_user <> session_user
       OR current_user IN ('setjoin_app', 'setjoin_worker', 'setjoin_owner')
       OR row_security_active('public.users'::regclass)
       OR EXISTS (SELECT FROM public.users)
       OR NOT EXISTS (SELECT FROM pg_database WHERE datname = current_database()
                      AND datdba = 'setjoin_owner'::regrole)
       OR (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
          IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5, 6] THEN
        RAISE EXCEPTION 'expected the empty disposable V006 predecessor';
    END IF;
END;
$fixture$;

CREATE OR REPLACE FUNCTION public.purge_deleted_messages()
RETURNS INT AS $$
DECLARE
  v_row RECORD;
  v_count INT := 0;
  v_shared INT;
BEGIN
  FOR v_row IN
    SELECT id, received_at, raw_ref, mailbox_id
    FROM messages
    WHERE is_deleted AND deleted_at < NOW() - INTERVAL '1 month'
    ORDER BY mailbox_id, id
  LOOP
    BEGIN
      PERFORM 1 FROM mailboxes WHERE id = v_row.mailbox_id FOR KEY SHARE;
      -- Deduplication check
      SELECT COUNT(*) INTO v_shared
      FROM messages
      WHERE raw_ref = v_row.raw_ref
        AND (id != v_row.id OR received_at != v_row.received_at);

      IF v_shared = 0 THEN
        INSERT INTO orphaned_message_blobs(raw_ref)
        VALUES (v_row.raw_ref)
        ON CONFLICT DO NOTHING;
      END IF;

      DELETE FROM messages
      WHERE id = v_row.id AND received_at = v_row.received_at;

      v_count := v_count + 1;
    EXCEPTION WHEN OTHERS THEN
      -- Skip failures, they'll be retried next run
      CONTINUE;
    END;
  END LOOP;

  RETURN v_count;
END;
$$ LANGUAGE plpgsql;

ALTER FUNCTION public.purge_deleted_messages() RESET ALL;
DROP FUNCTION public.deleted_message_purge_due(timestamptz,timestamptz,integer) RESTRICT;
DROP FUNCTION public.effective_deleted_purge_days(integer,jsonb,boolean) RESTRICT;
REVOKE ALL ON FUNCTION public.purge_deleted_messages() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.purge_deleted_messages() TO setjoin_app, setjoin_worker;
