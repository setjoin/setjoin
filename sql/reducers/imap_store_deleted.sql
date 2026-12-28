-- STORE changes visibility to JMAP, but keeps every IMAP membership and UID
-- until EXPUNGE. The caller supplies the selected folder and locked targets.
CREATE OR REPLACE FUNCTION public.imap_store_deleted(
    p_mailbox_id  BIGINT,
    p_tag_id      BIGINT,
    p_message_ids BIGINT[],
    p_deleted     BOOLEAN
) RETURNS TABLE (changed_count BIGINT, charged_bytes BIGINT, used_after BIGINT)
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_actor        BIGINT := NULLIF(current_setting('app.current_user_id', true), '')::bigint;
    v_owner        BIGINT;
    v_count        BIGINT;
    v_distinct     BIGINT;
    v_ids          BIGINT[];
    v_id           BIGINT;
BEGIN
    IF p_deleted IS NULL OR COALESCE(cardinality(p_message_ids), 0) NOT BETWEEN 1 AND 10000
       OR array_ndims(p_message_ids) <> 1 THEN
        RAISE EXCEPTION 'Invalid IMAP STORE batch'
            USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
    END IF;

    -- #481: mailbox, then messages by ID, then their selected memberships.
    SELECT mb.user_id, mb.used_bytes INTO v_owner, used_after
      FROM public.mailboxes mb
     WHERE mb.id = p_mailbox_id AND mb.enabled
       AND current_setting('app.current_mailbox_id', true) = p_mailbox_id::text
       FOR UPDATE OF mb;
    -- Grant and revoke take this mailbox lock. Re-read live permissions
    -- afterwards, including when the caller already selected the mailbox.
    IF NOT FOUND OR NOT EXISTS (
        SELECT 1 FROM public.tags t
        JOIN public.users u ON u.id = v_actor AND u.enabled
        WHERE t.id = p_tag_id AND t.mailbox_id = p_mailbox_id AND t.imap_expose
          AND public.mailbox_lifecycle_access_allowed(p_mailbox_id)
          AND (v_owner = v_actor OR public.rls_mailbox_delegate_for_current_user(
              p_mailbox_id, ARRAY['full_access']))
    ) THEN
        RAISE EXCEPTION 'IMAP tag not found'
            USING ERRCODE = 'BZ268',
                  HINT = jsonb_build_object('type','notFound','tag_id',p_tag_id)::text;
    END IF;

    PERFORM 1 FROM public.messages m
     WHERE m.mailbox_id = p_mailbox_id AND m.id = ANY(p_message_ids)
     ORDER BY m.id, m.received_at FOR UPDATE;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    IF v_count <> cardinality(p_message_ids) THEN
        RAISE EXCEPTION 'IMAP STORE target unavailable'
            USING ERRCODE = 'BZ020', HINT = '{"type":"message_not_found"}';
    END IF;

    -- A missing, foreign, duplicate or ambiguous partition key rejects the
    -- whole batch. Replaying an already applied flag has no side effects.
    WITH targets AS (
        SELECT m.id, m.is_deleted, requested.ordinal
          FROM unnest(p_message_ids) WITH ORDINALITY AS requested(id, ordinal)
          JOIN public.messages m ON m.id = requested.id AND m.mailbox_id = p_mailbox_id
          JOIN public.message_tags mt
            ON mt.message_id = m.id AND mt.received_at = m.received_at
         WHERE mt.tag_id = p_tag_id AND mt.is_primary
         ORDER BY m.id, m.received_at FOR UPDATE OF mt
    )
    SELECT count(*), count(DISTINCT id),
           COALESCE(array_agg(id ORDER BY ordinal) FILTER (WHERE is_deleted <> p_deleted), '{}')
      INTO v_count, v_distinct, v_ids FROM targets;
    IF v_count <> cardinality(p_message_ids) OR v_count <> v_distinct THEN
        RAISE EXCEPTION 'IMAP STORE target unavailable'
            USING ERRCODE = 'BZ020', HINT = '{"type":"message_not_found"}';
    END IF;

    -- An IMAP \Deleted mark is still an addressable membership until
    -- EXPUNGE/CLOSE. Only JMAP soft deletion starts the worker's expiry
    -- clock. Otherwise a sweep could retire a UID with no VANISHED journal.
    WITH changed AS (
        UPDATE public.messages m
           SET is_deleted = p_deleted, deleted_at = NULL
         WHERE m.mailbox_id = p_mailbox_id AND m.id = ANY(v_ids)
           AND m.is_deleted <> p_deleted AND m.size_bytes >= 0
        RETURNING m.size_bytes, m.is_deleted, m.deleted_at
    )
    SELECT count(*), COALESCE(sum(size_bytes), 0)
      INTO changed_count, charged_bytes FROM changed
     WHERE is_deleted = p_deleted AND deleted_at IS NULL;
    IF changed_count <> cardinality(v_ids) THEN
        RAISE EXCEPTION 'IMAP STORE target changed'
            USING ERRCODE = 'BZ020', HINT = '{"type":"message_not_found"}';
    END IF;

    -- JMAP recovery and startup_recovery charge every live message exactly
    -- once. Hold history protects the original independently of live quota.
    -- The membership counter triggers own the IMAP tags until EXPUNGE.
    IF charged_bytes > 0 THEN
        UPDATE public.mailboxes mb
           SET used_bytes = CASE WHEN p_deleted THEN GREATEST(0, mb.used_bytes - charged_bytes)
                                 ELSE mb.used_bytes + charged_bytes END
         WHERE mb.id = p_mailbox_id
           AND (p_deleted OR mb.used_bytes + charged_bytes <= mb.quota_bytes)
        RETURNING mb.used_bytes INTO used_after;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'IMAP restore exceeds quota'
                USING ERRCODE = 'BZ001', HINT = '{"type":"over_quota"}';
        END IF;
    END IF;

    -- Preserve STORE's per-message journal and MODSEQ order.
    FOREACH v_id IN ARRAY v_ids LOOP
        PERFORM public.notify_state_change(p_mailbox_id, NULL, v_id,
            CASE WHEN p_deleted THEN 'destroyed' ELSE 'created' END);
    END LOOP;
    RETURN NEXT;
END;
$$;

REVOKE ALL ON FUNCTION public.imap_store_deleted(BIGINT, BIGINT, BIGINT[], BOOLEAN) FROM PUBLIC, setjoin_worker;
GRANT EXECUTE ON FUNCTION public.imap_store_deleted(BIGINT, BIGINT, BIGINT[], BOOLEAN) TO setjoin_app;
