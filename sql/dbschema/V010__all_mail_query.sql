-- #924. Apply once through the direct migration runner in its transaction.
-- Keep the existing invoker identity, ownership and grants. Public all_mail
-- remains available with its original contract. No message or tag is changed.
DO $preflight$
DECLARE
    v_owner oid := current_user::regrole;
    v_target oid := pg_catalog.to_regprocedure('public.jmap_email_query(bigint,jsonb,jsonb,integer,integer)');
BEGIN
    IF current_user <> session_user OR current_user IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V010 direct migration login required';
    END IF;
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
       NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840) THEN
        RAISE EXCEPTION 'V010 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version) FROM public.schema_migrations)
           IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5, 6, 7, 8, 9]
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
           WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r' AND relowner = v_owner) THEN
        RAISE EXCEPTION 'V010 requires the owned standard V009 prefix';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_proc
               WHERE proname = 'jmap_email_query' AND oid IS DISTINCT FROM v_target) THEN
        RAISE EXCEPTION 'V010 unexpected overload or shadow routine';
    END IF;
    IF pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER') THEN
        RAISE EXCEPTION 'V010 isolated application role required';
    END IF;

    -- Only the empty catalog loader precedes fixed-point reducer replay.
    -- A production owner missing the function must never infer an empty DB.
    IF current_user <> 'setjoin_owner' THEN
        IF v_target IS NOT NULL OR (SELECT count(*) FROM pg_catalog.pg_class
            WHERE oid IN ('public.users'::regclass, 'public.mailboxes'::regclass, 'public.messages'::regclass)
              AND relkind IN ('r','p') AND relowner = v_owner) <> 3 THEN
            RAISE EXCEPTION 'V010 fresh owned catalog required';
        END IF;
        IF pg_catalog.row_security_active('public.users'::regclass)
           OR pg_catalog.row_security_active('public.mailboxes'::regclass)
           OR pg_catalog.row_security_active('public.messages'::regclass) THEN
            RAISE EXCEPTION 'V010 unrestricted bootstrap visibility required';
        END IF;
        IF EXISTS (SELECT 1 FROM public.users)
           OR EXISTS (SELECT 1 FROM public.mailboxes)
           OR EXISTS (SELECT 1 FROM public.messages) THEN
            RAISE EXCEPTION 'V010 empty bootstrap required';
        END IF;
    ELSE
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                        WHERE oid = v_owner AND rolcanlogin
                          AND NOT (rolsuper OR rolbypassrls OR rolcreatedb)) THEN
            RAISE EXCEPTION 'V010 isolated migration owner required';
        END IF;
        IF v_target IS NULL THEN
            RAISE EXCEPTION 'V010 installed query missing';
        END IF;
        IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc AS p
        JOIN pg_catalog.pg_language AS l ON l.oid = p.prolang
        WHERE p.oid = v_target AND p.proowner = v_owner AND p.prokind = 'f'
          AND l.lanname = 'plpgsql' AND p.prorettype = 'jsonb'::regtype
          AND NOT p.prosecdef AND NOT p.proretset AND NOT p.proleakproof
          AND NOT p.proisstrict AND p.provolatile = 'v' AND p.proparallel = 'u'
          AND p.prosupport = 0 AND p.provariadic = 0 AND p.proconfig IS NULL
          AND p.proallargtypes IS NULL AND p.proargmodes IS NULL
          AND p.pronargs = 5 AND p.pronargdefaults = 4
          AND p.proargnames = ARRAY['p_mailbox_id','p_filter','p_sort','p_position','p_limit']
          AND pg_catalog.pg_get_expr(p.proargdefaults, 0) = 'NULL::jsonb, NULL::jsonb, 0, 50'
          AND NOT EXISTS (SELECT FROM pg_catalog.pg_depend d
                          WHERE d.classid = 'pg_catalog.pg_proc'::regclass
                            AND d.objid = p.oid AND d.deptype IN ('e','x'))
          AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc, 'UTF8')), 'hex')
              IN ('be3ad99fca7bed4e2a91ab5598e064ca7b546cef420edd2c02c4f9207ef46036',
                  '2e0bce96b7254435b1ae84794ea25f3ac35192dc84894c8b79343a08be03b27e')
          AND (SELECT count(*) = 3 AND count(DISTINCT a.grantee) = 3
                      AND bool_and(a.grantor = v_owner AND NOT a.is_grantable
                                   AND a.privilege_type = 'EXECUTE'
                                   AND a.grantee IN (v_owner, 'setjoin_app'::regrole, 'setjoin_worker'::regrole))
                 FROM pg_catalog.aclexplode(coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))) a)
          AND pg_catalog.has_function_privilege('setjoin_app', p.oid, 'EXECUTE')
          AND pg_catalog.has_function_privilege('setjoin_worker', p.oid, 'EXECUTE')
        ) THEN
            RAISE EXCEPTION 'V010 incompatible installed query';
        END IF;
    END IF;
    PERFORM pg_catalog.set_config('setjoin.v010_query_oid', coalesce(v_target::text, ''), true);
END;
$preflight$;

CREATE OR REPLACE FUNCTION public.jmap_email_query(
  p_mailbox_id  BIGINT,
  p_filter      JSONB DEFAULT NULL,
  p_sort        JSONB DEFAULT NULL,
  p_position    INT   DEFAULT 0,
  p_limit       INT   DEFAULT 50
) RETURNS JSONB AS $$
DECLARE
  v_state       BIGINT;
  v_ids         TEXT[];
  v_total       INT;
  v_sql         TEXT := '';
  v_where       TEXT := 'm.mailbox_id = $1 AND NOT m.is_deleted';
  -- Total order (#223): every sort ends with `m.id` in the primary key's
  -- direction, so equal sort keys (several messages sharing a received_at)
  -- page by position without repeats or gaps. The Rust inbox-list read
  -- (server-rust/crates/domains/jmap/src/email_list.rs) uses the same order.
  v_order       TEXT := 'm.pinned_at IS NOT NULL DESC, m.received_at DESC, m.id DESC';
  v_in_mailbox  BIGINT;
  v_text        TEXT;
  v_other       BIGINT;
BEGIN
  SELECT jmap_email_state INTO v_state
  FROM mailboxes WHERE id = p_mailbox_id;
  IF v_state IS NULL THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;

  -- Parse filter
  IF p_filter IS NOT NULL THEN
    IF p_filter ? 'inAllMail' THEN
      IF jsonb_typeof(p_filter->'inAllMail') IS DISTINCT FROM 'boolean' THEN
        RAISE EXCEPTION 'Invalid mail query filter'
          USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
      END IF;

      -- Start from the mailbox's live messages so tagless archives qualify
      -- and multiple labels never multiply rows in either count or page.
      -- The quarantine ledger has no receipt timestamp. An active decision
      -- covers every partition with that message ID in this mailbox.
      IF p_filter->'inAllMail' = 'true'::JSONB THEN
        v_where := v_where || $all_mail$
          AND NOT EXISTS (
            SELECT 1 FROM public.message_tags mt
            JOIN public.tags t ON t.id = mt.tag_id AND t.mailbox_id = m.mailbox_id
            WHERE mt.message_id = m.id AND mt.received_at = m.received_at
              AND (t.exclusive_group = 'quarantine'
                   OR (t.tag_type = 'system' AND t.name IN ('Trash', 'Spam', 'Quarantined')))
          )
          AND NOT EXISTS (
            SELECT 1 FROM public.quarantined_messages q
            WHERE q.mailbox_id = m.mailbox_id AND q.message_id = m.id
              AND q.released_at IS NULL AND q.rejected_at IS NULL
          )
        $all_mail$;
      END IF;
    END IF;

    IF p_filter ? 'inMailbox' THEN
      -- The webmail sends the '__no_match__' sentinel when a `tag:`/`in:`/`label:`
      -- search names a tag that doesn't exist; a non-numeric id must return ZERO
      -- rows (the sentinel's intent), never crash the ::BIGINT cast below.
      IF p_filter->>'inMailbox' ~ '^\d+$' THEN
        v_in_mailbox := (p_filter->>'inMailbox')::BIGINT;
        v_where := v_where || format(' AND EXISTS (SELECT 1 FROM message_tags mt WHERE mt.message_id = m.id AND mt.received_at = m.received_at AND mt.tag_id = %s)', v_in_mailbox);
        -- Hide snoozed/scheduled messages from their LOCATION view. Snooze keeps the
        -- location tag (message_snooze sets is_primary FALSE so the message returns to
        -- Inbox on un-snooze) and adds a 'snooze'-group tag, so a location-mailbox query
        -- must exclude any message currently carrying a snooze-group tag. The Snoozed /
        -- Scheduled views query the snooze-group tag directly (inMailbox = that tag), so
        -- this exclusion must apply ONLY when the queried tag is itself in the 'location'
        -- group. Constant literal fragment (no user input) — DATABASE_SECURITY ok.
        IF (SELECT exclusive_group FROM tags WHERE id = v_in_mailbox) = 'location' THEN
          v_where := v_where ||
            ' AND NOT EXISTS (SELECT 1 FROM message_tags ms JOIN tags ts ON ts.id = ms.tag_id' ||
            ' WHERE ms.message_id = m.id AND ms.received_at = m.received_at' ||
            ' AND ts.exclusive_group = ''snooze'')';
        END IF;
      ELSE
        v_where := v_where || ' AND FALSE';
      END IF;
    END IF;

    -- inArchive (A2): archived = the message carries NO tag in the `location`
    -- exclusive group (Inbox/Sent/Drafts/Trash/Spam all do), but is not deleted.
    -- This naturally excludes every located mailbox view. The WHERE fragment is a
    -- constant literal (no user input concatenated) — DATABASE_SECURITY ok.
    IF p_filter ? 'inArchive' AND (p_filter->>'inArchive')::BOOL THEN
      v_where := v_where ||
        ' AND NOT EXISTS (SELECT 1 FROM message_tags mt JOIN tags t ON t.id = mt.tag_id' ||
        ' WHERE mt.message_id = m.id AND mt.received_at = m.received_at' ||
        ' AND t.exclusive_group = ''location'')';
    END IF;

    -- focus (Focused/Other inbox split): 'other' = carries the 'Other' tag;
    -- 'focused' (any other value) = does NOT. The Other tag id is a resolved
    -- BIGINT (%s-safe, no user input concatenated). A mailbox without an Other
    -- tag (e.g. journal): 'other' matches nothing (AND FALSE); 'focused' is a
    -- no-op (all rows qualify).
    IF p_filter ? 'focus' THEN
      v_other := get_tag_id('Other', p_mailbox_id);
      IF p_filter->>'focus' = 'other' THEN
        IF v_other IS NULL THEN
          v_where := v_where || ' AND FALSE';
        ELSE
          v_where := v_where || format(' AND EXISTS (SELECT 1 FROM message_tags mt WHERE mt.message_id = m.id AND mt.received_at = m.received_at AND mt.tag_id = %s)', v_other);
        END IF;
      ELSIF v_other IS NOT NULL THEN
        v_where := v_where || format(' AND NOT EXISTS (SELECT 1 FROM message_tags mt WHERE mt.message_id = m.id AND mt.received_at = m.received_at AND mt.tag_id = %s)', v_other);
      END IF;
    END IF;

    IF p_filter ? 'text' THEN
      v_text := lower(p_filter->>'text');
      v_where := v_where || format(
        ' AND (m.body_tsv @@ websearch_to_tsquery(''simple'', %L) OR m.subject_tsv @@ websearch_to_tsquery(''simple'', %L) OR m.from_tsv @@ websearch_to_tsquery(''simple'', %L))',
        v_text, v_text, v_text
      );
      -- Plain GIN/tsquery revert (2026-07-04 queue-B #2): no ParadeDB/BM25 is
      -- ever installed, so @@@/paradedb.score threw on every deployment. Rank
      -- by summed ts_rank across the 3 columns so a stronger match still sorts
      -- first; this is a plain-PostgreSQL relevance signal, not BM25.
      v_order := format(
        '(ts_rank(m.body_tsv, websearch_to_tsquery(''simple'', %L)) + ts_rank(m.subject_tsv, websearch_to_tsquery(''simple'', %L)) + ts_rank(m.from_tsv, websearch_to_tsquery(''simple'', %L))) DESC, %s',
        v_text, v_text, v_text, v_order
      );
    END IF;

    IF p_filter ? 'from' THEN
      v_where := v_where || format(' AND lower(m.from_addr) LIKE %L',
        '%' || lower(p_filter->>'from') || '%');
    END IF;

    IF p_filter ? 'to' THEN
      v_where := v_where || format(' AND m.to_addrs::TEXT ILIKE %L',
        '%' || p_filter->>'to' || '%');
    END IF;

    IF p_filter ? 'cc' THEN
      v_where := v_where || format(' AND m.cc_addrs::TEXT ILIKE %L',
        '%' || p_filter->>'cc' || '%');
    END IF;

    IF p_filter ? 'bcc' THEN
      v_where := v_where || format(' AND m.bcc_addrs::TEXT ILIKE %L',
        '%' || p_filter->>'bcc' || '%');
    END IF;

    IF p_filter ? 'subject' THEN
      v_where := v_where || format(' AND lower(m.subject) LIKE %L',
        '%' || lower(p_filter->>'subject') || '%');
    END IF;

    IF p_filter ? 'body' THEN
      v_text := lower(p_filter->>'body');
      v_where := v_where || format(' AND m.body_tsv @@ websearch_to_tsquery(''simple'', %L)',
        v_text);
      v_order := format('ts_rank(m.body_tsv, websearch_to_tsquery(''simple'', %L)) DESC, %s', v_text, v_order);
    END IF;

    IF p_filter ? 'hasAttachment' THEN
      v_where := v_where || format(' AND m.has_attachments = %L',
        (p_filter->>'hasAttachment')::BOOL);
    END IF;

    IF p_filter ? 'hasKeyword' THEN
      v_where := v_where || CASE lower(p_filter->>'hasKeyword')
        WHEN '$seen'     THEN ' AND m.is_read = TRUE'
        WHEN '$unseen'   THEN ' AND m.is_read = FALSE'
        WHEN '$flagged'  THEN ' AND m.is_flagged = TRUE'
        WHEN '$draft'    THEN ' AND m.is_draft = TRUE'
        WHEN '$answered' THEN ' AND m.is_answered = TRUE'
        ELSE ''
      END;
    END IF;

    IF p_filter ? 'before' THEN
      v_where := v_where || format(' AND m.received_at < %L', p_filter->>'before');
    END IF;

    IF p_filter ? 'after' THEN
      v_where := v_where || format(' AND m.received_at > %L', p_filter->>'after');
    END IF;

    IF p_filter ? 'minSize' THEN
      v_where := v_where || format(' AND m.size_bytes >= %s', (p_filter->>'minSize')::BIGINT);
    END IF;

    IF p_filter ? 'maxSize' THEN
      v_where := v_where || format(' AND m.size_bytes <= %s', (p_filter->>'maxSize')::BIGINT);
    END IF;
  END IF;

  -- Parse sort (simplified: only property + isAscending)
  IF p_sort IS NOT NULL AND jsonb_array_length(p_sort) > 0 THEN
    DECLARE
      v_sort_prop TEXT := p_sort->0->>'property';
      v_sort_asc  BOOL := COALESCE((p_sort->0->>'isAscending')::BOOL, true);
      v_sort_dir  TEXT;
    BEGIN
      v_sort_dir := CASE
        WHEN COALESCE(v_sort_prop, '') NOT IN ('receivedAt', 'sentAt', 'size', 'subject', 'from') THEN 'DESC'
        WHEN v_sort_asc THEN 'ASC' ELSE 'DESC' END;
      v_order := 'm.pinned_at IS NOT NULL DESC, ' || CASE v_sort_prop
        WHEN 'sentAt'     THEN 'm.sent_at '
        WHEN 'size'       THEN 'm.size_bytes '
        WHEN 'subject'    THEN 'm.subject '
        WHEN 'from'       THEN 'm.from_addr '
        ELSE 'm.received_at '
      END || v_sort_dir || ', m.id ' || v_sort_dir;
    END;
  END IF;

  -- Count total
  EXECUTE format('SELECT COUNT(*) FROM messages m WHERE %s', v_where)
    INTO v_total USING p_mailbox_id;

  -- Fetch ids
  EXECUTE format(
    'SELECT array_agg(id::TEXT) FROM (
      SELECT m.id FROM messages m WHERE %s ORDER BY %s LIMIT %s OFFSET %s
    ) sub',
    v_where, v_order, p_limit, p_position
  ) INTO v_ids USING p_mailbox_id;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'state', v_state::TEXT,
    'canCalculateChanges', false,
    'position', p_position,
    'total', v_total,
    'ids', COALESCE(to_jsonb(v_ids), '[]'::JSONB)
  );
END;
$$ LANGUAGE plpgsql;

DO $postcondition$
DECLARE
    v_owner oid := current_user::regrole;
    v_target oid := pg_catalog.to_regprocedure('public.jmap_email_query(bigint,jsonb,jsonb,integer,integer)');
    v_previous text := pg_catalog.current_setting('setjoin.v010_query_oid');
BEGIN
    IF current_user <> session_user OR v_target IS NULL
       OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc
                  WHERE proname = 'jmap_email_query' AND oid <> v_target) THEN
        RAISE EXCEPTION 'V010 unexpected query identity';
    END IF;

    IF current_user <> 'setjoin_owner' AND v_previous = '' THEN
        REVOKE ALL ON FUNCTION public.jmap_email_query(bigint,jsonb,jsonb,integer,integer) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION public.jmap_email_query(bigint,jsonb,jsonb,integer,integer) TO setjoin_app, setjoin_worker;
    ELSIF current_user <> 'setjoin_owner' OR v_previous IS DISTINCT FROM v_target::text THEN
        RAISE EXCEPTION 'V010 changed installed query identity';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc AS p
        JOIN pg_catalog.pg_language AS l ON l.oid = p.prolang
        WHERE p.oid = v_target AND p.proowner = v_owner AND p.prokind = 'f'
          AND l.lanname = 'plpgsql' AND p.prorettype = 'jsonb'::regtype
          AND NOT p.prosecdef AND NOT p.proretset AND NOT p.proleakproof
          AND NOT p.proisstrict AND p.provolatile = 'v' AND p.proparallel = 'u'
          AND p.prosupport = 0 AND p.provariadic = 0 AND p.proconfig IS NULL
          AND p.proallargtypes IS NULL AND p.proargmodes IS NULL
          AND p.pronargs = 5 AND p.pronargdefaults = 4
          AND p.proargnames = ARRAY['p_mailbox_id','p_filter','p_sort','p_position','p_limit']
          AND pg_catalog.pg_get_expr(p.proargdefaults, 0) = 'NULL::jsonb, NULL::jsonb, 0, 50'
          AND NOT EXISTS (SELECT FROM pg_catalog.pg_depend d
                          WHERE d.classid = 'pg_catalog.pg_proc'::regclass
                            AND d.objid = p.oid AND d.deptype IN ('e','x'))
          AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc, 'UTF8')), 'hex')
              = '2e0bce96b7254435b1ae84794ea25f3ac35192dc84894c8b79343a08be03b27e'
          AND (SELECT count(*) = 3 AND count(DISTINCT a.grantee) = 3
                      AND bool_and(a.grantor = v_owner AND NOT a.is_grantable
                                   AND a.privilege_type = 'EXECUTE'
                                   AND a.grantee IN (v_owner, 'setjoin_app'::regrole, 'setjoin_worker'::regrole))
                 FROM pg_catalog.aclexplode(coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))) a)
          AND pg_catalog.has_function_privilege('setjoin_app', p.oid, 'EXECUTE')
          AND pg_catalog.has_function_privilege('setjoin_worker', p.oid, 'EXECUTE')
    ) THEN
        RAISE EXCEPTION 'V010 query delivery not confirmed';
    END IF;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (10);
