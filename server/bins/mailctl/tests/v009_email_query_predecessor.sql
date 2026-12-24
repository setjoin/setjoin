-- V009 body for the disposable mailctl upgrade test only.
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
