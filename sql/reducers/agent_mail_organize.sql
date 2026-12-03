-- Agent safe write_local mail organization (Issue #723, ARCH-039).
-- Supports read/flag toggles, non-sensitive tag/folder updates, archive
-- (removing 'location' tags), and snooze via message_snooze.
-- Hard-rejects moving to Trash (requires mail:act) and reading/modifying
-- Spam or Quarantined tags/messages. Attributes mailbox_audit_log.details
-- with app.current_agent_grant_id.

CREATE OR REPLACE FUNCTION agent_mail_organize(
  p_mailbox_id    BIGINT,
  p_actor_user_id BIGINT,
  p_message_ids   BIGINT[],
  p_ops           JSONB DEFAULT '{}'::JSONB
) RETURNS JSONB AS $$
DECLARE
  v_agent_grant_id TEXT := NULLIF(current_setting('app.current_agent_grant_id', TRUE), '');
  v_ids            BIGINT[];
  v_id             BIGINT;
  v_msg_rec        TIMESTAMPTZ;
  v_missing        BIGINT[] := '{}'::BIGINT[];
  v_move_raw       TEXT;
  v_move_tag_id    BIGINT;
  v_move_name      TEXT;
  v_move_group     TEXT;
  v_add_tags       TEXT[];
  v_rem_tags       TEXT[];
  v_tag_raw        TEXT;
  v_tag_id         BIGINT;
  v_tag_name       TEXT;
  v_tag_group      TEXT;
  v_add_ids        BIGINT[] := '{}'::BIGINT[];
  v_rem_ids        BIGINT[] := '{}'::BIGINT[];
  v_archive        BOOLEAN := COALESCE((p_ops->>'archive')::BOOLEAN, FALSE);
  v_snooze_until   TIMESTAMPTZ;
  v_updates        JSONB := '{}'::JSONB;
  v_msg_patch      JSONB;
  v_kw_patch       JSONB;
  v_loc_id         BIGINT;
  v_update_res     JSONB;
  v_new_state      TEXT := '';
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_actor_user_id IS NULL
       OR p_actor_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint
       OR p_mailbox_id IS NULL
       OR NOT public.rls_mailbox_in_scope(p_mailbox_id) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF p_ops IS NULL OR jsonb_typeof(p_ops) <> 'object' THEN
    RETURN jsonb_build_object('status', 'invalid', 'detail', 'operations payload must be a JSON object');
  END IF;

  SELECT COALESCE(array_agg(DISTINCT x ORDER BY x), '{}'::BIGINT[])
    INTO v_ids
    FROM unnest(COALESCE(p_message_ids, '{}'::BIGINT[])) AS x
   WHERE x IS NOT NULL AND x > 0;

  IF cardinality(v_ids) < 1 OR cardinality(v_ids) > 25 THEN
    RETURN jsonb_build_object('status', 'invalid', 'detail', 'messageIds must contain 1..25 positive IDs');
  END IF;

  v_move_raw := NULLIF(btrim(COALESCE(p_ops->>'moveToFolder', '')), '');
  IF v_archive AND v_move_raw IS NOT NULL THEN
    RETURN jsonb_build_object('status', 'invalid', 'detail', 'cannot specify both archive and moveToFolder');
  END IF;

  IF NULLIF(btrim(COALESCE(p_ops->>'snoozeUntil', '')), '') IS NOT NULL THEN
    v_snooze_until := (p_ops->>'snoozeUntil')::TIMESTAMPTZ;
  END IF;

  -- Reject prohibited folder/tag names up front before any tag lookup.
  IF v_move_raw IS NOT NULL THEN
    IF lower(v_move_raw) = 'trash' THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'trash_requires_act');
    END IF;
    IF lower(v_move_raw) IN ('spam', 'quarantined', 'quarantine') THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'spam_or_quarantined_excluded');
    END IF;
  END IF;

  IF jsonb_typeof(p_ops->'addTags') = 'array' THEN
    SELECT COALESCE(array_agg(btrim(el)), '{}'::TEXT[]) INTO v_add_tags
      FROM jsonb_array_elements_text(p_ops->'addTags') AS el
     WHERE btrim(el) <> '';
  ELSE
    v_add_tags := '{}'::TEXT[];
  END IF;

  IF jsonb_typeof(p_ops->'removeTags') = 'array' THEN
    SELECT COALESCE(array_agg(btrim(el)), '{}'::TEXT[]) INTO v_rem_tags
      FROM jsonb_array_elements_text(p_ops->'removeTags') AS el
     WHERE btrim(el) <> '';
  ELSE
    v_rem_tags := '{}'::TEXT[];
  END IF;

  FOREACH v_tag_raw IN ARRAY v_add_tags || v_rem_tags LOOP
    IF lower(v_tag_raw) = 'trash' THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'trash_requires_act');
    END IF;
    IF lower(v_tag_raw) IN ('spam', 'quarantined', 'quarantine') THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'spam_or_quarantined_excluded');
    END IF;
    IF lower(v_tag_raw) = 'snoozed' THEN
      RETURN jsonb_build_object('status', 'invalid', 'detail', 'use snoozeUntil instead of Snoozed tag');
    END IF;
  END LOOP;

  -- Canonical #481 lock on mailboxes before inspecting messages/tags.
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id FOR UPDATE;

  -- Resolve target folder/tags inside p_mailbox_id and re-check resolved groups/names.
  IF v_move_raw IS NOT NULL THEN
    SELECT id, name, exclusive_group
      INTO v_move_tag_id, v_move_name, v_move_group
      FROM public.tags
     WHERE mailbox_id = p_mailbox_id
       AND (lower(name) = lower(v_move_raw) OR id::text = v_move_raw)
     ORDER BY (id::text = v_move_raw) DESC
     LIMIT 1;

    IF v_move_tag_id IS NULL THEN
      RETURN jsonb_build_object('status', 'tag_not_found', 'tag', v_move_raw);
    END IF;
    IF lower(v_move_name) = 'trash' THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'trash_requires_act');
    END IF;
    IF lower(v_move_name) IN ('spam', 'quarantined') OR v_move_group = 'quarantine' THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'spam_or_quarantined_excluded');
    END IF;
    IF v_move_group IS DISTINCT FROM 'location' THEN
      RETURN jsonb_build_object('status', 'invalid', 'detail', 'moveToFolder target must be a location folder');
    END IF;
  END IF;

  FOREACH v_tag_raw IN ARRAY v_add_tags LOOP
    SELECT id, name, exclusive_group
      INTO v_tag_id, v_tag_name, v_tag_group
      FROM public.tags
     WHERE mailbox_id = p_mailbox_id
       AND (lower(name) = lower(v_tag_raw) OR id::text = v_tag_raw)
     ORDER BY (id::text = v_tag_raw) DESC
     LIMIT 1;

    IF v_tag_id IS NULL THEN
      RETURN jsonb_build_object('status', 'tag_not_found', 'tag', v_tag_raw);
    END IF;
    IF lower(v_tag_name) = 'trash' THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'trash_requires_act');
    END IF;
    IF lower(v_tag_name) IN ('spam', 'quarantined') OR v_tag_group = 'quarantine' THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'spam_or_quarantined_excluded');
    END IF;
    IF v_tag_group = 'snooze' THEN
      RETURN jsonb_build_object('status', 'invalid', 'detail', 'use snoozeUntil instead of snooze tag');
    END IF;
    v_add_ids := array_append(v_add_ids, v_tag_id);
  END LOOP;

  FOREACH v_tag_raw IN ARRAY v_rem_tags LOOP
    SELECT id, name, exclusive_group
      INTO v_tag_id, v_tag_name, v_tag_group
      FROM public.tags
     WHERE mailbox_id = p_mailbox_id
       AND (lower(name) = lower(v_tag_raw) OR id::text = v_tag_raw)
     ORDER BY (id::text = v_tag_raw) DESC
     LIMIT 1;

    IF v_tag_id IS NULL THEN
      RETURN jsonb_build_object('status', 'tag_not_found', 'tag', v_tag_raw);
    END IF;
    IF lower(v_tag_name) IN ('spam', 'quarantined') OR v_tag_group = 'quarantine' THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'spam_or_quarantined_excluded');
    END IF;
    IF lower(v_tag_name) = 'trash' THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'trash_requires_act');
    END IF;
    IF v_tag_group = 'snooze' THEN
      RETURN jsonb_build_object('status', 'invalid', 'detail', 'cannot manually remove snooze tag');
    END IF;
    v_rem_ids := array_append(v_rem_ids, v_tag_id);
  END LOOP;

  -- Verify all target messages exist in p_mailbox_id and none are Spam/Quarantined.
  FOREACH v_id IN ARRAY v_ids LOOP
    SELECT received_at INTO v_msg_rec
      FROM public.messages
     WHERE id = v_id AND mailbox_id = p_mailbox_id AND NOT is_deleted
     FOR UPDATE;

    IF NOT FOUND THEN
      v_missing := array_append(v_missing, v_id);
      CONTINUE;
    END IF;

    IF EXISTS (
      SELECT 1
        FROM public.message_tags mt
        JOIN public.tags t ON t.id = mt.tag_id
       WHERE mt.message_id = v_id
         AND mt.received_at = v_msg_rec
         AND t.mailbox_id = p_mailbox_id
         AND (
           (t.exclusive_group = 'location' AND t.name = 'Spam')
           OR t.exclusive_group = 'quarantine'
           OR t.name = 'Quarantined'
         )
    ) THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'spam_or_quarantined_excluded');
    END IF;
  END LOOP;

  IF cardinality(v_missing) > 0 THEN
    RETURN jsonb_build_object('status', 'not_found', 'missingIds', to_jsonb(v_missing));
  END IF;

  -- Build per-message JMAP Email/set patches for keywords, tags, move, and archive.
  FOREACH v_id IN ARRAY v_ids LOOP
    SELECT received_at INTO v_msg_rec
      FROM public.messages
     WHERE id = v_id AND mailbox_id = p_mailbox_id;

    v_msg_patch := '{}'::jsonb;
    v_kw_patch := '{}'::jsonb;
    IF p_ops ? 'markRead' AND jsonb_typeof(p_ops->'markRead') = 'boolean' THEN
      v_kw_patch := v_kw_patch || jsonb_build_object('keywords/$seen', p_ops->'markRead');
    END IF;
    IF p_ops ? 'flagged' AND jsonb_typeof(p_ops->'flagged') = 'boolean' THEN
      v_kw_patch := v_kw_patch || jsonb_build_object('keywords/$flagged', p_ops->'flagged');
    END IF;
    v_msg_patch := v_msg_patch || v_kw_patch;

    IF v_archive THEN
      FOR v_loc_id IN
        SELECT t.id
          FROM public.message_tags mt
          JOIN public.tags t ON t.id = mt.tag_id
         WHERE mt.message_id = v_id
           AND mt.received_at = v_msg_rec
           AND t.mailbox_id = p_mailbox_id
           AND t.exclusive_group = 'location'
      LOOP
        v_msg_patch := v_msg_patch || jsonb_build_object('mailboxIds/' || v_loc_id::text, NULL);
      END LOOP;
    END IF;

    IF v_move_tag_id IS NOT NULL THEN
      v_msg_patch := v_msg_patch || jsonb_build_object('mailboxIds/' || v_move_tag_id::text, TRUE);
    END IF;

    FOREACH v_tag_id IN ARRAY v_rem_ids LOOP
      v_msg_patch := v_msg_patch || jsonb_build_object('mailboxIds/' || v_tag_id::text, NULL);
    END LOOP;

    FOREACH v_tag_id IN ARRAY v_add_ids LOOP
      v_msg_patch := v_msg_patch || jsonb_build_object('mailboxIds/' || v_tag_id::text, TRUE);
    END LOOP;

    IF v_msg_patch <> '{}'::jsonb THEN
      v_updates := v_updates || jsonb_build_object(v_id::text, v_msg_patch);
    END IF;
  END LOOP;

  IF v_updates <> '{}'::jsonb THEN
    v_update_res := public.jmap_email_set_update(p_mailbox_id, v_updates);
    v_new_state := COALESCE(v_update_res->>'newState', '');
  ELSE
    SELECT jmap_email_state::text INTO v_new_state
      FROM public.mailboxes WHERE id = p_mailbox_id;
  END IF;

  IF v_snooze_until IS NOT NULL THEN
    FOREACH v_id IN ARRAY v_ids LOOP
      PERFORM public.message_snooze(p_mailbox_id, v_id, v_snooze_until);
    END LOOP;
    SELECT jmap_email_state::text INTO v_new_state
      FROM public.mailboxes WHERE id = p_mailbox_id;
  END IF;

  INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
  VALUES (
    p_mailbox_id,
    p_actor_user_id,
    'email_set',
    CASE WHEN cardinality(v_ids) = 1 THEN v_ids[1] ELSE NULL END,
    jsonb_strip_nulls(jsonb_build_object(
      'operation', 'agent_mail_organize',
      'agent_grant_id', v_agent_grant_id,
      'message_ids', to_jsonb(v_ids),
      'archive', CASE WHEN v_archive THEN TRUE ELSE NULL END,
      'move_to_folder', v_move_name,
      'snooze_until', v_snooze_until
    ))
  );

  RETURN jsonb_build_object(
    'status', 'ok',
    'mailboxId', p_mailbox_id,
    'updatedIds', (SELECT COALESCE(jsonb_agg(x::text), '[]'::jsonb) FROM unnest(v_ids) AS x),
    'state', COALESCE(v_new_state, '')
  );
END;
$$ LANGUAGE plpgsql;
