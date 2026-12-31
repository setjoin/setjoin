-- Retention reducers: tag messages with their governing retention policy
-- at delivery time, then purge expired tags on a daily schedule.

-- tag_retention: pick the most specific applicable retention_policy for the
-- target mailbox's domain, or the global default if none is domain-specific.
-- No policy → no tag (retention silently disabled for that domain).
-- Called from deliver() and send() after the message row is committed.
CREATE OR REPLACE FUNCTION tag_retention(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT
) RETURNS VOID AS $$
DECLARE
  v_domain_id BIGINT;
  v_policy    RECORD;
  v_expires   TIMESTAMPTZ;
BEGIN
  -- Domain behind the mailbox via the one resolver seam (ADR-003), not a
  -- hand-join of `mailboxes`. Same lookup; centralises the mapping.
  SELECT domain_id INTO v_domain_id FROM account_scope(p_mailbox_id);

  -- Domain-specific policy wins over global default.
  SELECT * INTO v_policy
  FROM retention_policies
  WHERE (domain_id = v_domain_id) OR (domain_id IS NULL AND is_default)
  ORDER BY (domain_id IS NOT NULL) DESC, id ASC
  LIMIT 1;

  IF v_policy.id IS NULL THEN
    RETURN;
  END IF;

  v_expires := CASE
                 WHEN v_policy.retain_days IS NULL THEN NULL  -- keep forever
                 ELSE p_received_at + make_interval(days => v_policy.retain_days)
               END;

  INSERT INTO message_retention_tags (message_id, received_at, policy_id, expires_at)
  VALUES (p_message_id, p_received_at, v_policy.id, v_expires)
  ON CONFLICT (message_id, received_at) DO NOTHING;
END;
$$ LANGUAGE plpgsql;

-- Keep held messages and mailboxes out of the batch limit. A candidate can
-- become protected while the worker waits, so recheck under the row locks.
CREATE OR REPLACE FUNCTION enforce_retention(p_batch_size INT DEFAULT 1000) RETURNS INT
SET search_path = pg_catalog, public AS $$
DECLARE
  v_cutoff          CONSTANT TIMESTAMPTZ := now();
  v_row             RECORD;
  v_policy_id       BIGINT;
  v_removed         RECORD;
  v_refs            TEXT[] := ARRAY[]::TEXT[];
  v_new_email_state BIGINT;
  v_deleted         INT := 0;
BEGIN
  FOR v_row IN
    WITH batch AS MATERIALIZED (
      SELECT m.mailbox_id, t.message_id, t.received_at, t.policy_id
      FROM message_retention_tags t
      JOIN retention_policies p ON p.id = t.policy_id
      JOIN messages m ON m.id = t.message_id AND m.received_at = t.received_at
      JOIN mailboxes mb ON mb.id = m.mailbox_id
      WHERE t.expires_at IS NOT NULL
        AND t.expires_at <= v_cutoff
        AND p.action = 'delete'
        AND NOT m.held
        AND NOT mb.litigation_hold
      ORDER BY t.expires_at, t.message_id, t.received_at
      LIMIT p_batch_size
    )
    SELECT b.* FROM batch b
    -- Finish locking all selected mailboxes in #481 order before the first message.
    WHERE b.mailbox_id = ANY (ARRAY(
      SELECT mb.id FROM mailboxes mb
      WHERE mb.id IN (SELECT mailbox_id FROM batch)
      ORDER BY mb.id FOR UPDATE
    ))
    ORDER BY b.mailbox_id, b.message_id, b.received_at
  LOOP
    BEGIN
      -- The parent lock also fences new tag references through the FK.
      PERFORM 1 FROM messages m
      WHERE m.mailbox_id = v_row.mailbox_id
        AND m.id = v_row.message_id AND m.received_at = v_row.received_at
      FOR UPDATE;
      CONTINUE WHEN NOT FOUND;

      -- Follow the locked tag to its policy in a fresh statement. Both
      -- expires_at and action can change without changing a key.
      SELECT t.policy_id INTO v_policy_id FROM message_retention_tags t
      WHERE t.message_id = v_row.message_id AND t.received_at = v_row.received_at
      FOR SHARE;
      CONTINUE WHEN NOT FOUND OR v_policy_id <> v_row.policy_id;

      PERFORM 1 FROM retention_policies p WHERE p.id = v_policy_id FOR SHARE;
      CONTINUE WHEN NOT FOUND;

      -- Leave the tag visible to recoverable_item_capture until the FK cascade.
      DELETE FROM messages m
      USING mailboxes mb, message_retention_tags t, retention_policies p
      WHERE m.mailbox_id = v_row.mailbox_id
        AND m.id = v_row.message_id AND m.received_at = v_row.received_at
        AND NOT m.held AND mb.id = m.mailbox_id AND NOT mb.litigation_hold
        AND t.message_id = m.id AND t.received_at = m.received_at
        AND t.policy_id = v_policy_id AND p.id = t.policy_id AND p.action = 'delete'
        AND t.expires_at IS NOT NULL AND t.expires_at <= v_cutoff
      RETURNING m.is_deleted, m.size_bytes, m.raw_ref,
                m.message_id AS rfc_msgid, m.from_addr, m.imap_uid, m.folder_id,
                (SELECT mt.tag_id FROM message_tags mt
                 WHERE mt.message_id = m.id AND mt.received_at = m.received_at
                   AND mt.is_primary LIMIT 1) AS primary_tag_id
      INTO v_removed;
      CONTINUE WHEN NOT FOUND;

      PERFORM trace(v_removed.rfc_msgid, 'expired', v_removed.from_addr, '',
        NULL, jsonb_build_object('policy_action', 'delete',
                                 'mailbox_id', v_row.mailbox_id));

      -- Soft deletion already released quota. Advance JMAP with a precise 'destroyed'
      -- journal entry carrying (collection_id, imap_uid) so both JMAP Email/changes
      -- and IMAP QRESYNC VANISHED observe retention deletes incrementally (#554).
      -- The message_tags ON DELETE CASCADE counter trigger (trg_message_tags_counters)
      -- already decrements tags.total_count/unread_count for this message.
      UPDATE mailboxes
      SET used_bytes         = CASE WHEN v_removed.is_deleted THEN used_bytes
                                    ELSE GREATEST(0, used_bytes - v_removed.size_bytes) END,
          jmap_mailbox_state = jmap_mailbox_state + 1,
          jmap_email_state   = jmap_email_state + 1
      WHERE id = v_row.mailbox_id
      RETURNING jmap_email_state INTO v_new_email_state;
      PERFORM append_email_change(
        v_row.mailbox_id, v_new_email_state, v_row.message_id, 'destroyed',
        COALESCE(v_removed.primary_tag_id, v_removed.folder_id), v_removed.imap_uid
      );

    EXCEPTION WHEN SQLSTATE 'BZ015' THEN
      -- ONLY the litigation-hold trigger (trg_messages_hold_check raises BZ015) is a
      -- "skip this row, keep going" outcome. Catching WHEN OTHERS silently miscounted
      -- every other failure (OOM, constraint/permission error, replication lag) as a
      -- litigation hold and reported apparent success. Let any non-BZ015 exception
      -- propagate so the enforcer fails loudly instead of lying. (Mirrors
      -- content_purge_messages, which had this exact hazard and was narrowed first.)
      CONTINUE;
    END;

    v_deleted := v_deleted + 1;
    -- Only SMTP delivery and submission keys belong here. Leave bare hashes
    -- to mark-and-sweep and keep inline MIME out of the batch and queue.
    IF octet_length(v_removed.raw_ref) <= 72
       AND v_removed.raw_ref COLLATE "C" ~ '^(inbound|blobs)/[0-9a-f]{64}$' THEN
      v_refs := array_append(v_refs, v_removed.raw_ref);
    END IF;
  END LOOP;

  -- As in V007, check all mailboxes after the last deletion. The object
  -- worker rechecks live roots and holds under the per-key lock.
  IF cardinality(v_refs) > 0 THEN
    INSERT INTO public.orphaned_message_blobs(raw_ref)
    SELECT DISTINCT r.ref FROM unnest(v_refs) AS r(ref)
    WHERE NOT EXISTS (SELECT 1 FROM public.messages m WHERE m.raw_ref = r.ref)
    ORDER BY r.ref
    ON CONFLICT DO NOTHING;
  END IF;

  RETURN v_deleted;
END;
$$ LANGUAGE plpgsql;

-- Register pg_cron enforcer: runs daily at 02:05.
-- Batch size scales dynamically with queue depth to prevent multi-year backlogs.
-- [pg_cron→Go cron worker] SELECT cron.schedule('enforce-retention', '5 2 * * *',
--   $$ SELECT enforce_retention(LEAST(GREATEST(1000,
