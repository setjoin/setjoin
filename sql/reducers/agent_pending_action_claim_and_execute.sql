-- ── 4. Atomic claim + live re-evaluation + savepoint domain execution ────────
CREATE OR REPLACE FUNCTION public.agent_pending_action_claim_and_execute(
  p_user_id BIGINT,
  p_action_id UUID,
  p_ip INET,
  p_context JSONB,
  p_snapshot JSONB
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
  v_user_email TEXT;
  v_user_name TEXT;
  v_act public.agent_pending_actions%ROWTYPE;
  v_cur_status TEXT;
  v_cur_expired BOOLEAN;
  v_grant public.agent_grants%ROWTYPE;
  v_policy public.agent_org_policies%ROWTYPE;
  v_cancel_reason TEXT := NULL;
  v_grant_txt TEXT;
  v_primary_mb BIGINT;
  v_mb_id BIGINT;
  v_mb_row public.mailboxes%ROWTYPE;
  v_is_owner BOOLEAN := FALSE;
  v_payload JSONB;
  v_final_status TEXT := 'executed';
  v_result_summary JSONB := '{}'::JSONB;
  v_error_detail TEXT := NULL;
  v_imip_payload JSONB := NULL;
  v_operation_id UUID;
  v_err_state TEXT;
  v_err_msg TEXT;
  v_err_hint TEXT;
BEGIN
  IF public.agent_pending_action_execution_policy(p_user_id, p_action_id, p_context)
     IS DISTINCT FROM p_snapshot THEN
    RAISE EXCEPTION 'Agent approval policy changed' USING ERRCODE = '42501';
  END IF;

  SELECT email, display_name INTO STRICT v_user_email, v_user_name
    FROM public.users WHERE id = p_user_id;

  -- Atomic single-use claim: concurrent calls serialize on the row lock,
  -- and at most one transitions status from 'pending' -> 'executing'.
  UPDATE public.agent_pending_actions
     SET status = 'executing',
         decided_at = now()
   WHERE id = p_action_id
     AND user_id = p_user_id
     AND status = 'pending'
     AND agent_grant_id::text = p_context->>'grant_id'
     AND expires_at > clock_timestamp()
   RETURNING * INTO v_act;

  IF NOT FOUND THEN
    SELECT status, (expires_at <= clock_timestamp())
      INTO v_cur_status, v_cur_expired
      FROM public.agent_pending_actions
     WHERE id = p_action_id
       AND user_id = p_user_id;
    IF NOT FOUND THEN
      RETURN jsonb_build_object('status', 'not_found');
    END IF;
    IF v_cur_status = 'pending' AND v_cur_expired THEN
      UPDATE public.agent_pending_actions
         SET status = 'expired',
             decided_at = COALESCE(decided_at, now())
       WHERE id = p_action_id AND user_id = p_user_id AND status = 'pending';
      RETURN jsonb_build_object('status', 'expired', 'actionStatus', 'expired');
    END IF;
    RETURN jsonb_build_object('status', 'conflict', 'actionStatus', v_cur_status);
  END IF;

  v_grant_txt := v_act.agent_grant_id::text;

  -- Live re-evaluation of AgentGrant & org policy bounds at approval time.
  SELECT * INTO STRICT v_policy FROM public.agent_org_policies WHERE id = 1;
  SELECT * INTO v_grant
    FROM public.agent_grants
   WHERE id = v_act.agent_grant_id
     AND user_id = p_user_id
   FOR SHARE;

  IF NOT FOUND THEN
    v_cancel_reason := 'grant_not_found';
  ELSIF v_grant.revoked_at IS NOT NULL THEN
    v_cancel_reason := 'grant_revoked';
  ELSIF v_grant.expires_at <= clock_timestamp() THEN
    v_cancel_reason := 'grant_expired';
  ELSIF v_grant.last_used_at + make_interval(secs => v_policy.grant_idle_ttl_seconds) <= clock_timestamp() THEN
    v_cancel_reason := 'grant_idle_expired';
  ELSIF NOT (v_act.required_scope = ANY(v_grant.scopes)) THEN
    v_cancel_reason := 'grant_scope_revoked';
  ELSIF NOT (v_act.required_scope = ANY(v_policy.max_scopes)) THEN
    v_cancel_reason := 'org_policy_scope_disallowed';
  END IF;

  IF v_cancel_reason IS NOT NULL THEN
    UPDATE public.agent_pending_actions
       SET status = 'cancelled',
           error_detail = v_cancel_reason
     WHERE id = v_act.id AND user_id = p_user_id;

    INSERT INTO public.agent_audit_log (
      user_id, agent_grant_id, client_id, surface, tool_or_action,
      target_type, target_ids, outcome, confirmation_id, metadata, client_ip
    )
    VALUES (
      p_user_id, v_act.agent_grant_id, v_act.client_id, 'http',
      'action.approve.' || v_act.tool_name, 'agent_pending_action',
      ARRAY[v_act.id::TEXT], 'denied', v_act.id,
      jsonb_build_object('reason', v_cancel_reason), p_ip
    );

    PERFORM public.app_notify(
      'agent_pending',
      jsonb_build_object('event', 'cancelled', 'user_id', p_user_id, 'action_id', v_act.id::TEXT, 'reason', v_cancel_reason)::text
    );

    RETURN jsonb_build_object(
      'status', 'cancelled',
      'actionId', v_act.id::TEXT,
      'actionStatus', 'cancelled',
      'reason', v_cancel_reason,
      'errorDetail', v_cancel_reason,
      'decidedAt', to_char(v_act.decided_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
    );
  END IF;

  SELECT id INTO v_primary_mb
    FROM public.mailboxes
   WHERE user_id = p_user_id AND is_primary = TRUE
   LIMIT 1;

  v_payload := v_act.payload;

  -- Execute domain mutation inside an implicit savepoint so any BZxxx or
  -- domain rejection transitions the row cleanly to 'failed' with error_detail
  -- instead of leaving 'executing' or rolling back to 'pending'.
  BEGIN
    IF v_act.tool_name = 'mail_send' THEN
      v_mb_id := COALESCE(
        v_act.target_mailbox_id,
        NULLIF(v_payload->>'mailboxId', '')::BIGINT,
        v_primary_mb
      );
      IF v_mb_id IS NULL THEN
        RAISE EXCEPTION 'no target mailbox' USING ERRCODE = 'BZ332';
      END IF;
      IF NOT public.rls_caller_is_privileged() AND NOT public.rls_mailbox_in_scope(v_mb_id) THEN
        RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
      END IF;

      PERFORM 1 FROM public.users WHERE id=p_user_id AND enabled FOR SHARE;
      PERFORM 1 FROM public.mailboxes WHERE id=v_mb_id OR (user_id=p_user_id AND is_primary)
        ORDER BY id FOR UPDATE;
      SELECT * INTO v_mb_row FROM public.mailboxes WHERE id = v_mb_id AND enabled = TRUE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'mailbox unavailable' USING ERRCODE = 'BZ002';
      END IF;
      v_is_owner := (v_mb_row.user_id IS NOT DISTINCT FROM p_user_id);
      IF NOT v_is_owner AND NOT v_grant.allow_delegated_mailboxes THEN
        RAISE EXCEPTION 'delegated mailboxes disabled on grant'
          USING ERRCODE = 'BZ330', HINT = '{"type":"delegated_mailboxes_disabled"}';
      END IF;

      DECLARE
        v_draft_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'draftId', '')), '')::BIGINT;
        v_expected_snap TEXT := NULLIF(btrim(COALESCE(v_payload->>'draftSnapshotSha256', '')), '');
        v_draft_msg public.messages%ROWTYPE;
        v_live_snap JSONB;
        v_from_addr TEXT;
        v_to JSONB;
        v_cc JSONB;
        v_bcc JSONB;
        v_subject TEXT;
        v_body_text TEXT;
        v_in_reply_to TEXT;
        v_references TEXT;
        v_raw_ref TEXT;
        v_msg_id_hdr TEXT;
        v_size_bytes BIGINT;
        v_has_att BOOLEAN := FALSE;
        v_src_id BIGINT := NULL;
        v_src_rec TIMESTAMPTZ := NULL;
        v_sent_id BIGINT;
        v_shared_id BIGINT;
        v_draft_tag_id BIGINT;
        v_cur_state BIGINT;
      BEGIN
        IF v_draft_id IS NOT NULL THEN
          PERFORM 1 FROM public.mailboxes WHERE id = v_mb_id FOR UPDATE;
          SELECT * INTO v_draft_msg
            FROM public.messages
           WHERE id = v_draft_id
             AND mailbox_id = v_mb_id
             AND NOT is_deleted
           FOR UPDATE;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'draft no longer exists'
              USING ERRCODE = 'BZ332', HINT = '{"type":"draft_not_found"}';
          END IF;
          IF NOT v_draft_msg.is_draft THEN
            RAISE EXCEPTION 'target message is no longer a draft'
              USING ERRCODE = 'BZ331', HINT = '{"type":"not_a_draft"}';
          END IF;
          IF EXISTS (
            SELECT 1
              FROM public.message_tags mt
              JOIN public.tags t ON t.id = mt.tag_id
             WHERE mt.message_id = v_draft_msg.id
               AND mt.received_at = v_draft_msg.received_at
               AND t.mailbox_id = v_mb_id
               AND ((t.exclusive_group = 'location' AND t.name = 'Spam')
                    OR t.exclusive_group = 'quarantine'
                    OR t.name = 'Quarantined')
          ) THEN
            RAISE EXCEPTION 'draft is in Spam or Quarantined'
              USING ERRCODE = 'BZ330', HINT = '{"type":"spam_or_quarantined_excluded"}';
          END IF;

          -- Reuse the staging digest under the draft lock. An unavailable
          -- snapshot must fail closed just like an altered one. Compare the
          -- staged wire headers too. Before V322 the digest omitted them, so
          -- clearing a reply could otherwise match an ordinary draft digest.
          v_live_snap := public.agent_pending_action_draft_snapshot(p_user_id, v_mb_id, v_draft_id);
          IF v_expected_snap IS NULL OR
             v_payload->>'inReplyTo' IS DISTINCT FROM v_draft_msg.in_reply_to OR
             v_payload->>'references' IS DISTINCT FROM v_draft_msg.references_hdr OR
             v_live_snap->>'draftSnapshotSha256' IS DISTINCT FROM v_expected_snap THEN
            RAISE EXCEPTION 'draft_modified_after_staging'
              USING ERRCODE = 'BZ331', HINT = '{"type":"draft_modified_after_staging"}';
          END IF;

          v_raw_ref := v_draft_msg.raw_ref;
          v_msg_id_hdr := v_draft_msg.message_id;
          v_from_addr := v_draft_msg.from_addr;
          v_to := v_draft_msg.to_addrs;
          v_cc := v_draft_msg.cc_addrs;
          v_bcc := v_draft_msg.bcc_addrs;
          v_subject := v_draft_msg.subject;
          v_in_reply_to := v_draft_msg.in_reply_to;
          v_references := v_draft_msg.references_hdr;
          v_body_text := COALESCE(v_draft_msg.body_text, '');
          v_size_bytes := v_draft_msg.size_bytes;
          v_has_att := (v_draft_msg.has_attachments OR jsonb_array_length(v_live_snap->'attachments') > 0);
          v_src_id := v_draft_msg.id;
          v_src_rec := v_draft_msg.received_at;
        ELSE
          v_from_addr := COALESCE(NULLIF(btrim(COALESCE(v_payload->>'fromAddr', '')), ''), v_mb_row.email);
          v_to := COALESCE(v_payload->'to', '[]'::jsonb);
          v_cc := COALESCE(v_payload->'cc', '[]'::jsonb);
          v_bcc := COALESCE(v_payload->'bcc', '[]'::jsonb);
          v_subject := COALESCE(v_payload->>'subject', '');
          v_body_text := COALESCE(v_payload->>'bodyText', '');
          v_in_reply_to := NULLIF(btrim(COALESCE(v_payload->>'inReplyTo', '')), '');
          v_references := NULLIF(btrim(COALESCE(v_payload->>'references', '')), '');
          v_msg_id_hdr := '<' || gen_random_uuid()::text || '@agent.setjoin.local>';
          v_raw_ref := 'Message-ID: ' || v_msg_id_hdr || E'\r\n'
            || 'From: ' || public.email_header_value(v_from_addr) || E'\r\n'
            || 'To: ' || public.email_header_value(COALESCE((
                 SELECT string_agg(
                   COALESCE(NULLIF(r->>'name', ''), r->>'email') || ' <' || (r->>'email') || '>', ', '
                 ) FROM jsonb_array_elements(v_to) AS r
               ), '')) || E'\r\n'
            || 'Subject: ' || public.email_header_value(v_subject) || E'\r\n'
            || 'Date: ' || to_char(now() AT TIME ZONE 'UTC', 'Dy, DD Mon YYYY HH24:MI:SS +0000') || E'\r\n'
            || 'Content-Type: text/plain; charset=utf-8' || E'\r\n\r\n' || v_body_text;
          v_size_bytes := octet_length(v_raw_ref);
        END IF;

        v_sent_id := public.send(
          p_user_id, v_mb_id, v_raw_ref, v_msg_id_hdr, v_from_addr,
          v_to, v_cc, v_bcc, v_subject,
          v_in_reply_to, v_references, v_body_text, NULL,
          v_size_bytes, v_has_att,
          NULL, FALSE, FALSE,
          v_src_id, v_src_rec
        );

        -- Only expose the canonical id if the target actually retained it.
        IF v_is_owner OR EXISTS (
          SELECT 1 FROM public.messages m
          WHERE m.mailbox_id=v_mb_id AND m.id=v_sent_id AND m.received_at=now()
            AND m.submission_handed_off
        ) THEN
          v_shared_id := v_sent_id;
        END IF;
        IF v_sent_id IS NULL THEN
          v_final_status := 'awaiting_org_approval';
          v_result_summary := jsonb_build_object(
            'heldForApproval', TRUE,
            'mailboxId', v_mb_id
          );
          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_mb_id, p_user_id, 'email_set', v_draft_id,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_mail_send_held',
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );
        ELSE
          IF v_draft_id IS NOT NULL THEN
            IF v_is_owner AND v_has_att THEN
              INSERT INTO public.message_attachments
                (message_id, received_at, blob_sha256, content_type, filename, content_id, disposition, size_bytes)
              SELECT v_sent_id, ms.received_at, ma.blob_sha256, ma.content_type, ma.filename,
                     ma.content_id, ma.disposition, ma.size_bytes
                FROM public.message_attachments ma, public.messages ms
               WHERE ma.message_id = v_draft_id AND ma.received_at = v_src_rec
                 AND ms.id=v_sent_id AND ms.mailbox_id=v_mb_id AND ms.received_at=now();
            END IF;
            SELECT mt.tag_id INTO v_draft_tag_id
              FROM public.message_tags mt
              JOIN public.tags t ON t.id = mt.tag_id
             WHERE mt.message_id = v_draft_id AND mt.received_at = v_src_rec
               AND t.mailbox_id = v_mb_id AND mt.is_primary = TRUE
             LIMIT 1;
            SELECT jmap_email_state INTO v_cur_state FROM public.mailboxes WHERE id = v_mb_id;
            PERFORM public.delete_draft_message(v_draft_id, v_src_rec, v_mb_id, v_shared_id IS NULL);
            IF v_shared_id IS NOT NULL AND v_cur_state IS NOT NULL THEN
              PERFORM public.append_email_change(
                v_mb_id, v_cur_state, v_draft_id, 'destroyed',
                COALESCE(v_draft_tag_id, v_draft_msg.folder_id), v_draft_msg.imap_uid
              );
            END IF;
          END IF;

          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_mb_id, p_user_id, 'email_set', v_shared_id,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_mail_send',
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );

          v_final_status := 'executed';
          v_result_summary := jsonb_build_object(
            'sentMessageId', v_shared_id::TEXT,
            'mailboxId', v_mb_id
          );
        END IF;
      END;

    ELSIF v_act.tool_name = 'mail_trash' THEN
      v_mb_id := COALESCE(
        v_act.target_mailbox_id,
        NULLIF(v_payload->>'mailboxId', '')::BIGINT,
        v_primary_mb
      );
      IF v_mb_id IS NULL THEN
        RAISE EXCEPTION 'no target mailbox' USING ERRCODE = 'BZ332';
      END IF;
      IF NOT public.rls_caller_is_privileged() AND NOT public.rls_mailbox_in_scope(v_mb_id) THEN
        RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
      END IF;

      SELECT * INTO v_mb_row FROM public.mailboxes WHERE id = v_mb_id AND enabled = TRUE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'mailbox unavailable' USING ERRCODE = 'BZ002';
      END IF;
      v_is_owner := (v_mb_row.user_id IS NOT DISTINCT FROM p_user_id);
      IF NOT v_is_owner AND NOT v_grant.allow_delegated_mailboxes THEN
        RAISE EXCEPTION 'delegated mailboxes disabled on grant'
          USING ERRCODE = 'BZ330', HINT = '{"type":"delegated_mailboxes_disabled"}';
      END IF;
      IF NOT v_is_owner AND NOT EXISTS (
        SELECT 1 FROM public.mailbox_delegates
         WHERE mailbox_id = v_mb_id AND user_id = p_user_id AND permission = 'full_access'
      ) THEN
        RAISE EXCEPTION 'full_access required to trash delegated mail' USING ERRCODE = 'BZ002';
      END IF;

      DECLARE
        v_msg_ids BIGINT[];
        v_found_count INT;
        v_destroy_res JSONB;
        v_tid BIGINT;
      BEGIN
        SELECT COALESCE(array_agg(DISTINCT el::BIGINT ORDER BY el::BIGINT), '{}'::BIGINT[])
          INTO v_msg_ids
          FROM jsonb_array_elements_text(COALESCE(v_payload->'messageIds', '[]'::jsonb)) AS el
         WHERE el ~ '^[1-9][0-9]{0,18}$';

        IF cardinality(v_msg_ids) < 1 OR cardinality(v_msg_ids) > 25 THEN
          RAISE EXCEPTION 'messageIds must contain 1..25 valid IDs' USING ERRCODE = 'BZ331';
        END IF;

        IF EXISTS (
          SELECT 1
            FROM public.messages m
            JOIN public.message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at
            JOIN public.tags t ON t.id = mt.tag_id
           WHERE m.mailbox_id = v_mb_id
             AND m.id = ANY(v_msg_ids)
             AND ((t.exclusive_group = 'location' AND t.name = 'Spam')
                  OR t.exclusive_group = 'quarantine'
                  OR t.name = 'Quarantined')
        ) THEN
          RAISE EXCEPTION 'Spam or Quarantined messages excluded'
            USING ERRCODE = 'BZ330', HINT = '{"type":"spam_or_quarantined_excluded"}';
        END IF;

        SELECT count(*)::int INTO v_found_count
          FROM public.messages
         WHERE mailbox_id = v_mb_id AND id = ANY(v_msg_ids) AND NOT is_deleted;
        IF v_found_count <> cardinality(v_msg_ids) THEN
          RAISE EXCEPTION 'one or more messages not found' USING ERRCODE = 'BZ332';
        END IF;

        v_destroy_res := public.jmap_email_set_destroy(v_mb_id, v_msg_ids);
        IF jsonb_array_length(COALESCE(v_destroy_res->'destroyed', '[]'::jsonb)) = 0 THEN
          RAISE EXCEPTION 'failed to trash messages' USING ERRCODE = 'BZ331';
        END IF;

        FOREACH v_tid IN ARRAY v_msg_ids LOOP
          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_mb_id, p_user_id, 'email_set', v_tid,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_mail_trash',
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );
        END LOOP;

        v_final_status := 'executed';
        v_result_summary := jsonb_build_object(
          'mailboxId', v_mb_id,
          'trashedIds', v_destroy_res->'destroyed',
          'state', COALESCE(v_destroy_res->>'newState', '')
        );
      END;

    ELSIF v_act.tool_name = 'calendar_propose_mutate' THEN
      v_mb_id := COALESCE(
        v_act.target_mailbox_id,
        NULLIF(v_payload->>'mailboxId', '')::BIGINT,
        v_primary_mb
      );
      IF v_mb_id IS NULL THEN
        RAISE EXCEPTION 'no target mailbox' USING ERRCODE = 'BZ332';
      END IF;

      DECLARE
        v_cal_action TEXT := lower(btrim(COALESCE(v_payload->>'action', '')));
        v_cal_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'calendarId', '')), '')::BIGINT;
        v_ev_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'eventId', '')), '')::BIGINT;
        v_delegated_from TEXT := NULLIF(btrim(COALESCE(v_payload->>'delegatedFrom', '')), '');
        v_delegator_id BIGINT;
        v_cal_mb_id BIGINT := v_mb_id;
        v_cal_audit_mb_id BIGINT := v_mb_id;
        v_cal_owner_uid BIGINT;
        v_org_email TEXT := COALESCE(v_delegated_from, v_user_email);
        v_org_name TEXT := COALESCE(v_user_name, '');
        v_clean JSONB;
        v_res JSONB;
        v_created_id BIGINT;
        v_ev_row RECORD;
        v_att JSONB;
        v_has_non_org_att BOOLEAN := FALSE;
        v_invite_row JSONB;
      BEGIN
        IF v_cal_action NOT IN ('create', 'update', 'delete', 'cancel') THEN
          RAISE EXCEPTION 'invalid calendar action' USING ERRCODE = 'BZ331';
        END IF;

        IF v_cal_id IS NOT NULL THEN
          SELECT c.mailbox_id, m.user_id INTO v_cal_mb_id, v_cal_owner_uid
            FROM public.calendars c
            JOIN public.mailboxes m ON m.id = c.mailbox_id
           WHERE c.id = v_cal_id;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'calendar not found' USING ERRCODE = 'BZ332';
          END IF;
        END IF;

        IF v_ev_id IS NOT NULL THEN
          SELECT ce.*, c.mailbox_id AS cal_mailbox_id, m.user_id AS cal_owner_uid
            INTO v_ev_row
            FROM public.calendar_events ce
            JOIN public.calendars c ON c.id = ce.calendar_id
            JOIN public.mailboxes m ON m.id = c.mailbox_id
           WHERE ce.id = v_ev_id
           FOR UPDATE OF ce;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'calendar event not found' USING ERRCODE = 'BZ332';
          END IF;
          v_cal_id := v_ev_row.calendar_id;
          v_cal_mb_id := v_ev_row.cal_mailbox_id;
          v_cal_owner_uid := v_ev_row.cal_owner_uid;
        END IF;

        v_cal_audit_mb_id := CASE
          WHEN public.rls_caller_is_privileged() OR public.rls_mailbox_in_scope(v_cal_mb_id)
            THEN v_cal_mb_id
          ELSE v_mb_id
        END;

        -- Verify authorization on v_cal_mb_id / v_cal_id:
        -- either owner, delegated mailbox (with allow_delegated_mailboxes + permission),
        -- or shared calendar ACL ('write'/'admin').
        IF v_cal_mb_id <> v_primary_mb OR v_delegated_from IS NOT NULL THEN
          IF NOT v_grant.allow_delegated_mailboxes AND v_cal_id IS NULL THEN
            RAISE EXCEPTION 'delegated mailboxes disabled on grant' USING ERRCODE = 'BZ330';
          END IF;
          IF v_cal_owner_uid IS DISTINCT FROM p_user_id THEN
            IF NOT (
              (v_grant.allow_delegated_mailboxes AND EXISTS (
                SELECT 1 FROM public.mailbox_delegates
                 WHERE mailbox_id = v_cal_mb_id
                   AND user_id = p_user_id
                   AND permission IN ('full_access', 'manage_calendar', 'send_as')
              ))
              OR (v_cal_id IS NOT NULL AND (
                public.rls_calendar_acl_for_current_user(v_cal_id, ARRAY['write', 'admin'])
                OR (v_cal_owner_uid IS NOT NULL AND public.calendar_effective_acl(p_user_id, v_cal_owner_uid) IN ('write', 'admin'))
              ))
            ) THEN
              RAISE EXCEPTION 'calendar write permission denied' USING ERRCODE = 'BZ330';
            END IF;
          END IF;
        END IF;

        -- Calendar write access alone never grants the organizer's identity.
        IF v_delegated_from IS NOT NULL THEN
          -- Under application RLS the delegate can read the primary mailbox,
          -- while the delegator's users row may be invisible.
          SELECT ri.user_id, COALESCE(u.display_name, mb.display_name, '')
            INTO v_delegator_id, v_org_name
            FROM public.resolve_identity(v_delegated_from) ri
            JOIN public.mailboxes mb ON mb.id = ri.primary_mailbox
              AND mb.user_id = ri.user_id AND mb.is_primary AND mb.enabled
            LEFT JOIN public.users u ON u.id = ri.user_id
           WHERE ri.user_id = p_user_id OR EXISTS (
             SELECT 1 FROM public.mailbox_delegates d
              WHERE d.mailbox_id = ri.primary_mailbox AND d.user_id = p_user_id
                AND d.permission = 'send_as'
           );
          IF NOT FOUND THEN
            RAISE EXCEPTION 'Organizer identity unavailable'
              USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden"}';
          END IF;
          -- An organizer patch must not override the verified identity.
          v_payload := v_payload - 'organizer';
          IF v_cal_action = 'create' AND v_delegator_id = p_user_id THEN
            -- JMAP treats delegatedFrom as a request for a third-party grant.
            v_payload := (v_payload - 'delegatedFrom') || jsonb_build_object(
              'organizer', jsonb_build_object('email', v_org_email, 'name', v_org_name));
          END IF;
        END IF;

        IF v_cal_action = 'create' THEN
          IF v_cal_id IS NULL THEN
            SELECT id INTO v_cal_id
              FROM public.calendars
             WHERE mailbox_id = v_cal_mb_id AND is_default = TRUE
             LIMIT 1;
            IF v_cal_id IS NULL THEN
              RAISE EXCEPTION 'no default calendar' USING ERRCODE = 'BZ332';
            END IF;
          END IF;

          v_clean := (v_payload - 'action' - 'mailboxId' - 'eventId')
                     || jsonb_build_object('calendarId', v_cal_id::text);
          v_res := public.jmap_calendar_event_set_create(
            v_cal_mb_id,
            p_user_id,
            v_org_email,
            jsonb_build_object('ev', v_clean)
          );
          v_created_id := NULLIF(v_res->'created'->>'ev', '')::BIGINT;
          IF v_created_id IS NULL THEN
            RAISE EXCEPTION 'calendar event creation failed: %', COALESCE((v_res->'notCreated'->'ev')::text, '{}')
              USING ERRCODE = 'BZ331';
          END IF;

          IF EXISTS (
            SELECT 1 FROM public.event_attendees ea
             WHERE ea.event_id = v_created_id
               AND lower(btrim(ea.email)) <> lower(btrim(v_org_email))
          ) THEN
            UPDATE public.calendar_events
               SET is_meeting = TRUE,
                   organizer_email = COALESCE(NULLIF(organizer_email, ''), v_org_email),
                   organizer_name = COALESCE(NULLIF(organizer_name, ''), v_org_name)
             WHERE id = v_created_id AND calendar_id = v_cal_id;

            SELECT p INTO v_imip_payload
              FROM public.calendar_finalize_create_invites(
                v_cal_mb_id, ARRAY[v_created_id], v_org_email, v_org_name
              ) AS p
             LIMIT 1;
          END IF;

          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_cal_audit_mb_id, p_user_id, 'calendar_event_act', NULL,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_calendar_create',
              'event_id', v_created_id::TEXT,
              'calendar_id', v_cal_id::TEXT,
              'calendar_mailbox_id', CASE WHEN v_cal_audit_mb_id <> v_cal_mb_id THEN v_cal_mb_id ELSE NULL END,
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );

          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'action', 'create',
            'eventId', v_created_id::TEXT,
            'calendarId', v_cal_id::TEXT,
            'state', COALESCE(v_res->>'newState', ''),
            'imipPayload', v_imip_payload
          ));

        ELSIF v_cal_action = 'update' THEN
          IF v_ev_id IS NULL THEN
            RAISE EXCEPTION 'eventId is required' USING ERRCODE = 'BZ331';
          END IF;
          v_clean := (v_payload - 'action' - 'mailboxId' - 'eventId' - 'calendarId' - 'attendees' - 'delegatedFrom');
          v_res := public.jmap_calendar_event_set_update(
            v_cal_mb_id,
            jsonb_build_object(v_ev_id::text, v_clean)
          );
          IF (v_res->'notUpdated'->(v_ev_id::text)) IS NOT NULL THEN
            RAISE EXCEPTION 'calendar event update failed' USING ERRCODE = 'BZ331';
          END IF;

          IF v_payload ? 'attendees' AND jsonb_typeof(v_payload->'attendees') = 'array' THEN
            DELETE FROM public.event_attendees WHERE event_id = v_ev_id;
            FOR v_att IN SELECT * FROM jsonb_array_elements(v_payload->'attendees') LOOP
              INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
              VALUES (
                v_ev_id,
                v_att->>'email',
                v_att->>'name',
                COALESCE(v_att->>'role', 'required'),
                'needs-action',
                TRUE
              );
            END LOOP;
          END IF;

          SELECT EXISTS (
            SELECT 1 FROM public.event_attendees ea
             WHERE ea.event_id = v_ev_id
               AND lower(btrim(ea.email)) <> lower(btrim(COALESCE(NULLIF(v_ev_row.organizer_email, ''), v_org_email)))
          ) INTO v_has_non_org_att;

          IF v_has_non_org_att THEN
            UPDATE public.calendar_events
               SET is_meeting = TRUE,
                   organizer_email = COALESCE(NULLIF(organizer_email, ''), v_org_email),
                   organizer_name = COALESCE(NULLIF(organizer_name, ''), v_org_name)
             WHERE id = v_ev_id AND calendar_id = v_cal_id;

            v_invite_row := public.jmap_calendar_event_send_update(v_cal_mb_id, v_ev_id);
            IF v_invite_row ? 'uid' THEN
              v_imip_payload := v_invite_row || jsonb_build_object('method', 'REQUEST');
            END IF;
          END IF;

          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_cal_audit_mb_id, p_user_id, 'calendar_event_act', NULL,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_calendar_update',
              'event_id', v_ev_id::TEXT,
              'calendar_id', v_cal_id::TEXT,
              'calendar_mailbox_id', CASE WHEN v_cal_audit_mb_id <> v_cal_mb_id THEN v_cal_mb_id ELSE NULL END,
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );

          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'action', 'update',
            'eventId', v_ev_id::TEXT,
            'calendarId', v_cal_id::TEXT,
            'state', COALESCE(v_res->>'newState', ''),
            'imipPayload', v_imip_payload
          ));

        ELSIF v_cal_action = 'cancel' THEN
          IF v_ev_id IS NULL THEN
            RAISE EXCEPTION 'eventId is required' USING ERRCODE = 'BZ331';
          END IF;
          IF v_ev_row.is_meeting THEN
            v_invite_row := public.calendar_send_invite(
              v_ev_id,
              COALESCE(NULLIF(v_ev_row.organizer_email, ''), v_org_email),
              v_cal_mb_id
            );
            IF v_invite_row ? 'uid' THEN
              v_imip_payload := v_invite_row || jsonb_build_object('method', 'CANCEL', 'status', 'cancelled');
            END IF;
          END IF;
          v_res := public.calendar_process_itip_cancel(
            v_ev_row.uid,
            v_cal_mb_id,
            COALESCE(NULLIF(v_ev_row.organizer_email, ''), v_org_email),
            NULL
          );
          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_cal_audit_mb_id, p_user_id, 'calendar_event_act', NULL,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_calendar_cancel',
              'event_id', v_ev_id::TEXT,
              'calendar_id', v_cal_id::TEXT,
              'calendar_mailbox_id', CASE WHEN v_cal_audit_mb_id <> v_cal_mb_id THEN v_cal_mb_id ELSE NULL END,
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );
          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'action', 'cancel',
            'eventId', v_ev_id::TEXT,
            'calendarId', v_cal_id::TEXT,
            'cancelled', TRUE,
            'imipPayload', v_imip_payload
          ));

        ELSIF v_cal_action = 'delete' THEN
          IF v_ev_id IS NULL THEN
            RAISE EXCEPTION 'eventId is required' USING ERRCODE = 'BZ331';
          END IF;
          IF v_ev_row.is_meeting THEN
            v_invite_row := public.calendar_send_invite(
              v_ev_id,
              COALESCE(NULLIF(v_ev_row.organizer_email, ''), v_org_email),
              v_cal_mb_id
            );
            IF v_invite_row ? 'uid' THEN
              v_imip_payload := v_invite_row || jsonb_build_object('method', 'CANCEL', 'status', 'cancelled');
            END IF;
          END IF;
          v_res := public.jmap_calendar_event_set_destroy(v_cal_mb_id, ARRAY[v_ev_id]);
          IF jsonb_array_length(COALESCE(v_res->'destroyed', '[]'::jsonb)) = 0 THEN
            RAISE EXCEPTION 'calendar event delete failed' USING ERRCODE = 'BZ332';
          END IF;
          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_cal_audit_mb_id, p_user_id, 'calendar_event_act', NULL,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_calendar_delete',
              'event_id', v_ev_id::TEXT,
              'calendar_id', v_cal_id::TEXT,
              'calendar_mailbox_id', CASE WHEN v_cal_audit_mb_id <> v_cal_mb_id THEN v_cal_mb_id ELSE NULL END,
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );
          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'action', 'delete',
            'eventId', v_ev_id::TEXT,
            'calendarId', v_cal_id::TEXT,
            'state', COALESCE(v_res->>'newState', ''),
            'imipPayload', v_imip_payload
          ));
        END IF;
      END;

    ELSIF v_act.tool_name = 'drive_share' THEN
      DECLARE
        v_space_id       BIGINT := NULLIF(btrim(COALESCE(v_payload->>'spaceId', '')), '')::BIGINT;
        v_folder_node_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'folderNodeId', '')), '')::BIGINT;
        v_grantee_id     BIGINT := NULLIF(btrim(COALESCE(v_payload->>'granteeUserId', '')), '')::BIGINT;
        v_role           TEXT := lower(btrim(COALESCE(v_payload->>'role', '')));
        v_space          public.drive_spaces%ROWTYPE;
        v_folder_space   BIGINT;
        v_folder_kind    TEXT;
        v_precheck       JSONB;
        v_res            JSONB;
      BEGIN
        IF v_space_id IS NULL OR v_grantee_id IS NULL OR v_role = '' THEN
          RAISE EXCEPTION 'invalid drive_share payload' USING ERRCODE = 'BZ331';
        END IF;

        PERFORM public.drive_tree_lock(v_space_id);
        SELECT * INTO v_space FROM public.drive_spaces WHERE id = v_space_id FOR SHARE;
        IF NOT FOUND THEN
          RAISE EXCEPTION 'drive space not found'
            USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
        END IF;
        IF v_space.classification <> 'regular'
           OR v_space.chat_channel_id IS NOT NULL
           OR v_space.meeting_id IS NOT NULL THEN
          RAISE EXCEPTION 'drive space is excluded from agent access'
            USING ERRCODE = 'BZ330', HINT = '{"type":"excluded_space"}';
        END IF;

        v_precheck := public.agent_drive_share_precheck(
          p_user_id, v_space_id, v_folder_node_id, NULL, v_grantee_id, v_role
        );
        IF COALESCE(v_precheck->>'status', '') <> 'ok' THEN
          IF v_precheck->>'status' = 'not_found' THEN
            RAISE EXCEPTION 'drive share target not found'
              USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
          ELSIF v_precheck->>'status' = 'excluded' THEN
            RAISE EXCEPTION 'drive space is excluded from agent access'
              USING ERRCODE = 'BZ330', HINT = '{"type":"excluded_space"}';
          ELSIF v_precheck->>'status' = 'forbidden' THEN
            RAISE EXCEPTION 'drive share forbidden: %', COALESCE(v_precheck->>'reason', 'forbidden')
              USING ERRCODE = 'BZ215', HINT = '{"type":"forbidden"}';
          ELSE
            RAISE EXCEPTION 'invalid drive_share arguments: %', COALESCE(v_precheck->>'detail', 'invalid')
              USING ERRCODE = 'BZ331', HINT = '{"type":"invalid"}';
          END IF;
        END IF;

        IF v_folder_node_id IS NOT NULL THEN
          SELECT space_id, kind INTO v_folder_space, v_folder_kind
            FROM public.drive_nodes
           WHERE id = v_folder_node_id AND deleted_at IS NULL AND purged_at IS NULL
           FOR SHARE;
          IF NOT FOUND OR v_folder_space <> v_space_id OR v_folder_kind <> 'folder' THEN
            RAISE EXCEPTION 'target folder not found' USING ERRCODE = 'BZ332';
          END IF;
          IF NOT public.drive_subtree_admin(p_user_id, v_folder_node_id) THEN
            RAISE EXCEPTION 'folder-admin rights required' USING ERRCODE = 'BZ140';
          END IF;
          v_res := public.drive_folder_member_grant(
            p_user_id, v_space_id, v_folder_node_id, v_grantee_id, v_role
          );
        ELSE
          IF NOT public.drive_runtime_has_space_root_capability(p_user_id, v_space_id, 'manage_acl') THEN
            RAISE EXCEPTION 'manager role required' USING ERRCODE = 'BZ140';
          END IF;
          v_res := public.drive_member_grant(
            p_user_id, v_space_id, v_grantee_id, v_role
          );
        END IF;

        IF v_res->>'status' = 'pending' THEN
          v_final_status := 'awaiting_org_approval';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'heldForApproval', TRUE,
            'approvalRequestId', v_res->'requestId',
            'spaceId', v_space_id,
            'folderNodeId', CASE WHEN v_folder_node_id IS NULL THEN NULL ELSE v_folder_node_id::TEXT END,
            'granteeUserId', v_grantee_id,
            'role', v_role
          ));
        ELSE
          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'status', COALESCE(v_res->>'status', 'granted'),
            'spaceId', v_space_id,
            'folderNodeId', CASE WHEN v_folder_node_id IS NULL THEN NULL ELSE v_folder_node_id::TEXT END,
            'granteeUserId', v_grantee_id,
            'role', v_role
          ));
        END IF;
      END;

    ELSIF v_act.tool_name = 'drive_delete' THEN
      DECLARE
        v_node_id           BIGINT := NULLIF(btrim(COALESCE(v_payload->>'nodeId', '')), '')::BIGINT;
        v_expected_space_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'spaceId', '')), '')::BIGINT;
        v_locked_space_id   BIGINT;
        v_permanent         BOOLEAN := COALESCE((v_payload->>'permanent')::BOOLEAN, FALSE);
        v_node              public.drive_nodes%ROWTYPE;
        v_space             public.drive_spaces%ROWTYPE;
      BEGIN
        IF v_node_id IS NULL THEN
          RAISE EXCEPTION 'nodeId is required' USING ERRCODE = 'BZ331';
        END IF;

        SELECT n.space_id INTO v_locked_space_id FROM public.drive_nodes n
         WHERE n.id = v_node_id AND n.purged_at IS NULL
           AND public.drive_user_has_space_access(p_user_id,n.space_id);
        IF NOT FOUND THEN
          RAISE EXCEPTION 'drive node not found'
            USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
        END IF;
        PERFORM public.drive_tree_lock(v_locked_space_id);
        SELECT * INTO v_node
          FROM public.drive_nodes
         WHERE id = v_node_id AND space_id = v_locked_space_id
         FOR UPDATE;
        IF NOT FOUND OR v_node.purged_at IS NOT NULL THEN
          RAISE EXCEPTION 'drive node not found'
            USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
        END IF;
        IF v_expected_space_id IS NOT NULL AND v_node.space_id <> v_expected_space_id THEN
          RAISE EXCEPTION 'drive node moved after staging'
            USING ERRCODE = 'BZ331', HINT = '{"type":"node_moved_after_staging"}';
        END IF;

        SELECT * INTO v_space FROM public.drive_spaces WHERE id = v_node.space_id FOR SHARE;
        IF NOT FOUND THEN
          RAISE EXCEPTION 'drive space not found'
            USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
        END IF;
        IF v_space.classification <> 'regular'
           OR v_space.chat_channel_id IS NOT NULL
           OR v_space.meeting_id IS NOT NULL THEN
          RAISE EXCEPTION 'drive space is excluded from agent access'
            USING ERRCODE = 'BZ330', HINT = '{"type":"excluded_space"}';
        END IF;

        IF NOT public.drive_runtime_has_node_capability(p_user_id, v_node_id, 'delete') THEN
          RAISE EXCEPTION 'delete capability required' USING ERRCODE = 'BZ140';
        END IF;

        IF v_permanent THEN
          IF v_node.deleted_at IS NULL THEN
            RAISE EXCEPTION 'node must be trashed first' USING ERRCODE = 'BZ141';
          END IF;
          IF NOT public.drive_runtime_has_node_capability(p_user_id, v_node_id, 'manage_acl') THEN
            RAISE EXCEPTION 'manage_acl capability required' USING ERRCODE = 'BZ140';
          END IF;
          PERFORM public.drive_node_destroy(p_user_id, v_node_id);
        ELSE
          IF v_node.deleted_at IS NOT NULL THEN
            RAISE EXCEPTION 'node already deleted' USING ERRCODE = 'BZ332';
          END IF;
          PERFORM public.drive_node_trash(p_user_id, v_node_id);
        END IF;

        v_final_status := 'executed';
        v_result_summary := jsonb_build_object(
          'nodeId', v_node_id::TEXT,
          'spaceId', v_node.space_id,
          'permanent', v_permanent,
          'action', CASE WHEN v_permanent THEN 'destroyed' ELSE 'trashed' END
        );
      END;

    ELSIF v_act.tool_name = 'chat_post_message' THEN
      DECLARE
        v_chat_action   TEXT := lower(btrim(COALESCE(v_payload->>'action', 'post')));
        v_channel_id    BIGINT := NULLIF(btrim(COALESCE(v_payload->>'channelId', '')), '')::BIGINT;
        v_message_id    BIGINT := NULLIF(btrim(COALESCE(v_payload->>'messageId', '')), '')::BIGINT;
        v_parent_id     BIGINT := NULLIF(btrim(COALESCE(v_payload->>'parentMessageId', '')), '')::BIGINT;
        v_body          TEXT := v_payload->>'body';
        v_compliance_on BOOLEAN := COALESCE(
          (SELECT enabled FROM public.feature_toggles WHERE key = 'feature.chat_compliance'),
          FALSE
        );
        v_send_res      JSONB;
        v_new_msg_id    BIGINT;
        v_new_seq       BIGINT;
        v_msg_channel   BIGINT;
      BEGIN
        IF v_chat_action = 'post' THEN
          IF v_channel_id IS NULL THEN
            RAISE EXCEPTION 'channelId is required' USING ERRCODE = 'BZ331';
          END IF;
          v_send_res := public.chat_message_send(
            p_user_id, v_channel_id, v_body, v_parent_id
          );
          v_new_msg_id := (v_send_res->>'messageId')::BIGINT;
          v_new_seq := (v_send_res->>'seq')::BIGINT;
          PERFORM public.chat_access_audit(
            p_user_id, v_channel_id, 'message.send', 'message', v_new_msg_id,
            NULL, jsonb_build_object('seq', v_new_seq, 'confirmation_id', v_act.id::TEXT),
            p_ip, NULL
          );
          v_final_status := 'executed';
          v_result_summary := jsonb_build_object(
            'action', 'post',
            'channelId', v_channel_id::TEXT,
            'messageId', v_new_msg_id::TEXT,
            'seq', v_new_seq
          );
        ELSIF v_chat_action = 'edit' THEN
          IF v_message_id IS NULL THEN
            RAISE EXCEPTION 'messageId is required' USING ERRCODE = 'BZ331';
          END IF;
          SELECT channel_id INTO v_msg_channel
            FROM public.chat_messages
           WHERE id = v_message_id;
          IF v_msg_channel IS NULL OR (v_channel_id IS NOT NULL AND v_msg_channel <> v_channel_id) THEN
            RAISE EXCEPTION 'chat message not found or channel mismatch' USING ERRCODE = 'BZ167';
          END IF;
          v_new_seq := public.chat_message_edit(p_user_id, v_message_id, v_body);
          IF NOT v_compliance_on THEN
            PERFORM public.chat_access_audit(
              p_user_id, v_msg_channel, 'message.edit', 'message', v_message_id,
              NULL, jsonb_build_object('seq', v_new_seq, 'confirmation_id', v_act.id::TEXT),
              p_ip, NULL
            );
          END IF;
          v_final_status := 'executed';
          v_result_summary := jsonb_build_object(
            'action', 'edit',
            'channelId', v_msg_channel::TEXT,
            'messageId', v_message_id::TEXT,
            'seq', v_new_seq
          );
        ELSIF v_chat_action = 'delete' THEN
          IF v_message_id IS NULL THEN
            RAISE EXCEPTION 'messageId is required' USING ERRCODE = 'BZ331';
          END IF;
          SELECT channel_id INTO v_msg_channel
            FROM public.chat_messages
           WHERE id = v_message_id;
          IF v_msg_channel IS NULL OR (v_channel_id IS NOT NULL AND v_msg_channel <> v_channel_id) THEN
            RAISE EXCEPTION 'chat message not found or channel mismatch' USING ERRCODE = 'BZ167';
          END IF;
          v_new_seq := public.chat_message_delete(p_user_id, v_message_id);
          IF NOT v_compliance_on THEN
            PERFORM public.chat_access_audit(
              p_user_id, v_msg_channel, 'message.delete', 'message', v_message_id,
              NULL, jsonb_build_object('seq', v_new_seq, 'confirmation_id', v_act.id::TEXT),
              p_ip, NULL
            );
          END IF;
          v_final_status := 'executed';
          v_result_summary := jsonb_build_object(
            'action', 'delete',
            'channelId', v_msg_channel::TEXT,
            'messageId', v_message_id::TEXT,
            'seq', v_new_seq
          );
        ELSE
          RAISE EXCEPTION 'invalid chat_post_message action: %', v_chat_action
            USING ERRCODE = 'BZ331';
        END IF;
      END;

    ELSE
      RAISE EXCEPTION 'unsupported pending action tool: %', v_act.tool_name
        USING ERRCODE = 'BZ331';
    END IF;

  EXCEPTION WHEN transaction_rollback THEN
    RAISE;
  WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS
      v_err_state = RETURNED_SQLSTATE,
      v_err_msg = MESSAGE_TEXT,
      v_err_hint = PG_EXCEPTION_HINT;
    v_final_status := 'failed';
    v_error_detail := left(
      COALESCE(NULLIF(v_err_state, ''), 'ERR') || ': ' || COALESCE(NULLIF(v_err_msg, ''), 'execution failed'),
      1024
    );
    v_result_summary := jsonb_strip_nulls(jsonb_build_object(
      'sqlstate', NULLIF(v_err_state, ''),
      'hint', NULLIF(v_err_hint, '')
    ));
  END;

  UPDATE public.agent_pending_actions
     SET status = v_final_status,
         result_summary = v_result_summary,
         error_detail = v_error_detail
   WHERE id = v_act.id
     AND user_id = p_user_id
     AND status = 'executing'
   RETURNING * INTO STRICT v_act;

  -- The winning claim holds the action lock through COMMIT. Keep this
  -- outside the domain savepoint so a missing receipt aborts the effect.
  -- Match the Rust confirm-approve envelope using PostgreSQL's canonical UUID.
  IF v_final_status IN ('executed', 'awaiting_org_approval') THEN
    INSERT INTO public.rust_operation_receipts (operation_id, family, command)
    VALUES (
      left(encode(sha256(convert_to('agent-op:confirm-approve:' || v_act.id::text, 'UTF8')), 'hex'), 32)::uuid,
      'agent', 'pending_action.execute'
    )
    RETURNING operation_id INTO STRICT v_operation_id;
  END IF;

  INSERT INTO public.agent_audit_log (
    user_id, agent_grant_id, client_id, surface, tool_or_action,
    target_type, target_ids, outcome, confirmation_id, metadata, client_ip
  )
  VALUES (
    p_user_id,
    v_act.agent_grant_id,
    v_act.client_id,
    'http',
    'action.approve.' || v_act.tool_name,
    'agent_pending_action',
    ARRAY[v_act.id::TEXT],
    CASE
      WHEN v_final_status = 'executed' THEN 'ok'
      WHEN v_final_status = 'awaiting_org_approval' THEN 'confirmation_required'
      ELSE 'error'
    END,
    v_act.id,
    jsonb_strip_nulls(jsonb_build_object(
      'final_status', v_final_status,
      'mailbox_id', v_act.target_mailbox_id,
      'error_detail', v_error_detail
    )),
    p_ip
  );

  PERFORM public.app_notify(
    'agent_pending',
    jsonb_build_object(
      'event', v_final_status,
      'user_id', p_user_id,
      'action_id', v_act.id::TEXT
    )::text
  );
  IF v_primary_mb IS NOT NULL THEN
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || v_primary_mb || ':0:AgentPending');
  END IF;

  -- A domain or receipt wait can outlast a JIT window. Refuse outside the
  -- savepoint so the claim, effects, audit, receipt and notifications roll back.
  IF public.agent_pending_action_execution_policy(p_user_id, p_action_id, p_context)
       IS DISTINCT FROM p_snapshot
     OR v_act.expires_at <= clock_timestamp()
     OR v_grant.expires_at <= clock_timestamp()
     OR v_grant.last_used_at + make_interval(secs => v_policy.grant_idle_ttl_seconds) <= clock_timestamp() THEN
    RAISE EXCEPTION 'Agent approval expired or policy changed' USING ERRCODE = '42501';
  END IF;

  RETURN jsonb_strip_nulls(jsonb_build_object(
    'status', v_final_status,
    'actionId', v_act.id::TEXT,
    'actionStatus', v_final_status,
    'decidedAt', to_char(v_act.decided_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'resultSummary', v_result_summary,
    'errorDetail', v_error_detail
  ));
END;
$$;

REVOKE ALL ON FUNCTION public.agent_pending_action_claim_and_execute(bigint,uuid,inet,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.agent_pending_action_claim_and_execute(bigint,uuid,inet,jsonb,jsonb) TO setjoin_app, setjoin_worker;

CREATE OR REPLACE FUNCTION public.agent_pending_action_claim_and_execute(
  p_user_id BIGINT, p_action_id UUID, p_ip INET DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
  v_context jsonb;
  v_snapshot jsonb;
BEGIN
  IF p_user_id IS NULL OR p_user_id <= 0 THEN
    RAISE EXCEPTION 'agent access unavailable'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;
  IF NOT public.rls_caller_is_privileged()
     AND p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
  END IF;
  SELECT jsonb_build_object('grant_id', agent_grant_id, 'device_id', NULL,
                            'device_hash', '', 'session_device_hash', '', 'country', '')
    INTO v_context FROM public.agent_pending_actions
   WHERE id = p_action_id AND user_id = p_user_id;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;
  v_snapshot := public.agent_pending_action_execution_policy(p_user_id, p_action_id, v_context);
  IF v_snapshot->'conditional_access' IS DISTINCT FROM 'false'::jsonb
     OR v_snapshot->'device_trust_enforcement' IS DISTINCT FROM 'false'::jsonb THEN
    RAISE EXCEPTION 'Agent approval requires verified policy evidence' USING ERRCODE = '42501';
  END IF;
  RETURN public.agent_pending_action_claim_and_execute(p_user_id, p_action_id, p_ip, v_context, v_snapshot);
END;
$$;

REVOKE ALL ON FUNCTION public.agent_pending_action_claim_and_execute(bigint,uuid,inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.agent_pending_action_claim_and_execute(bigint,uuid,inet) TO setjoin_app, setjoin_worker;
