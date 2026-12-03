-- Agent Chat *:act precheck helper (Issue #725, ARCH-039).
-- Validates post, edit, and delete targets, channel membership, archive/post
-- gates, federation flags, and projects channel/federated provenance for
-- immutable human confirmation previews.

CREATE OR REPLACE FUNCTION agent_chat_post_precheck(
  p_user_id    BIGINT,
  p_action     TEXT DEFAULT 'post',
  p_channel_id BIGINT DEFAULT NULL,
  p_message_id BIGINT DEFAULT NULL,
  p_parent_id  BIGINT DEFAULT NULL,
  p_body       TEXT DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_action     TEXT := lower(btrim(COALESCE(p_action, 'post')));
  v_chan       RECORD;
  v_msg        RECORD;
  v_prior_body TEXT := NULL;
  v_msg_id     BIGINT := NULL;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS NULL
       OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF public.is_guest_account(p_user_id) THEN
    RETURN jsonb_build_object('status', 'forbidden', 'reason', 'guest_refused');
  END IF;

  IF v_action NOT IN ('post', 'edit', 'delete') THEN
    RETURN jsonb_build_object('status', 'invalid', 'detail', 'action must be post, edit, or delete');
  END IF;

  IF v_action = 'post' THEN
    IF p_channel_id IS NULL OR p_channel_id <= 0 THEN
      RETURN jsonb_build_object('status', 'invalid', 'detail', 'channelId is required');
    END IF;
    IF NULLIF(btrim(COALESCE(p_body, '')), '') IS NULL THEN
      RETURN jsonb_build_object('status', 'invalid', 'detail', 'body is required');
    END IF;
    IF octet_length(p_body) > 65536 THEN
      RETURN jsonb_build_object('status', 'invalid', 'detail', 'message body exceeds 64 KiB cap');
    END IF;

    SELECT c.id, c.kind, c.name, c.is_archived, c.post_permission,
           c.federated_peer_domain, c.federated_remote_id, c.federated_room_id,
           c.federated_room_removed_at,
           m.role, m.can_post, m.history_floor_seq, m.joined_at
      INTO v_chan
      FROM public.chat_channels c
      JOIN public.chat_channel_members m
        ON m.channel_id = c.id AND m.user_id = p_user_id
     WHERE c.id = p_channel_id;

    IF NOT FOUND THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'not_channel_member');
    END IF;
    IF v_chan.is_archived THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'channel_archived');
    END IF;
    IF v_chan.can_post IS FALSE THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'read_only_member');
    END IF;
    IF v_chan.post_permission = 'admins' AND v_chan.role NOT IN ('owner', 'admin') THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'post_restricted_to_admins');
    END IF;

    IF v_chan.federated_peer_domain IS NOT NULL OR v_chan.federated_room_id IS NOT NULL THEN
      IF NOT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'feature.federation'), FALSE) THEN
        RETURN jsonb_build_object('status', 'forbidden', 'reason', 'federation_disabled');
      END IF;
      IF v_chan.federated_room_removed_at IS NOT NULL THEN
        RETURN jsonb_build_object('status', 'forbidden', 'reason', 'federated_room_removed');
      END IF;
    END IF;

    IF p_parent_id IS NOT NULL AND NOT EXISTS (
      SELECT 1
        FROM public.chat_messages pm
       WHERE pm.id = p_parent_id
         AND pm.channel_id = p_channel_id
         AND pm.deleted_at IS NULL
         AND pm.seq > COALESCE(v_chan.history_floor_seq, 0)
         AND (v_chan.history_floor_seq IS NULL OR pm.created_at >= v_chan.joined_at)
    ) THEN
      RETURN jsonb_build_object('status', 'invalid', 'detail', 'thread parent not in this channel or deleted');
    END IF;
  ELSE
    IF p_message_id IS NULL OR p_message_id <= 0 THEN
      RETURN jsonb_build_object('status', 'invalid', 'detail', 'messageId is required for edit or delete');
    END IF;
    IF v_action = 'edit' THEN
      IF NULLIF(btrim(COALESCE(p_body, '')), '') IS NULL THEN
        RETURN jsonb_build_object('status', 'invalid', 'detail', 'body is required for edit');
      END IF;
      IF octet_length(p_body) > 65536 THEN
        RETURN jsonb_build_object('status', 'invalid', 'detail', 'message body exceeds 64 KiB cap');
      END IF;
    END IF;

    SELECT cm.id AS msg_id, cm.author_id, cm.body,
           c.id, c.kind, c.name, c.is_archived,
           c.federated_peer_domain, c.federated_remote_id, c.federated_room_id,
           m.role
      INTO v_msg
      FROM public.chat_messages cm
      JOIN public.chat_channels c ON c.id = cm.channel_id
      JOIN public.chat_channel_members m
        ON m.channel_id = c.id AND m.user_id = p_user_id
     WHERE cm.id = p_message_id
       AND cm.deleted_at IS NULL
       AND (p_channel_id IS NULL OR cm.channel_id = p_channel_id)
       AND cm.seq > COALESCE(m.history_floor_seq, 0)
       AND (m.history_floor_seq IS NULL OR cm.created_at >= m.joined_at);

    IF NOT FOUND THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'message_forbidden_or_not_found');
    END IF;

    IF v_action = 'edit' AND v_msg.author_id IS DISTINCT FROM p_user_id THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'only_author_may_edit');
    END IF;
    IF v_action = 'delete'
       AND v_msg.author_id IS DISTINCT FROM p_user_id
       AND v_msg.role NOT IN ('owner', 'admin') THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'delete_forbidden');
    END IF;
    IF v_msg.is_archived THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'channel_archived');
    END IF;

    v_chan := v_msg;
    v_msg_id := v_msg.msg_id;
    v_prior_body := v_msg.body;
  END IF;

  RETURN jsonb_build_object(
    'status', 'ok',
    'action', v_action,
    'channelId', v_chan.id::text,
    'channelName', COALESCE(v_chan.name, ''),
    'channelKind', v_chan.kind,
    'federatedPeerDomain', v_chan.federated_peer_domain,
    'federatedRemoteId', v_chan.federated_remote_id,
    'federatedRoomId', v_chan.federated_room_id,
    'isFederatedRoomHub', (v_chan.federated_room_id IS NOT NULL AND v_chan.federated_peer_domain IS NULL),
    'messageId', CASE WHEN v_msg_id IS NULL THEN NULL ELSE v_msg_id::text END,
    'parentMessageId', CASE WHEN v_action = 'post' AND p_parent_id IS NOT NULL THEN p_parent_id::text ELSE NULL END,
    'priorBody', v_prior_body
  );
END;
$$;

SELECT public.apply_worker_ownership(
  'public.agent_chat_post_precheck(bigint,text,bigint,bigint,bigint,text)'::regprocedure
);
