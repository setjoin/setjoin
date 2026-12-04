-- Read-only Chat query helpers for Agent Access (#722, ARCH-039).
-- Enforces channel membership + guest history floor + spam_quarantined
-- exclusion and projects federation metadata for [EXTERNAL FEDERATED] framing.

CREATE OR REPLACE FUNCTION agent_chat_list_channels(
  p_user_id BIGINT,
  p_query   TEXT DEFAULT NULL,
  p_limit   INT DEFAULT 26,
  p_offset  INT DEFAULT 0
) RETURNS JSONB AS $$
DECLARE
  v_q   TEXT;
  v_lim INT;
  v_off INT;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS NULL
       OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  v_q := NULLIF(btrim(COALESCE(p_query, '')), '');
  IF v_q IS NOT NULL THEN
    v_q := '%' || replace(replace(replace(v_q, '\', '\\'), '%', '\%'), '_', '\_') || '%';
  END IF;

  v_lim := LEAST(GREATEST(COALESCE(p_limit, 26), 1), 26);
  v_off := GREATEST(COALESCE(p_offset, 0), 0);

  RETURN COALESCE((
    SELECT jsonb_agg(item ORDER BY change_seq DESC, channel_id DESC)
      FROM (
        SELECT c.change_seq,
               c.id AS channel_id,
               jsonb_build_object(
                 'id', c.id::text,
                 'kind', c.kind,
                 'name', c.name,
                 'topic', c.topic,
                 'classification', c.classification,
                 'unreadCount', LEAST((
                   SELECT count(*)::int
                     FROM public.chat_messages cm
                    WHERE cm.channel_id = c.id
                      AND cm.parent_message_id IS NULL
                      AND cm.deleted_at IS NULL
                      AND NOT cm.spam_quarantined
                      AND cm.seq > GREATEST(m.last_read_seq, COALESCE(m.history_floor_seq, 0))
                      AND (m.history_floor_seq IS NULL OR cm.created_at >= m.joined_at)
                 ), 100),
                 'hasMention', EXISTS (
                   SELECT 1
                     FROM public.chat_mentions mn
                     JOIN public.chat_messages cm2 ON cm2.id = mn.message_id
                    WHERE mn.mentioned_user_id = p_user_id
                      AND cm2.channel_id = c.id
                      AND cm2.seq > m.last_read_seq
                      AND cm2.seq > COALESCE(m.history_floor_seq, 0)
                      AND (m.history_floor_seq IS NULL OR cm2.created_at >= m.joined_at)
                      AND cm2.deleted_at IS NULL
                      AND NOT cm2.spam_quarantined
                 ),
                 'hasExternalMembers', EXISTS (
                   SELECT 1
                     FROM public.chat_channel_members gx
                    WHERE gx.channel_id = c.id
                      AND EXISTS (
                        SELECT 1 FROM public.guest_account_status(gx.user_id) gs
                         WHERE gs.status IN ('invited', 'active')
                           AND (gs.expires_at IS NULL OR gs.expires_at > now())
                      )
                 ),
                 'federatedPeerDomain', c.federated_peer_domain,
                 'federatedRemoteId', c.federated_remote_id,
                 'federatedRoomId', c.federated_room_id,
                 'isFederatedRoomHub', (c.federated_room_id IS NOT NULL AND c.federated_peer_domain IS NULL),
                 'federatedRoomRemoved', (c.federated_room_removed_at IS NOT NULL)
               ) AS item
          FROM public.chat_channels c
          JOIN public.chat_channel_members m
            ON m.channel_id = c.id AND m.user_id = p_user_id
         WHERE NOT c.is_archived
           AND (
             v_q IS NULL
             OR COALESCE(c.name, '') ILIKE v_q ESCAPE '\'
             OR COALESCE(c.topic, '') ILIKE v_q ESCAPE '\'
             OR COALESCE(c.federated_peer_domain, '') ILIKE v_q ESCAPE '\'
             OR COALESCE(c.federated_remote_id, '') ILIKE v_q ESCAPE '\'
             OR COALESCE(c.federated_room_id, '') ILIKE v_q ESCAPE '\'
           )
         ORDER BY c.change_seq DESC, c.id DESC
         LIMIT v_lim OFFSET v_off
      ) sub
  ), '[]'::jsonb);
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public;

SELECT public.apply_worker_ownership(
  'public.agent_chat_list_channels(bigint,text,integer,integer)'::regprocedure
);

CREATE OR REPLACE FUNCTION agent_chat_read_messages(
  p_user_id    BIGINT,
  p_channel_id BIGINT,
  p_before_seq BIGINT DEFAULT NULL,
  p_limit      INT DEFAULT 26,
  p_around_seq BIGINT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_floor     BIGINT;
  v_joined_at TIMESTAMPTZ;
  v_chan      JSONB;
  v_lim       INT;
  v_msgs      JSONB;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS NULL
       OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT m.history_floor_seq,
         m.joined_at,
         jsonb_build_object(
           'id', c.id::text,
           'kind', c.kind,
           'name', c.name,
           'federatedPeerDomain', c.federated_peer_domain,
           'federatedRemoteId', c.federated_remote_id,
           'federatedRoomId', c.federated_room_id,
           'isFederatedRoomHub', (c.federated_room_id IS NOT NULL AND c.federated_peer_domain IS NULL),
           'federatedRoomRemoved', (c.federated_room_removed_at IS NOT NULL)
         )
    INTO v_floor, v_joined_at, v_chan
    FROM public.chat_channels c
    JOIN public.chat_channel_members m
      ON m.channel_id = c.id AND m.user_id = p_user_id
   WHERE c.id = p_channel_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'not a member of channel %', p_channel_id
      USING ERRCODE = 'BZ163', HINT = '{"type":"forbidden"}';
  END IF;

  v_lim := LEAST(GREATEST(COALESCE(p_limit, 26), 1), 26);

  IF p_around_seq IS NOT NULL THEN
    SELECT COALESCE((
      SELECT jsonb_agg(
        public.chat_message_to_json(cm, p_user_id)
        || jsonb_build_object('federatedOriginDomain', cm.federated_origin_domain)
        ORDER BY cm.seq ASC
      )
      FROM (
        (SELECT * FROM public.chat_messages
          WHERE channel_id = p_channel_id
            AND parent_message_id IS NULL
            AND NOT spam_quarantined
            AND seq > COALESCE(v_floor, 0)
            AND (v_floor IS NULL OR created_at >= v_joined_at)
            AND seq < p_around_seq
          ORDER BY seq DESC LIMIT v_lim)
        UNION ALL
        (SELECT * FROM public.chat_messages
          WHERE channel_id = p_channel_id
            AND parent_message_id IS NULL
            AND NOT spam_quarantined
            AND seq > COALESCE(v_floor, 0)
            AND (v_floor IS NULL OR created_at >= v_joined_at)
            AND seq = p_around_seq)
        UNION ALL
        (SELECT * FROM public.chat_messages
          WHERE channel_id = p_channel_id
            AND parent_message_id IS NULL
            AND NOT spam_quarantined
            AND seq > COALESCE(v_floor, 0)
            AND (v_floor IS NULL OR created_at >= v_joined_at)
            AND seq > p_around_seq
          ORDER BY seq ASC LIMIT v_lim)
      ) cm
    ), '[]'::jsonb) INTO v_msgs;
  ELSE
    SELECT COALESCE((
      SELECT jsonb_agg(
        public.chat_message_to_json(cm, p_user_id)
        || jsonb_build_object('federatedOriginDomain', cm.federated_origin_domain)
        ORDER BY cm.seq DESC
      )
      FROM (
        SELECT * FROM public.chat_messages
         WHERE channel_id = p_channel_id
           AND parent_message_id IS NULL
           AND NOT spam_quarantined
           AND seq > COALESCE(v_floor, 0)
           AND (v_floor IS NULL OR created_at >= v_joined_at)
           AND (p_before_seq IS NULL OR seq < p_before_seq)
         ORDER BY seq DESC
         LIMIT v_lim
      ) cm
    ), '[]'::jsonb) INTO v_msgs;
  END IF;

  RETURN jsonb_build_object(
    'channel', v_chan,
    'messages', v_msgs
  );
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public;

SELECT public.apply_worker_ownership(
  'public.agent_chat_read_messages(bigint,bigint,bigint,integer,bigint)'::regprocedure
);
