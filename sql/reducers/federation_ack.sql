-- Acknowledge a single peer outbox frame. The sender bounds the sequence
-- by the highest frame sent. The durable bound also accepts a late duplicate
-- after the reaper has deleted the frame. An out-of-window ACK is BZ202.
--
-- The first transition atomically records the opaque operation ID and moves
-- the peer high-water mark forward. Only peer-matched direct chat messages
-- get a delivered tick. Restamp the message sequence for reconnect replay
-- and send the channel sync notification in the same transaction. Room
-- frames, including spoke messages with a numeric stanza, never get ticks.
CREATE OR REPLACE FUNCTION public.federation_ack(
    p_peer_domain text,
    p_peer_seq    bigint
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_stanza_id    text;
  v_content_type text;
  v_message_id   bigint;
  v_channel_id   bigint;
  v_seq          bigint;
  v_ack_window   bigint;
  v_operation    uuid;
BEGIN
  SELECT GREATEST(
           COALESCE((SELECT last_seq FROM federation_peers
                      WHERE peer_domain = p_peer_domain), 0),
           COALESCE((SELECT MAX(peer_seq) FROM federation_outbox
                      WHERE peer_domain = p_peer_domain), 0)
         ) INTO v_ack_window;

  IF p_peer_seq IS NULL OR p_peer_seq < 0 OR p_peer_seq > v_ack_window THEN
    RAISE EXCEPTION 'federation: ack for peer % names seq % outside the enqueued window (0..%) — forged/future ack refused',
      p_peer_domain, p_peer_seq, v_ack_window
      USING ERRCODE='BZ202',
            HINT='{"type":"conflict","detail":"ack sequence outside the enqueued outbox window"}';
  END IF;

  UPDATE federation_outbox AS o SET acked_at = now()
    WHERE peer_domain = p_peer_domain AND peer_seq = p_peer_seq AND acked_at IS NULL
    RETURNING stanza_id, content_type, public.federation_outbox_operation(o)
         INTO v_stanza_id, v_content_type, v_operation;
  IF NOT FOUND THEN RETURN; END IF;

  -- One receipt per newly acknowledged frame, including non-chat frames
  -- and late acknowledgements below the peer's current high-water mark.
  INSERT INTO public.rust_operation_receipts(operation_id, family, command)
  VALUES (v_operation, 'federation', 'outbox');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Missing federation outbox receipt'
      USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
  END IF;

  UPDATE federation_peers SET last_acked_seq = p_peer_seq, updated_at = now()
    WHERE peer_domain = p_peer_domain AND last_acked_seq < p_peer_seq;

  -- Receipt: only on the first (acked_at IS NULL -> acked) transition, and
  -- only for a chat-kind stanza whose id parses as a bigint (defensive —
  -- content_type already guarantees this in practice).
  IF v_content_type = 'application/x-setjoin-chat' THEN
    BEGIN
      v_message_id := v_stanza_id::bigint;
    EXCEPTION WHEN invalid_text_representation THEN
      v_message_id := NULL;
    END;

    IF v_message_id IS NOT NULL THEN
      SELECT m.channel_id INTO v_channel_id
        FROM chat_messages m
        JOIN chat_channels c ON c.id = m.channel_id
       WHERE m.id = v_message_id
         AND c.federated_peer_domain = p_peer_domain;

      IF v_channel_id IS NOT NULL THEN
        UPDATE chat_channels SET change_seq = change_seq + 1
          WHERE id = v_channel_id RETURNING change_seq INTO v_seq;

        UPDATE chat_messages SET seq = v_seq, delivered_at = now()
          WHERE id = v_message_id;

        PERFORM append_chat_change(v_channel_id, v_seq, v_message_id, 'updated');
        PERFORM notify_chat_state(v_channel_id, 'message_delivered', v_message_id, v_seq);
      END IF;
    END IF;
  END IF;
END;
$$;

ALTER FUNCTION public.federation_ack(text,bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.federation_ack(text,bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.federation_ack(text,bigint) TO setjoin_worker;
