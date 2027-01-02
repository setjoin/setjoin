-- chat_channel_set_classification.sql — Chat A4a Task 8: the gxp/WORM
-- upgrade reducer.
--
-- SECURITY DEFINER + apply_worker_ownership: chat_channels has no UPDATE
-- policy (V119 FORCE-RLS, deny-by-default is the correct fail-closed
-- interim — Global Constraints). rust_chat_classify_channel checks and locks
-- the verified actor's chat.compliance_manage grant before calling here.
-- Keep this lower-level operation off the application credential.
--
-- Only 'regular' -> 'gxp' is a valid transition (BZ195); the reverse is
-- already forbidden by the V126 trg_chat_channel_no_downgrade_fn trigger
-- (BZ192) — this precondition check is the friendlier belt, not the backstop.
-- retention_days/worm_mode must already be set on the channel (drive's own
-- ordering, drive_space_set_classification.sql:28-31) — Task 11a's admin
-- handler sets them first, then calls this.
--
-- Pillar C2 Task 2 (Q7 arm 2): a channel already bound to a federated room
-- (federated_room_id IS NOT NULL) may never be classified gxp — a WORM
-- claim unenforceable on remote member orgs' independent copies would be a
-- false compliance claim. Arm 1 (federation_room_create refusing a gxp
-- channel, BZ210) lives in federation_room_create.sql; this is the reverse
-- direction, same code.
CREATE OR REPLACE FUNCTION public.chat_channel_set_classification(
  p_admin_user_id BIGINT, p_channel_id BIGINT, p_new TEXT
) RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_old     TEXT;
  v_ret     INT;
  v_worm    TEXT;
  v_room_id TEXT;
  v_chunk   RECORD;
  v_until   TIMESTAMPTZ;
  v_mode    TEXT;
  v_drive_until TIMESTAMPTZ;
BEGIN
  IF NOT public.rls_caller_is_privileged() OR p_admin_user_id IS NULL OR p_admin_user_id <= 0 THEN
    RAISE EXCEPTION 'chat compliance authority required'
      USING ERRCODE='42501', HINT='{"type":"forbidden"}';
  END IF;
  IF NOT COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'feature.chat_compliance'), FALSE) THEN
    RAISE EXCEPTION 'chat compliance is disabled' USING ERRCODE='BZ195',
      HINT='{"type":"invalidArguments","detail":"compliance disabled"}';
  END IF;

  SELECT classification, retention_days, worm_mode, federated_room_id
    INTO v_old, v_ret, v_worm, v_room_id
    FROM public.chat_channels WHERE id = p_channel_id FOR UPDATE;
  IF v_old IS NULL THEN
    RAISE EXCEPTION 'channel % not found', p_channel_id
      USING ERRCODE='BZ195', HINT='{"type":"invalidArguments","detail":"channel not found"}';
  END IF;

  IF p_new IS DISTINCT FROM 'gxp' OR v_old <> 'regular' THEN
    RAISE EXCEPTION 'only a regular channel may be upgraded to gxp'
      USING ERRCODE='BZ195',
            HINT='{"type":"invalidArguments","detail":"only regular -> gxp is a valid transition"}';
  END IF;

  IF v_room_id IS NOT NULL THEN
    RAISE EXCEPTION 'a channel bound to a federated room cannot be classified gxp'
      USING ERRCODE='BZ210', HINT='{"type":"conflict","detail":"channel is bound to a federated room"}';
  END IF;

  IF v_ret IS NULL OR v_worm IS NULL THEN
    RAISE EXCEPTION 'gxp upgrade requires retention_days and worm_mode'
      USING ERRCODE='BZ195', HINT='{"type":"invalidArguments"}';
  END IF;

  v_until := now() + make_interval(days => v_ret);
  UPDATE public.chat_channels SET classification = 'gxp'
   WHERE id = p_channel_id AND classification='regular' AND federated_room_id IS NULL
     AND retention_days=v_ret AND worm_mode=v_worm AND public.rls_caller_is_privileged();
  IF NOT FOUND THEN
    RAISE EXCEPTION 'chat classification changed'
      USING ERRCODE='BZ195', HINT='{"type":"invalidArguments"}';
  END IF;

  PERFORM chat_access_audit(p_admin_user_id, p_channel_id, 'classification.change', 'channel', p_channel_id,
    jsonb_build_object('classification', v_old), jsonb_build_object('classification', 'gxp'), NULL, NULL);

  -- Lock each physical object once in the same order as the Drive writers.
  -- Bind the exact attached revision. Other history and previews are outside
  -- the transition even if they live in this file.
  FOR v_chunk IN
    SELECT c.scope_key,c.sha256 FROM public.drive_chunks c
    JOIN (
      SELECT DISTINCT vc.scope_key,vc.chunk_sha256
        FROM public.chat_messages m
        JOIN public.chat_message_attachments a
          ON a.channel_id=m.channel_id AND a.message_id=m.id
        JOIN public.drive_file_versions v
          ON v.id=a.version_id AND v.file_node_id=a.file_node_id
        JOIN public.drive_version_chunks vc ON vc.version_id=v.id
       WHERE m.channel_id=p_channel_id AND vc.scope_key='g' AND vc.stream='content'
    ) attached ON (attached.scope_key,attached.chunk_sha256)=(c.scope_key,c.sha256)
    ORDER BY c.scope_key,c.sha256 FOR UPDATE OF c
  LOOP
    -- This separate statement sees acknowledgements committed during a
    -- lock wait. Only a GXP Drive content owner permits an Object Lock retry.
    SELECT p.mode,p.deadline INTO v_mode,v_drive_until
      FROM public.drive_worm_policy(v_chunk.scope_key,v_chunk.sha256) p;
    IF FOUND AND v_worm='compliance' AND v_mode IS DISTINCT FROM 'compliance' THEN
      RAISE EXCEPTION 'mixed retention policy unavailable'
        USING ERRCODE='BZ195', HINT='{"type":"invalidArguments"}';
    END IF;
    UPDATE public.drive_chunks c
       SET retain_until=greatest(c.retain_until,v_until,v_drive_until,
             CASE WHEN isfinite(c.worm_applied_until) THEN c.worm_applied_until END),
           worm_applied_until=CASE WHEN v_worm='compliance' AND v_mode='compliance'
                                   THEN NULL ELSE c.worm_applied_until END
     WHERE (c.scope_key,c.sha256)=(v_chunk.scope_key,v_chunk.sha256)
       AND c.scope_key='g' AND EXISTS (
         SELECT 1 FROM public.chat_message_attachments a
         JOIN public.chat_messages m ON m.id=a.message_id AND m.channel_id=a.channel_id
         JOIN public.drive_file_versions v ON v.id=a.version_id AND v.file_node_id=a.file_node_id
         JOIN public.drive_version_chunks vc ON vc.version_id=v.id AND vc.stream='content'
         WHERE a.channel_id=p_channel_id AND vc.scope_key=c.scope_key AND vc.chunk_sha256=c.sha256
       );
    IF NOT FOUND THEN
      RAISE EXCEPTION 'chat attachment retention changed'
        USING ERRCODE='BZ195', HINT='{"type":"invalidArguments"}';
    END IF;
  END LOOP;
END;
$$;

DO $$
BEGIN
  PERFORM public.apply_worker_ownership('public.chat_channel_set_classification(bigint,bigint,text)'::regprocedure);
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='setjoin_app') THEN
    REVOKE EXECUTE ON FUNCTION public.chat_channel_set_classification(bigint,bigint,text) FROM setjoin_app;
  END IF;
END;
$$;
