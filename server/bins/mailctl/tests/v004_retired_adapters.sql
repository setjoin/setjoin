-- migration_checkpoint_commit.sql: publish only a fully applied source checkpoint.
CREATE OR REPLACE FUNCTION migration_checkpoint_commit(
  p_job_id bigint,
  p_scope_key text,
  p_cursor_kind text,
  p_cursor_value jsonb,
  p_source_generation bigint,
  p_committed_count bigint
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_uid bigint;
  v_uid_validity bigint;
  v_resume_cursor jsonb;
  v_resume_uids jsonb;
BEGIN
  IF p_scope_key IS NULL OR p_scope_key = '' THEN
    RAISE EXCEPTION 'Invalid migration checkpoint scope' USING ERRCODE='BZ265';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.migration_source_instances
                  WHERE job_id=p_job_id AND generation=p_source_generation) THEN
    RAISE EXCEPTION 'Migration checkpoint source generation mismatch'
      USING ERRCODE='BZ267';
  END IF;

  -- Current binaries write uid; pre-V209 fixtures and binaries wrote lastUID.
  -- Validate either spelling before publishing it, and reject a mixed payload
  -- unless both fields describe the same checkpoint.
  IF p_cursor_kind = 'imap_uid' THEN
    IF jsonb_typeof(p_cursor_value) IS DISTINCT FROM 'object'
       OR NOT (p_cursor_value ? 'uidValidity')
       OR jsonb_typeof(p_cursor_value->'uidValidity') IS DISTINCT FROM 'number'
       OR (NOT (p_cursor_value ? 'uid') AND NOT (p_cursor_value ? 'lastUID'))
       OR ((p_cursor_value ? 'uid')
           AND jsonb_typeof(p_cursor_value->'uid') IS DISTINCT FROM 'number')
       OR ((p_cursor_value ? 'lastUID')
           AND jsonb_typeof(p_cursor_value->'lastUID') IS DISTINCT FROM 'number') THEN
      RAISE EXCEPTION 'Invalid IMAP checkpoint cursor' USING ERRCODE='BZ265';
    END IF;
    BEGIN
      v_uid := COALESCE(p_cursor_value->>'uid', p_cursor_value->>'lastUID')::bigint;
      v_uid_validity := (p_cursor_value->>'uidValidity')::bigint;
      IF v_uid < 0 OR v_uid > 4294967295
         OR v_uid_validity < 1 OR v_uid_validity > 4294967295
         OR ((p_cursor_value ? 'uid') AND (p_cursor_value ? 'lastUID')
             AND (p_cursor_value->>'uid')::bigint <> (p_cursor_value->>'lastUID')::bigint) THEN
        RAISE EXCEPTION 'Invalid IMAP checkpoint cursor' USING ERRCODE='BZ265';
      END IF;
    EXCEPTION
      WHEN invalid_text_representation OR numeric_value_out_of_range THEN
        RAISE EXCEPTION 'Invalid IMAP checkpoint cursor' USING ERRCODE='BZ265';
    END;

    -- Serialize with migration_orchestrate's resume_cursor deep merge. This
    -- preserves the legacy reader projection in the same transaction as the
    -- durable checkpoint publish, without a Go read-modify-write race.
    SELECT COALESCE(resume_cursor::jsonb, '{}'::jsonb)
      INTO v_resume_cursor
      FROM public.migration_jobs
     WHERE id = p_job_id
       FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Migration checkpoint source generation mismatch'
        USING ERRCODE='BZ267';
    END IF;
  END IF;

  INSERT INTO public.migration_checkpoints
    (job_id,scope_key,cursor_kind,cursor_value,source_generation,committed_count)
  VALUES (p_job_id,p_scope_key,p_cursor_kind,p_cursor_value,p_source_generation,p_committed_count)
  ON CONFLICT (job_id,scope_key,cursor_kind) DO UPDATE SET
    cursor_value=EXCLUDED.cursor_value,
    source_generation=EXCLUDED.source_generation,
    committed_count=GREATEST(public.migration_checkpoints.committed_count,
                             EXCLUDED.committed_count),
    committed_at=now();

  IF p_cursor_kind = 'imap_uid' THEN
    IF jsonb_typeof(v_resume_cursor->'uids') = 'object' THEN
      v_resume_uids := v_resume_cursor->'uids';
    ELSE
      -- An old resume_cursor may be the flat {"folder": uid} form. Fold
      -- those numeric entries into the structured projection before adding
      -- the newly committed scope, so enabling source identity loses none.
      SELECT COALESCE(jsonb_object_agg(entry.key, entry.value), '{}'::jsonb)
        INTO v_resume_uids
        FROM jsonb_each(v_resume_cursor) AS entry
       WHERE jsonb_typeof(entry.value) = 'number';
    END IF;
    UPDATE public.migration_jobs
       SET resume_cursor = jsonb_set(
         v_resume_cursor,
         '{uids}',
         v_resume_uids || jsonb_build_object(p_scope_key, v_uid),
         true
       )::text
     WHERE id = p_job_id;
  END IF;
END;
$$;

SELECT public.apply_worker_ownership('migration_checkpoint_commit(bigint,text,text,jsonb,bigint,bigint)'::regprocedure);

-- Compatibility entry point retained for pre-V209 clients. It changes only
-- opt-in/window and preserves any newer QoS preferences already stored for the
-- authenticated user's device.
CREATE OR REPLACE FUNCTION offline_device_opt_in(
    p_mailbox_id BIGINT,
    p_device_id BIGINT,
    p_opt_in BOOLEAN,
    p_window_days INT
) RETURNS VOID AS $$
DECLARE
    v_user_id BIGINT;
    v_background_sync_enabled BOOLEAN := true;
    v_automatic_network_pref TEXT := 'unmetered';
    v_attachment_prefetch_pref TEXT := 'never';
BEGIN
    SELECT s.user_id INTO v_user_id FROM account_scope(p_mailbox_id) s;
    IF v_user_id IS NULL THEN
        RETURN; -- Preserve the pre-V209 unknown-mailbox fail-safe contract.
    END IF;
    SELECT background_sync_enabled, automatic_network_pref,
           attachment_prefetch_pref
      INTO v_background_sync_enabled, v_automatic_network_pref,
           v_attachment_prefetch_pref
     FROM user_devices
     WHERE id=p_device_id AND user_id=v_user_id;

    -- A known mailbox with a missing/foreign device still fails loudly through
    -- the canonical reducer, matching the old R3 ownership behavior.

    PERFORM offline_device_set_preferences(
        p_mailbox_id,p_device_id,p_opt_in,p_window_days,
        COALESCE(v_background_sync_enabled,true),
        COALESCE(v_automatic_network_pref,'unmetered'),
        COALESCE(v_attachment_prefetch_pref,'never'));
END;
$$ LANGUAGE plpgsql VOLATILE;
