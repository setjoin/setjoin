-- #767. Keep counters for the rule lifetime, and per-message evidence for seven days.
BEGIN;
SET LOCAL search_path = public, pg_catalog;
ALTER TABLE public.rules
    ADD COLUMN IF NOT EXISTS match_count bigint NOT NULL DEFAULT 0 CHECK (match_count >= 0),
    ADD COLUMN IF NOT EXISTS last_matched_at timestamptz,
    ADD COLUMN IF NOT EXISTS rescue_count bigint NOT NULL DEFAULT 0 CHECK (rescue_count BETWEEN 0 AND match_count);

-- Local parent identity is draft/message metadata. It carries no rule ID.
ALTER TABLE public.messages
    ADD COLUMN IF NOT EXISTS reply_parent_id bigint,
    ADD COLUMN IF NOT EXISTS reply_parent_received_at timestamptz;

-- No message FK: discard can remove its source in this same transaction.
-- Deleting a rule must not erase a previous rescue while the window is live.
CREATE TABLE IF NOT EXISTS public.rule_applications (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    mailbox_id bigint NOT NULL REFERENCES public.mailboxes(id) ON DELETE CASCADE,
    message_id bigint NOT NULL,
    received_at timestamptz NOT NULL,
    rule_id bigint NOT NULL,
    sweep_id uuid,
    applied_at timestamptz NOT NULL DEFAULT now(),
    rescued_at timestamptz,
    rescue_kind text CHECK (rescue_kind IN ('inbox','reply')),
    sender_hash bytea,
    CHECK ((rescued_at IS NULL AND rescue_kind IS NULL AND sender_hash IS NULL)
        OR (rescued_at IS NOT NULL AND rescue_kind IS NOT NULL AND rescued_at >= applied_at
            AND rescued_at < applied_at + interval '168 hours')),
    UNIQUE NULLS NOT DISTINCT (mailbox_id, message_id, received_at, rule_id, sweep_id)
);
CREATE INDEX IF NOT EXISTS rule_applications_expiry_idx
    ON public.rule_applications (applied_at, id);
CREATE INDEX IF NOT EXISTS rule_applications_rescued_sender_idx
    ON public.rule_applications (mailbox_id, sender_hash, applied_at)
    WHERE rescued_at IS NOT NULL;
ALTER TABLE public.rule_applications OWNER TO setjoin_owner;
ALTER TABLE public.rule_applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rule_applications FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rule_applications_app_select ON public.rule_applications;
CREATE POLICY rule_applications_app_select ON public.rule_applications
    FOR SELECT TO setjoin_app USING (
        mailbox_id = (SELECT NULLIF(current_setting('app.current_mailbox_id', true), '')::bigint)
        AND applied_at > now() - interval '168 hours' AND applied_at <= now()
    );
REVOKE ALL ON TABLE public.rule_applications FROM PUBLIC, setjoin_app;
REVOKE ALL ON SEQUENCE public.rule_applications_id_seq FROM PUBLIC, setjoin_app;
GRANT SELECT ON TABLE public.rule_applications TO setjoin_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.rule_applications TO setjoin_worker;

-- Source: sql/reducers/rule_engine_or.sql
-- Validate the stored syntax of every child. Once a group result is decided,
-- its remaining children need no message lookup, conversion or comparison.
CREATE OR REPLACE FUNCTION rule_condition_node(
  p_message RECORD, p_node JSONB, p_compare BOOLEAN
) RETURNS BOOLEAN AS $$
DECLARE
  v_field TEXT := p_node->>'field';
  v_op TEXT := p_node->>'op';
  v_value TEXT := p_node->>'value';
  v_header BOOLEAN := v_field IN ('list_id', 'to_or_cc');
  v_trim CONSTANT TEXT := E' \t\r\n\f\013';
  v_operator TEXT;
  v_item JSONB;
  v_result BOOLEAN;
  v_compare_child BOOLEAN;
  v_child BOOLEAN;
BEGIN
  IF jsonb_typeof(p_node) IS DISTINCT FROM 'object' THEN
    RAISE invalid_text_representation USING MESSAGE = 'rule group child must be a condition or group';
  END IF;
  IF p_node ? 'field' THEN
    IF p_node ? 'conditions' OR p_node ? 'operator'
       OR v_field IS NULL OR v_field NOT IN ('list_id','to_or_cc','from_addr','subject','body',
                                            'spam_score','size_bytes','has_attachments','sender_domain')
       OR v_op IS NULL OR v_op NOT IN ('equals','not_equals','contains','not_contains','starts_with',
                                      'matches_regex','in_list','gt','lt','gt_bytes','lt_bytes','is_true')
       OR (v_op <> 'is_true' AND (v_value IS NULL OR jsonb_typeof(p_node->'value') NOT IN ('string','number','boolean'))) THEN
      RAISE invalid_text_representation USING MESSAGE = 'invalid rule condition field, operator or operand';
    END IF;
    IF v_header THEN
      v_value := btrim(v_value, v_trim);
      IF v_field = 'list_id' AND v_op IN ('equals','not_equals') THEN
        v_value := btrim(normalize_list_id(v_value), v_trim);
      END IF;
      IF jsonb_typeof(p_node->'value') IS DISTINCT FROM 'string' OR NULLIF(v_value,'') IS NULL
         OR v_op NOT IN ('equals','not_equals','contains','not_contains','starts_with','matches_regex','in_list') THEN
        RAISE invalid_text_representation USING MESSAGE = 'invalid rule header comparison';
      END IF;
    END IF;
    -- These casts/compilations concern only the stored operand. The selected
    -- comparison below may separately need to convert this message's value.
    IF v_op IN ('gt','lt') THEN
      PERFORM v_value::NUMERIC;
    ELSIF v_op IN ('gt_bytes','lt_bytes') THEN
      PERFORM v_value::BIGINT;
    ELSIF v_op = 'matches_regex' THEN
      IF v_header THEN
        PERFORM '' ~* v_value;
      ELSE
        PERFORM '' ~ lower(v_value);
      END IF;
    END IF;
    IF p_compare THEN
      RETURN eval_condition(p_message, p_node);
    END IF;
    RETURN FALSE;
  END IF;

  v_operator := CASE WHEN p_node ? 'operator' THEN upper(p_node->>'operator') ELSE 'AND' END;
  IF v_operator IS NULL OR v_operator NOT IN ('AND','OR','NOT')
     OR jsonb_typeof(p_node->'conditions') IS DISTINCT FROM 'array' OR p_node ? 'op' THEN
    RAISE invalid_text_representation USING MESSAGE = 'invalid rule condition group';
  END IF;
  v_result := v_operator <> 'OR';
  FOR v_item IN SELECT * FROM jsonb_array_elements(p_node->'conditions') LOOP
    v_compare_child := p_compare AND CASE WHEN v_operator = 'OR' THEN NOT v_result ELSE v_result END;
    v_child := rule_condition_node(p_message, v_item, v_compare_child);
    IF v_compare_child THEN
      v_result := CASE WHEN v_operator = 'NOT' THEN NOT v_child ELSE v_child END;
    END IF;
  END LOOP;
  RETURN v_result;
END;
$$ LANGUAGE plpgsql STABLE;

-- Adapt the persisted flat-array and grouped forms at the common execution and
-- preview boundary. Only the top level can be a flat implicit conjunction.
CREATE OR REPLACE FUNCTION rule_conditions_match(p_message RECORD, p_program JSONB) RETURNS BOOL AS $$
BEGIN
  CASE jsonb_typeof(p_program)
    WHEN 'array' THEN RETURN rule_condition_node(p_message, jsonb_build_object('conditions', p_program), TRUE);
    WHEN 'object' THEN RETURN rule_condition_node(p_message, p_program, TRUE);
    ELSE RETURN FALSE;
  END CASE;
END;
$$ LANGUAGE plpgsql STABLE;

-- Earlier caller bodies evaluate one top-level leaf/group at a time.
CREATE OR REPLACE FUNCTION eval_conditions(v_msg RECORD, v_conds JSONB) RETURNS BOOL AS $$
BEGIN
  RETURN rule_conditions_match(v_msg, v_conds);
END;
$$ LANGUAGE plpgsql STABLE;

-- Historical sweeps skip the whole forwarding rule, including companion actions
-- and stop_processing. apply_action suppresses other send-time actions during sweeps.
-- p_rule_id (single-rule apply): when non-NULL, only that one rule is evaluated;
--   NULL (default) = all enabled rules, the original behaviour.
CREATE OR REPLACE FUNCTION apply_rules(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT,
  p_side        TEXT,
  p_organize_only BOOLEAN DEFAULT FALSE,
  p_rule_id     BIGINT DEFAULT NULL
) RETURNS VOID LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  PERFORM public.apply_rules(p_message_id, p_received_at, p_mailbox_id,
                             p_side, p_organize_only, p_rule_id, NULL);
END;
$$;

-- A durable sweep passes its UUID across all chunks and retries. NULL is the
-- initial delivery. Standalone organize-only evaluations have no sweep handle.
CREATE OR REPLACE FUNCTION public.apply_rules(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT,
  p_side        TEXT,
  p_organize_only BOOLEAN,
  p_rule_id     BIGINT,
  p_sweep_id    UUID
) RETURNS VOID SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_msg        RECORD;
  v_orig_msgid TEXT;
  v_orig_from  TEXT;
  v_discarded  BOOL := FALSE;
  v_rule       RECORD;
  v_action     JSONB;
BEGIN
  -- Bound delivery-path latency here. Retro sweeps use their worker
  -- transaction's timeout for the entire chunk or legacy scheduled action.
  IF NOT p_organize_only THEN
    PERFORM set_config('statement_timeout', '1000ms', true);
  END IF;

  IF p_side NOT IN ('server', 'outbound') THEN
    RAISE EXCEPTION 'invalid rule evaluation side: %', p_side USING ERRCODE = 'BZ010';
  END IF;

  -- Guard: prevent runaway rule count from degrading delivery performance
  IF (SELECT COUNT(*) FROM rules r
      WHERE r.enabled = TRUE
        AND r.run_on IN ('server', 'both')
        AND (
          (r.is_transport_rule = TRUE)
          OR (p_side = 'server' AND r.is_transport_rule = FALSE AND r.mailbox_id = p_mailbox_id)
        )) > 200 THEN
    RAISE WARNING 'too_many_rules: mailbox % has >200 active rules, delivery performance may degrade', p_mailbox_id;
  END IF;

  SELECT * INTO v_msg FROM messages
  WHERE id = p_message_id AND received_at = p_received_at
    AND mailbox_id = p_mailbox_id;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  v_orig_msgid := v_msg.message_id;
  v_orig_from  := v_msg.from_addr;

  FOR v_rule IN
    SELECT r.* FROM rules r
    WHERE r.enabled = TRUE
      AND r.run_on IN ('server', 'both')
      AND (p_rule_id IS NULL OR r.id = p_rule_id)
      AND (NOT p_organize_only OR NOT (r.actions @> '[{"type":"forward_to"}]'::JSONB))
      AND (
        (r.is_transport_rule = TRUE)
        OR
        (p_side = 'server'
         AND r.is_transport_rule = FALSE
         AND r.mailbox_id = p_mailbox_id)
      )
    ORDER BY r.is_transport_rule DESC, r.priority ASC, r.id ASC
  LOOP
    BEGIN
      IF rule_conditions_match(v_msg, v_rule.conditions) IS NOT TRUE THEN
        CONTINUE;
      END IF;

      -- Claim the exact application in the action subtransaction. A failed
      -- action rolls back this claim, the counter and all companion actions.
      IF p_side = 'server' AND NOT v_rule.is_transport_rule AND public.rls_caller_is_privileged()
         AND jsonb_array_length(v_rule.actions) > 0
         -- Keep the same send-time exclusions as apply_action. A skipped
         -- action can still participate in the rule's stop_processing logic.
         AND (NOT p_organize_only OR (p_sweep_id IS NOT NULL AND EXISTS (
           SELECT 1 FROM jsonb_array_elements(v_rule.actions) action
           WHERE action->>'type' NOT IN ('forward_to','redirect','bcc','append_footer','add_header')
         ))) THEN
        INSERT INTO public.rule_applications (mailbox_id, message_id, received_at, rule_id, sweep_id)
        VALUES (p_mailbox_id, p_message_id, p_received_at, v_rule.id, p_sweep_id)
        ON CONFLICT DO NOTHING;
        IF NOT FOUND THEN
          EXIT WHEN v_rule.stop_processing;
          CONTINUE;
        END IF;
        UPDATE public.rules SET match_count = match_count + 1,
                                last_matched_at = greatest(last_matched_at, now())
         WHERE mailbox_id = p_mailbox_id AND id = v_rule.id AND NOT is_transport_rule;
        IF NOT FOUND THEN
          RAISE no_data_found USING MESSAGE = 'acting rule no longer belongs to this mailbox';
        END IF;
        PERFORM public.rule_personal_changed(p_mailbox_id, NULL, 'rule.match', v_rule.id);
      END IF;

      -- Forward each copy before a local action can remove its source. Preserve
      -- the saved order within each group. The enclosing subtransaction commits
      -- or rolls back the queue entries together with all companion actions.
      FOR v_action IN
        SELECT action FROM jsonb_array_elements(v_rule.actions) WITH ORDINALITY AS a(action, position)
        ORDER BY (action->>'type' IS DISTINCT FROM 'forward_to'), position
      LOOP
        PERFORM apply_action(p_message_id, p_received_at, p_mailbox_id, v_action, v_rule.id, p_organize_only);
        SELECT * INTO v_msg FROM messages
        WHERE id = p_message_id AND received_at = p_received_at
          AND mailbox_id = p_mailbox_id;
        IF NOT FOUND THEN
          v_discarded := TRUE;
          EXIT;
        END IF;
      END LOOP;

      PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
        NULL, jsonb_build_object('rule_id', v_rule.id, 'rule_name', v_rule.name));

      IF v_discarded OR v_rule.stop_processing THEN
        EXIT;
      END IF;
      CONTINUE;

    EXCEPTION
      WHEN invalid_text_representation OR invalid_regular_expression OR numeric_value_out_of_range THEN
        PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
          NULL, jsonb_build_object('rule_id', v_rule.id, 'status', 'skipped_invalid_condition'));
      WHEN OTHERS THEN
        PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
          NULL, jsonb_build_object('rule_id', v_rule.id, 'status', 'skipped_error', 'error', 'rule evaluation failed'));
    END;

    -- PL/pgSQL rolls back table writes on a rule error, but retains variable values.
    -- Evaluate subsequent rules against the stored copy after rollback.
    v_discarded := FALSE;
    SELECT * INTO v_msg FROM messages
    WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;
  END LOOP;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/rules_retro_workqueue.sql
-- Call only while holding the mailbox row lock. Legacy actions count until
-- their dispatcher settles them.
CREATE OR REPLACE FUNCTION public.rules_retro_active_count(p_mailbox_id BIGINT)
RETURNS BIGINT LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
    SELECT (SELECT count(*) FROM public.rules_retro_sweeps
             WHERE mailbox_id = p_mailbox_id AND status IN ('pending','processing'))
         + (SELECT count(*) FROM public.scheduled_actions
             WHERE mailbox_id = p_mailbox_id AND action_kind = 'rules_retro'
               AND status IN ('pending','enqueued','processing'));
$$;

-- A malformed queue payload can be dead-lettered without acquiring a mailbox
-- lock. Reclaim sorting and settlement must resolve the same sweep identifier.
CREATE OR REPLACE FUNCTION public.rules_retro_payload_sweep_id(p_payload JSONB)
RETURNS UUID LANGUAGE plpgsql IMMUTABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
    RETURN (p_payload->>'sweep_id')::UUID;
EXCEPTION WHEN invalid_text_representation THEN
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.rules_retro_execute_chunk(
    p_work_item_id BIGINT,
    p_claim_generation BIGINT,
    p_worker_id TEXT,
    p_chunk_limit INT DEFAULT 200
) RETURNS JSONB LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_item public.work_items;
    v_sweep public.rules_retro_sweeps;
    v_sweep_id UUID;
    v_expected_seq INT;
    v_mailbox_id BIGINT;
    v_batch_cap INT;
    v_msg RECORD;
    v_chunk_done INT := 0;
    v_last_received_at TIMESTAMPTZ;
    v_last_id BIGINT;
    v_more BOOLEAN := FALSE;
    v_truncated BOOLEAN := FALSE;
    v_done BOOLEAN;
    v_status TEXT;
BEGIN
    PERFORM public.work_queue_require_worker();
    IF p_chunk_limit IS NULL OR p_chunk_limit NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'rule sweep chunk limit must be between 1 and 500' USING ERRCODE = 'BZ120';
    END IF;

    -- Work item -> mailbox -> sweep -> messages. The reclaimer skips the
    -- locked item, and every write rolls back together if completion loses its fence.
    SELECT * INTO v_item FROM public.work_items WHERE id = p_work_item_id FOR UPDATE;
    IF NOT FOUND OR v_item.kind <> 'rules.retro_chunk' OR v_item.status <> 'leased'
       OR v_item.claim_generation IS DISTINCT FROM p_claim_generation
       OR v_item.locked_by IS DISTINCT FROM p_worker_id
       OR v_item.lease_expires_at IS NULL OR v_item.lease_expires_at <= clock_timestamp() THEN
        RETURN jsonb_build_object('status', 'lease_lost');
    END IF;

    v_sweep_id := public.rules_retro_payload_sweep_id(v_item.payload);
    v_expected_seq := (v_item.payload->>'chunk_seq')::INT;
    IF v_sweep_id IS NULL OR v_expected_seq IS NULL OR v_expected_seq < 0 THEN
        RAISE EXCEPTION 'invalid rule sweep chunk payload'
            USING ERRCODE = 'BZ040', HINT = '{"type":"invalid_rules_retro_chunk"}';
    END IF;

    SELECT mailbox_id INTO v_mailbox_id FROM public.rules_retro_sweeps WHERE id = v_sweep_id;
    IF FOUND THEN
        PERFORM 1 FROM public.mailboxes WHERE id = v_mailbox_id FOR UPDATE;
    END IF;
    IF NOT FOUND THEN
        v_status := 'missing';
    ELSE
        SELECT * INTO v_sweep FROM public.rules_retro_sweeps WHERE id = v_sweep_id FOR UPDATE;
        IF NOT FOUND OR v_sweep.status NOT IN ('pending','processing')
           OR v_sweep.next_chunk_seq <> v_expected_seq THEN
            v_status := 'stale_noop';
        END IF;
    END IF;

    IF v_status IS NULL AND NOT v_sweep.apply_all THEN
        PERFORM 1 FROM public.rules
         WHERE id = v_sweep.target_rule_id AND mailbox_id = v_mailbox_id AND NOT is_transport_rule
         FOR KEY SHARE;
        IF NOT FOUND THEN
            UPDATE public.rules_retro_sweeps
               SET status = 'failed', error_message = 'rule_deleted', completed_at = now(), updated_at = now()
             WHERE id = v_sweep_id AND mailbox_id = v_mailbox_id;
            v_status := 'rule_deleted';
        END IF;
    END IF;

    IF v_status IS NULL THEN
        v_batch_cap := LEAST(p_chunk_limit, GREATEST(0, 5000 - v_sweep.processed));
        FOR v_msg IN
            SELECT id, received_at FROM public.messages
             WHERE mailbox_id = v_mailbox_id
               AND (v_sweep.cutoff_at IS NULL OR received_at >= v_sweep.cutoff_at)
               AND received_at <= v_sweep.upper_bound_at
               AND (v_sweep.cursor_received_at IS NULL
                    OR (received_at, id) < (v_sweep.cursor_received_at, v_sweep.cursor_message_id))
             ORDER BY received_at DESC, id DESC
             LIMIT v_batch_cap + 1
        LOOP
            IF v_chunk_done = v_batch_cap THEN
                v_more := TRUE;
                EXIT;
            END IF;
            PERFORM public.apply_rules(
                v_msg.id, v_msg.received_at, v_mailbox_id, 'server', TRUE, v_sweep.target_rule_id, v_sweep_id);
            v_chunk_done := v_chunk_done + 1;
            v_last_received_at := v_msg.received_at;
            v_last_id := v_msg.id;
        END LOOP;

        v_truncated := v_more AND v_sweep.processed + v_chunk_done >= 5000;
        v_done := NOT v_more OR v_truncated;
        v_status := CASE WHEN v_done THEN 'done' ELSE 'processing' END;
        UPDATE public.rules_retro_sweeps
           SET status = v_status,
               processed = v_sweep.processed + v_chunk_done,
               truncated = v_sweep.truncated OR v_truncated,
               cursor_received_at = COALESCE(v_last_received_at, v_sweep.cursor_received_at),
               cursor_message_id = COALESCE(v_last_id, v_sweep.cursor_message_id),
               next_chunk_seq = v_expected_seq + 1,
               updated_at = now(),
               completed_at = CASE WHEN v_done THEN now() END
         WHERE id = v_sweep_id AND mailbox_id = v_mailbox_id;

        IF NOT v_done THEN
            PERFORM public.work_enqueue('rules.retro_chunk',
                jsonb_build_object('sweep_id', v_sweep_id, 'chunk_seq', v_expected_seq + 1),
                'rules_retro:' || v_sweep_id || ':' || (v_expected_seq + 1), now(), p_max_attempts => 5);
        END IF;
    END IF;

    -- The row lock fences reclamation but cannot extend the lease. Roll
    -- back the actions, evidence, cursor and successor if time ran out.
    IF v_item.lease_expires_at <= clock_timestamp()
       OR NOT public.work_queue_complete(p_work_item_id, v_item.claim_generation, p_worker_id) THEN
        RAISE EXCEPTION 'rules_retro_execute_chunk: work_queue_complete fence lost';
    END IF;
    RETURN jsonb_build_object('status', v_status);
END;
$$;

-- Called by fail/reclaim with the work item already locked. A stale or
-- malformed item can still be dead-lettered without settling a newer chunk.
CREATE OR REPLACE FUNCTION public.rules_retro_dead_letter(p_payload JSONB, p_error TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_sweep_id UUID := public.rules_retro_payload_sweep_id(p_payload);
    v_chunk_seq INT;
    v_mailbox_id BIGINT;
BEGIN
    PERFORM public.work_queue_require_worker();
    BEGIN
        v_chunk_seq := (p_payload->>'chunk_seq')::INT;
    EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
        RETURN;
    END;

    SELECT mailbox_id INTO v_mailbox_id FROM public.rules_retro_sweeps WHERE id = v_sweep_id;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    PERFORM 1 FROM public.mailboxes WHERE id = v_mailbox_id FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    -- UPDATE acquires the sweep row lock and checks the active sequence together.
    UPDATE public.rules_retro_sweeps
       SET status = 'failed', error_message = public.work_truncate_utf8(p_error, 512),
           completed_at = now(), updated_at = now()
     WHERE id = v_sweep_id AND mailbox_id = v_mailbox_id
       AND status IN ('pending','processing') AND next_chunk_seq = v_chunk_seq;
END;
$$;

-- Called by replay with the dead letter already locked. If the successor
-- enqueue fails, the caller's transaction rolls back the reopen as well.
CREATE OR REPLACE FUNCTION public.rules_retro_reopen(p_payload JSONB)
RETURNS VOID LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_sweep_id UUID := public.rules_retro_payload_sweep_id(p_payload);
    v_chunk_seq INT := (p_payload->>'chunk_seq')::INT;
    v_mailbox_id BIGINT;
    v_sweep public.rules_retro_sweeps;
BEGIN
    PERFORM public.work_queue_require_worker();
    SELECT mailbox_id INTO v_mailbox_id FROM public.rules_retro_sweeps WHERE id = v_sweep_id;
    IF FOUND THEN
        PERFORM 1 FROM public.mailboxes WHERE id = v_mailbox_id FOR UPDATE;
    END IF;
    IF FOUND THEN
        SELECT * INTO v_sweep FROM public.rules_retro_sweeps WHERE id = v_sweep_id FOR UPDATE;
    END IF;
    IF NOT FOUND OR v_sweep.status <> 'failed' OR v_sweep.next_chunk_seq IS DISTINCT FROM v_chunk_seq THEN
        RAISE EXCEPTION 'rule sweep no longer has this failed chunk'
            USING ERRCODE = 'BZ040', HINT = '{"type":"rules_retro_stale_chunk"}';
    END IF;

    IF EXISTS (
        SELECT 1 FROM public.rules_retro_sweeps
         WHERE mailbox_id = v_mailbox_id AND dedup_key = v_sweep.dedup_key
           AND status IN ('pending','processing')
        UNION ALL
        SELECT 1 FROM public.scheduled_actions
         WHERE mailbox_id = v_mailbox_id AND action_kind = 'rules_retro' AND dedup_key = v_sweep.dedup_key
           AND status IN ('pending','enqueued','processing')
    ) THEN
        RAISE EXCEPTION 'a replacement rule sweep is already active'
            USING ERRCODE = 'BZ040', HINT = '{"type":"rules_retro_replacement_active"}';
    END IF;
    IF public.rules_retro_active_count(v_mailbox_id) >= 3 THEN
        RAISE EXCEPTION 'mailbox has three active rule sweeps'
            USING ERRCODE = 'BZ122', HINT = '{"type":"rules_retro_cap"}';
    END IF;

    UPDATE public.rules_retro_sweeps
       SET status = 'processing', error_message = NULL, completed_at = NULL, updated_at = now()
     WHERE id = v_sweep_id AND mailbox_id = v_mailbox_id;
END;
$$;

REVOKE ALL ON FUNCTION
    public.rules_retro_active_count(bigint),
    public.rules_retro_payload_sweep_id(jsonb),
    public.rules_retro_execute_chunk(bigint,bigint,text,integer),
    public.rules_retro_dead_letter(jsonb,text),
    public.rules_retro_reopen(jsonb)
FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION
    public.rules_retro_active_count(bigint),
    public.rules_retro_payload_sweep_id(jsonb),
    public.rules_retro_execute_chunk(bigint,bigint,text,integer),
    public.rules_retro_dead_letter(jsonb,text),
    public.rules_retro_reopen(jsonb)
TO setjoin_worker;

-- Source: sql/reducers/scheduled_action_rules_retro.sql
-- Legacy `rules_retro` handler for sweeps enqueued before V321.
-- Batches the mailbox's historical messages in the requested window through
-- apply_rules with p_organize_only=TRUE (send-time actions are suppressed there,
-- so no historical mail is ever re-sent) and, when a single rule was requested,
-- the p_rule_id filter. Caps the batch and reports an honest truncation flag.
--
-- payload = {rule_id (nullable), window '90d'|'1y'|'all'}; mailbox is the owner column.
-- The processed count + truncated flag are written back onto the action's own
-- payload so the status endpoint can surface "applied to N messages".
-- Returns the dispatcher status JSON {status:'ok'|..., note, processed, truncated}.
CREATE OR REPLACE FUNCTION scheduled_action_rules_retro(p_action scheduled_actions)
RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_mailbox_id BIGINT := p_action.mailbox_id;
    v_rule_id    BIGINT;
    v_window     TEXT;
    v_cutoff     TIMESTAMPTZ;
    v_msg        RECORD;
    v_seen          INT      := 0;
    v_processed     INT      := 0;
    v_truncated     BOOLEAN  := FALSE;
    c_cap CONSTANT INT := 5000;  -- ponytail: fixed cap; make it a system_config knob if a tenant needs deeper sweeps
BEGIN
    PERFORM public.work_queue_require_worker();
    IF v_mailbox_id IS NULL THEN
        RETURN jsonb_build_object('status','ok','note','no mailbox','processed',0,'truncated',false);
    END IF;

    -- Acquire the writer lock before any action can lock a message. Location
    -- actions also require FOR UPDATE, so take that mode at sweep entry.
    PERFORM 1 FROM mailboxes WHERE id = v_mailbox_id FOR UPDATE;

    v_rule_id := NULLIF(p_action.payload->>'rule_id','')::BIGINT;
    v_window  := COALESCE(p_action.payload->>'window','90d');

    v_cutoff := CASE v_window
        WHEN '90d' THEN now() - interval '90 days'
        WHEN '1y'  THEN now() - interval '1 year'
        WHEN 'all' THEN NULL
        ELSE now() - interval '90 days'
    END;

    -- Sweep newest-first; pull one past the cap to detect truncation honestly.
    -- Every organizing action in apply_action (move_to, flag, mark_read,
    -- categorize, archive, delete, discard) already emits its own precise journal row
    -- ('updated' or 'destroyed') + state bump via notify_state_change (#554).
    -- Non-matching candidates therefore emit ZERO spurious journal rows.
    FOR v_msg IN
        SELECT id, received_at
        FROM messages
        WHERE mailbox_id = v_mailbox_id
          AND (v_cutoff IS NULL OR received_at >= v_cutoff)
        ORDER BY received_at DESC
        LIMIT c_cap + 1
    LOOP
        v_seen := v_seen + 1;
        IF v_seen > c_cap THEN
            v_truncated := TRUE;
            EXIT;
        END IF;
        -- organize_only=TRUE: send-time actions are no-ops (no mass re-send).
        PERFORM public.apply_rules(v_msg.id, v_msg.received_at, v_mailbox_id, 'server', TRUE, v_rule_id, p_action.id);
        v_processed := v_processed + 1;
    END LOOP;

    -- Persist the outcome onto the action so the status read path can report it.
    UPDATE scheduled_actions
       SET payload = payload || jsonb_build_object('processed', v_processed, 'truncated', v_truncated)
     WHERE id = p_action.id AND mailbox_id = v_mailbox_id AND action_kind = 'rules_retro';

    RETURN jsonb_build_object(
        'status','ok',
        'note', format('applied to %s message(s)%s', v_processed,
                       CASE WHEN v_truncated THEN ' (truncated at cap)' ELSE '' END),
        'processed', v_processed,
        'truncated', v_truncated);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/rule_was_rescued.sql
-- Pin normalization for application and replay. Never consider two unknown
-- senders related, or expose an address digest shared across mailboxes.
CREATE OR REPLACE FUNCTION public.rule_sender_hash(p_mailbox_id bigint, p_from_addr text)
RETURNS bytea LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT sha256(convert_to(p_mailbox_id::text || '/' ||
        lower(NULLIF(btrim(p_from_addr, E' \t\r\n\f\013'), '')), 'UTF8'));
$$;

-- A candidate can match by exact message, by sender, or by both. Separate
-- probes let the planner stop at one hit in either mailbox-leading index.
CREATE OR REPLACE FUNCTION public.rule_was_rescued(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz, p_from_addr text
) RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.rule_applications
         WHERE mailbox_id = p_mailbox_id AND message_id = p_message_id
           AND received_at = p_received_at AND rescued_at IS NOT NULL AND rescued_at <= now()
           AND applied_at > now() - interval '168 hours' AND applied_at <= now()
    ) OR EXISTS (
        SELECT 1 FROM public.rule_applications
         WHERE mailbox_id = p_mailbox_id AND sender_hash = public.rule_sender_hash(p_mailbox_id, p_from_addr)
           AND rescued_at IS NOT NULL AND rescued_at <= now()
           AND applied_at > now() - interval '168 hours' AND applied_at <= now()
    );
$$;

REVOKE ALL ON FUNCTION public.rule_sender_hash(bigint,text),
    public.rule_was_rescued(bigint,bigint,timestamptz,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_sender_hash(bigint,text),
    public.rule_was_rescued(bigint,bigint,timestamptz,text) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rule_rescue.sql
-- Observe persisted membership. Relabel operations may rewrite unchanged
-- memberships, and scheduled wakes also use added_by = 'user'.
CREATE OR REPLACE FUNCTION public.rule_message_in_inbox(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz
) RETURNS boolean LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.message_tags mt
        JOIN public.tags t ON t.id = mt.tag_id AND t.mailbox_id = p_mailbox_id
         WHERE mt.message_id = p_message_id AND mt.received_at = p_received_at
           AND t.name = 'Inbox' AND t.exclusive_group = 'location'
    );
$$;
REVOKE ALL ON FUNCTION public.rule_message_in_inbox(bigint,bigint,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_message_in_inbox(bigint,bigint,timestamptz) TO setjoin_app, setjoin_worker;

-- The app has SELECT only. Only the Inbox branch can run on a request
-- credential, after the caller has applied a user-initiated tag transition.
CREATE OR REPLACE FUNCTION public.rule_rescue(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz,
    p_kind text, p_actor bigint DEFAULT NULL
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_actor bigint;
    v_rule record;
BEGIN
    IF NULLIF(current_setting('app.current_agent_grant_id', true), '') IS NOT NULL THEN
        RETURN;
    END IF;
    SELECT user_id INTO v_actor FROM public.account_scope(p_mailbox_id);
    IF v_actor IS NULL OR (NOT public.rls_caller_is_privileged() AND (
        v_actor IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint OR
        p_mailbox_id IS DISTINCT FROM NULLIF(current_setting('app.current_mailbox_id', true), '')::bigint
    )) THEN
        RETURN;
    END IF;
    IF p_kind = 'reply' THEN
        IF NOT public.rls_caller_is_privileged() OR p_actor IS DISTINCT FROM v_actor THEN
            RETURN;
        END IF;
    ELSIF p_kind IS DISTINCT FROM 'inbox' OR
        public.rule_message_in_inbox(p_mailbox_id, p_message_id, p_received_at) IS NOT TRUE THEN
        RETURN;
    END IF;

    -- The row lock and recheck of rescued_at win a race exactly once.
    FOR v_rule IN
        WITH rescued AS (
            UPDATE public.rule_applications a
               SET rescued_at = now(), rescue_kind = p_kind,
                   sender_hash = public.rule_sender_hash(p_mailbox_id, m.from_addr)
              FROM public.messages m
             WHERE a.mailbox_id = p_mailbox_id AND a.message_id = p_message_id
               AND a.received_at = p_received_at AND a.rescued_at IS NULL
               AND a.applied_at > now() - interval '168 hours' AND a.applied_at <= now()
               AND m.mailbox_id = p_mailbox_id AND m.id = a.message_id
               AND m.received_at = a.received_at AND NOT m.is_deleted
            RETURNING a.rule_id
        )
        SELECT rule_id, count(*) AS n FROM rescued GROUP BY rule_id ORDER BY rule_id
    LOOP
        UPDATE public.rules SET rescue_count = rescue_count + v_rule.n
         WHERE mailbox_id = p_mailbox_id AND id = v_rule.rule_id AND NOT is_transport_rule;
        IF FOUND THEN
            PERFORM public.rule_personal_changed(p_mailbox_id, v_actor, 'rule.rescue', v_rule.rule_id);
        END IF;
    END LOOP;
END;
$$;

DO $$
DECLARE
    v_granted_create boolean := NOT has_schema_privilege('setjoin_worker', 'public', 'CREATE');
BEGIN
    IF v_granted_create THEN
        GRANT CREATE ON SCHEMA public TO setjoin_worker;
    END IF;
    ALTER FUNCTION public.rule_rescue(bigint,bigint,timestamptz,text,bigint) OWNER TO setjoin_worker;
    IF v_granted_create THEN
        REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION public.rule_rescue(bigint,bigint,timestamptz,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_rescue(bigint,bigint,timestamptz,text,bigint) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/resolve_reply_parent.sql
-- Webmail sends a local Email id as a string. RFC 8621 supplies an array
-- of Message-IDs. A textual header can identify a parent only if it selects a
-- single message in this mailbox. Never choose an arbitrary duplicate.
CREATE OR REPLACE FUNCTION public.resolve_reply_parent(p_mailbox_id bigint, p_reference jsonb)
RETURNS TABLE (id bigint, received_at timestamptz, message_id text, thread_id text)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ref text;
    v_id bigint;
BEGIN
    CASE jsonb_typeof(p_reference)
        WHEN 'string' THEN
            v_ref := p_reference #>> '{}';
            IF v_ref ~ '^[1-9][0-9]{0,18}$' THEN
                IF v_ref::numeric > 9223372036854775807 THEN
                    RETURN;
                END IF;
                v_id := v_ref::bigint;
            END IF;
        WHEN 'array' THEN
            IF jsonb_array_length(p_reference) <> 1 OR jsonb_typeof(p_reference->0) <> 'string' THEN
                RETURN;
            END IF;
            v_ref := p_reference->>0;
        ELSE RETURN;
    END CASE;

    IF left(v_ref, 1) = '<' AND right(v_ref, 1) = '>' THEN
        v_ref := substr(v_ref, 2, length(v_ref) - 2);
    END IF;
    IF v_ref = '' OR v_ref ~ '[[:space:]<>]' THEN
        RETURN;
    END IF;
    RETURN QUERY
        SELECT min(m.id), min(m.received_at), min(m.message_id), min(m.thread_id)
          FROM (
            SELECT candidate.id, candidate.received_at, candidate.message_id, candidate.thread_id
              FROM public.messages candidate
             WHERE v_id IS NOT NULL AND candidate.id = v_id
               AND candidate.mailbox_id = p_mailbox_id AND NOT candidate.is_deleted
            UNION ALL
            SELECT candidate.id, candidate.received_at, candidate.message_id, candidate.thread_id
              FROM public.messages candidate
             WHERE v_id IS NULL AND candidate.message_id IN (v_ref, '<' || v_ref || '>')
               AND candidate.mailbox_id = p_mailbox_id AND NOT candidate.is_deleted
             LIMIT 2
          ) m
        HAVING count(*) = 1;
END;
$$;

REVOKE ALL ON FUNCTION public.resolve_reply_parent(bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.resolve_reply_parent(bigint,jsonb) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/jmap_email.sql (jmap_email_set_update)
CREATE OR REPLACE FUNCTION jmap_email_set_update(
  p_mailbox_id BIGINT,
  p_updates    JSONB
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_id           BIGINT;
  v_patch        JSONB;
  v_updated      JSONB    := '{}'::JSONB;
  v_notUpdated   JSONB    := '{}'::JSONB;
  v_old_state    BIGINT;
  v_new_state    BIGINT;
  v_folder_id    BIGINT;
  v_old_folder   BIGINT;
  v_msg_received_at TIMESTAMPTZ;
  v_is_read      BOOL;
  -- Patchable message fields before/after this message's patch, and whether
  -- anything (fields or labels) actually changed.
  v_fields_before JSONB;
  v_fields_after  JSONB;
  v_changed       BOOL;
  -- RFC 8620 §5.3 JSON Pointer patch-path accumulators (per message).
  v_patch_key     TEXT;
  v_patch_val     JSONB;
  v_patch_type    TEXT;
  v_subkey        TEXT;
  v_patch_kw      JSONB;
  v_has_kw_patch  BOOL;
  v_patch_mb_add  BIGINT[];
  v_patch_mb_del  BIGINT[];
  v_has_mb_patch  BOOL;
  v_patch_err     TEXT;
  v_tag_id_chk    BIGINT;
  -- ponytail: collect successful ids → ONE bump + N journal rows + ONE push after loop.
  v_updated_ids  BIGINT[] := '{}'::BIGINT[];
BEGIN
  -- Capture oldState + acquire canonical #481 mailbox lock BEFORE locking messages.
  SELECT jmap_email_state INTO v_old_state FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  v_new_state := v_old_state;  -- fallback if no messages are updated

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    BEGIN
      -- Verify message exists
      SELECT is_read, received_at,
             jsonb_build_array(is_read, is_flagged, is_answered, is_draft,
                               flag_due_at, flag_reminder_at, pinned_at)
      INTO v_is_read, v_msg_received_at, v_fields_before
      FROM messages WHERE id = v_id AND mailbox_id = p_mailbox_id FOR UPDATE;
      v_changed := FALSE;

      IF NOT FOUND THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;
      SELECT mt.tag_id INTO v_old_folder
      FROM message_tags mt JOIN tags t ON t.id = mt.tag_id AND t.mailbox_id = p_mailbox_id
      WHERE mt.message_id = v_id AND mt.received_at = v_msg_received_at AND mt.is_primary
      LIMIT 1
      FOR UPDATE OF mt;

      IF jsonb_typeof(v_patch) != 'object' THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidPatch', 'description', 'Patch must be a JSON object'));
        CONTINUE;
      END IF;

      -- Parse and validate RFC 8620 §5.3 JSON Pointer patch paths (keywords/*, mailboxIds/*).
      -- Unsupported or conflicting slash paths fail with invalidPatch rather than being
      -- silently acknowledged in updated (#22/#255).
      v_patch_kw     := '{}'::JSONB;
      v_has_kw_patch := FALSE;
      v_patch_mb_add := '{}'::BIGINT[];
      v_patch_mb_del := '{}'::BIGINT[];
      v_has_mb_patch := FALSE;
      v_patch_err    := NULL;

      FOR v_patch_key, v_patch_val IN
        SELECT k, v FROM jsonb_each(v_patch) AS p(k, v) ORDER BY k
      LOOP
        IF position('/' IN v_patch_key) > 0 THEN
          IF v_patch_key LIKE 'keywords/%' THEN
            IF v_patch ? 'keywords' THEN
              v_patch_err := 'Cannot specify both keywords and keywords/* patch paths';
              EXIT;
            END IF;
            v_subkey := replace(replace(substring(v_patch_key FROM 10), '~1', '/'), '~0', '~');
            IF v_subkey NOT IN ('$seen', '$flagged', '$answered', '$draft') THEN
              v_patch_err := 'Unsupported keyword patch path: ' || v_patch_key;
              EXIT;
            END IF;
            v_patch_type := jsonb_typeof(v_patch_val);
            IF v_patch_type = 'boolean' THEN
              v_patch_kw := v_patch_kw || jsonb_build_object(v_subkey, v_patch_val);
            ELSIF v_patch_type = 'null' THEN
              v_patch_kw := v_patch_kw || jsonb_build_object(v_subkey, to_jsonb(FALSE));
            ELSE
              v_patch_err := 'Invalid keyword patch value for ' || v_patch_key;
              EXIT;
            END IF;
            v_has_kw_patch := TRUE;
          ELSIF v_patch_key LIKE 'mailboxIds/%' THEN
            IF v_patch ? 'mailboxIds' THEN
              v_patch_err := 'Cannot specify both mailboxIds and mailboxIds/* patch paths';
              EXIT;
            END IF;
            v_subkey := replace(replace(substring(v_patch_key FROM 12), '~1', '/'), '~0', '~');
            IF v_subkey !~ '^[1-9][0-9]{0,18}$'
               OR (length(v_subkey) = 19 AND v_subkey > '9223372036854775807')
            THEN
              v_patch_err := 'Invalid mailboxIds patch path: ' || v_patch_key;
              EXIT;
            END IF;
            v_tag_id_chk := v_subkey::BIGINT;
            PERFORM 1 FROM tags
            WHERE id = v_tag_id_chk AND mailbox_id = p_mailbox_id;
            IF NOT FOUND THEN
              RAISE EXCEPTION 'Tag not found'
                USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden","tag_id":"' || v_tag_id_chk || '"}';
            END IF;
            v_patch_type := jsonb_typeof(v_patch_val);
            IF v_patch_type = 'boolean' THEN
              IF v_patch_val = 'true'::JSONB THEN
                v_patch_mb_add := array_append(v_patch_mb_add, v_tag_id_chk);
              ELSE
                v_patch_mb_del := array_append(v_patch_mb_del, v_tag_id_chk);
              END IF;
            ELSIF v_patch_type = 'null' THEN
              v_patch_mb_del := array_append(v_patch_mb_del, v_tag_id_chk);
            ELSE
              v_patch_err := 'Invalid mailboxIds patch value for ' || v_patch_key;
              EXIT;
            END IF;
            v_has_mb_patch := TRUE;
          ELSE
            v_patch_err := 'Unsupported patch path: ' || v_patch_key;
            EXIT;
          END IF;
        END IF;
      END LOOP;

      IF v_patch_err IS NOT NULL THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidPatch', 'description', v_patch_err));
        CONTINUE;
      END IF;

      -- Handle keywords update (whole object or RFC 8620 keywords/* patch paths)
      IF v_patch ? 'keywords' OR v_has_kw_patch THEN
        DECLARE
          v_kw JSONB := CASE WHEN v_has_kw_patch THEN v_patch_kw ELSE v_patch->'keywords' END;
          v_new_read BOOL;
          v_old_read BOOL;
        BEGIN
          SELECT is_read INTO v_old_read
          FROM messages WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;

          UPDATE messages SET
            is_read = COALESCE((v_kw->>'$seen')::BOOL, is_read),
            is_flagged = COALESCE((v_kw->>'$flagged')::BOOL, is_flagged),
            is_answered = COALESCE((v_kw->>'$answered')::BOOL, is_answered),
            is_draft = COALESCE((v_kw->>'$draft')::BOOL, is_draft),
            -- Clearing the follow-up flag clears its due/reminder instants so a
            -- stale flag_reminder_at never fires for an un-flagged message (A2).
            flag_due_at = CASE WHEN (v_kw->>'$flagged') = 'false' THEN NULL ELSE flag_due_at END,
            flag_reminder_at = CASE WHEN (v_kw->>'$flagged') = 'false' THEN NULL ELSE flag_reminder_at END
          WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id
          RETURNING is_read INTO v_new_read;

          -- Adjust unread count on ALL tags for this message
          IF v_new_read IS DISTINCT FROM v_old_read THEN
            UPDATE tags SET
                unread_count = GREATEST(0, unread_count + CASE WHEN v_new_read THEN -1 ELSE 1 END),
                jmap_state   = jmap_state + 1
            WHERE mailbox_id = p_mailbox_id
              AND id IN (
                SELECT tag_id FROM message_tags
                WHERE message_id = v_id
                  AND received_at = v_msg_received_at
              );
          END IF;
        END;
      END IF;

      -- Handle follow-up flag fields (A2). Stored only; A6's scan fires them.
      IF v_patch ? 'flagDueAt' THEN
        UPDATE messages SET flag_due_at = NULLIF(v_patch->>'flagDueAt', '')::TIMESTAMPTZ
        WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;
      END IF;
      IF v_patch ? 'flagReminderAt' THEN
        UPDATE messages SET flag_reminder_at = NULLIF(v_patch->>'flagReminderAt', '')::TIMESTAMPTZ
        WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;
      END IF;

      -- Handle pinned toggle (true → NOW(), null/false → NULL)
      IF v_patch ? 'pinned' THEN
        UPDATE messages SET pinned_at = CASE WHEN (v_patch->>'pinned')::BOOL THEN NOW() ELSE NULL END
        WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;
      END IF;

      -- Handle mailboxIds (whole object or RFC 8620 mailboxIds/* patch paths)
      IF v_patch ? 'mailboxIds' OR v_has_mb_patch THEN
        DECLARE
          v_new_primary BIGINT;
          v_tag_id      BIGINT;
          v_add_group   TEXT;
          v_want_tags   BIGINT[] := '{}'::BIGINT[];
          v_inbox_id    BIGINT;
          v_return_to_inbox BOOLEAN;
        BEGIN
          IF v_patch ? 'mailboxIds' THEN
            -- Validate every tag before choosing the primary membership.
            FOR v_tag_id IN SELECT key::BIGINT FROM jsonb_each(v_patch->'mailboxIds')
            LOOP
              -- Verify tag belongs to p_mailbox_id's mailbox (R3: ownership check)
              PERFORM 1 FROM tags
              WHERE id = v_tag_id AND mailbox_id = p_mailbox_id;
              IF NOT FOUND THEN
                RAISE EXCEPTION 'Tag not found'
                  USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden","tag_id":"' || v_tag_id || '"}';
              END IF;

              v_want_tags := array_append(v_want_tags, v_tag_id);
            END LOOP;
          ELSE
            -- Start from current tag set and apply mailboxIds/* add/remove patches.
            SELECT COALESCE(array_agg(mt.tag_id ORDER BY mt.is_primary DESC, mt.tag_id), '{}'::BIGINT[])
            INTO v_want_tags
            FROM message_tags mt
            JOIN messages m ON m.id = mt.message_id AND m.received_at = mt.received_at
            WHERE mt.message_id = v_id
              AND mt.received_at = v_msg_received_at
              AND m.mailbox_id = p_mailbox_id;

            IF array_length(v_patch_mb_del, 1) IS NOT NULL THEN
              SELECT COALESCE(array_agg(t), '{}'::BIGINT[])
              INTO v_want_tags
              FROM unnest(v_want_tags) AS t
              WHERE t <> ALL(v_patch_mb_del);
            END IF;

            FOREACH v_tag_id IN ARRAY v_patch_mb_add
            LOOP
              SELECT exclusive_group INTO v_add_group
              FROM tags WHERE id = v_tag_id AND mailbox_id = p_mailbox_id;
              IF v_add_group IS NOT NULL THEN
                SELECT COALESCE(array_agg(t), '{}'::BIGINT[])
                INTO v_want_tags
                FROM unnest(v_want_tags) AS t
                WHERE t = v_tag_id
                   OR NOT EXISTS (
                     SELECT 1 FROM tags tg
                     WHERE tg.id = t AND tg.mailbox_id = p_mailbox_id
                       AND tg.exclusive_group = v_add_group
                   );
              END IF;
              IF NOT (v_tag_id = ANY(v_want_tags)) THEN
                v_want_tags := array_append(v_want_tags, v_tag_id);
              END IF;
            END LOOP;
          END IF;

          SELECT id INTO v_inbox_id FROM public.tags
           WHERE mailbox_id = p_mailbox_id AND name = 'Inbox'
             AND exclusive_group = 'location' AND id = ANY(v_want_tags);
          IF v_old_folder IS NOT NULL AND v_old_folder = ANY(v_want_tags) THEN
            v_new_primary := v_old_folder;
          ELSIF v_patch ? 'mailboxIds' THEN
            -- A return from Trash needs a new primary. Preserve the existing
            -- whole-map behavior for label-only moves and other destinations.
            v_new_primary := COALESCE(v_inbox_id, v_old_folder, v_want_tags[1]);
          ELSE
            SELECT u.t INTO v_new_primary
            FROM unnest(v_want_tags) WITH ORDINALITY AS u(t, ord)
            JOIN tags tg ON tg.id = u.t AND tg.mailbox_id = p_mailbox_id
            ORDER BY (tg.exclusive_group IS NOT DISTINCT FROM 'location') DESC, u.ord
            LIMIT 1;
          END IF;

          -- Re-label only when the requested (tag, primary) set differs from the
          -- current one; an identical set is a no-op (#219).
          IF EXISTS (
            WITH cur AS (
              SELECT mt.tag_id, mt.is_primary
              FROM message_tags mt
              JOIN messages m ON m.id = mt.message_id AND m.received_at = mt.received_at
              WHERE mt.message_id = v_id AND mt.received_at = v_msg_received_at
                AND m.mailbox_id = p_mailbox_id
            ), want AS (
              SELECT t AS tag_id, (v_new_primary IS NOT NULL AND t = v_new_primary) AS is_primary
              FROM unnest(v_want_tags) AS t
            )
            (SELECT * FROM cur EXCEPT SELECT * FROM want)
            UNION ALL
            (SELECT * FROM want EXCEPT SELECT * FROM cur)
          ) THEN
            -- Relabeling rewrites every membership, even an unchanged Inbox.
            -- Observe the old membership before deletion. rule_rescue verifies
            -- the final persisted Inbox after the exclusive-group trigger.
            v_return_to_inbox := v_inbox_id IS NOT NULL
              AND NOT public.rule_message_in_inbox(p_mailbox_id, v_id, v_msg_received_at);

            -- Remove all current tags (counters handled by trigger)
            DELETE FROM message_tags
            WHERE message_id = v_id AND received_at = v_msg_received_at
              AND EXISTS (SELECT 1 FROM messages m
                          WHERE m.id = v_id AND m.received_at = v_msg_received_at
                            AND m.mailbox_id = p_mailbox_id);

            FOREACH v_tag_id IN ARRAY v_want_tags
            LOOP
              INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
              VALUES (v_id, v_msg_received_at, v_tag_id, 'user',
                      v_new_primary IS NOT NULL AND v_tag_id = v_new_primary);
            END LOOP;

            IF v_return_to_inbox THEN
              PERFORM public.rule_rescue(p_mailbox_id, v_id, v_msg_received_at, 'inbox');
            END IF;
            -- Bump mailbox state
            PERFORM bump_tag_mailbox_state(p_mailbox_id);
            v_changed := TRUE;
          END IF;
        END;
      END IF;

      -- Collect id for the post-loop batch bump (one bump + N journal rows + one
      -- push) only if a field or label actually changed (#219: no-op, no effect).
      IF NOT v_changed THEN
        SELECT jsonb_build_array(is_read, is_flagged, is_answered, is_draft,
                                 flag_due_at, flag_reminder_at, pinned_at)
        INTO v_fields_after
        FROM messages WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;
        v_changed := v_fields_after IS DISTINCT FROM v_fields_before;
      END IF;
      IF v_changed THEN
        v_updated_ids := array_append(v_updated_ids, v_id);
      END IF;
      v_updated := v_updated || jsonb_build_object(v_id::TEXT, NULL);
    EXCEPTION WHEN OTHERS THEN
      IF SQLSTATE = 'BZ002' THEN
        RAISE;  -- Re-raise security violations (tag ownership)
      END IF;
      v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'Update failed'));
    END;
  END LOOP;

  -- Batch-collapse (offline #3): ONE bump + N precise journal rows at that seq + ONE push.
  -- All N ids land at the same state_seq; jmap_email_changes pages by seq (never splits a group).
  IF array_length(v_updated_ids, 1) IS NOT NULL THEN
    v_new_state := bump_email_state(p_mailbox_id);
    FOREACH v_id IN ARRAY v_updated_ids LOOP
      PERFORM append_email_change(p_mailbox_id, v_new_state, v_id, 'updated');
    END LOOP;
    PERFORM app_notify('tag:' || p_mailbox_id, json_build_object(
      'event', 'state_change', 'tag_id', NULL, 'state', v_new_state)::TEXT);
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Email');
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'updated', v_updated,
    'notUpdated', v_notUpdated
  );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/jmap_email.sql (jmap_email_recover)
CREATE OR REPLACE FUNCTION jmap_email_recover(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[]
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_recovered     JSONB    := '[]'::JSONB;
  v_notRecovered  JSONB    := '{}'::JSONB;
  v_new_state     BIGINT;
  v_id            BIGINT;
  v_received_at   TIMESTAMPTZ;
  v_size_bytes    BIGINT;
  v_recovered_ids BIGINT[] := '{}'::BIGINT[];
  v_had_inbox     BOOLEAN;
BEGIN
  -- Canonical #481 lock order (mailboxes -> messages -> message_tags).
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;

  FOR v_id IN SELECT x FROM unnest(COALESCE(p_ids, ARRAY[]::BIGINT[])) AS x ORDER BY x
  LOOP
    BEGIN
      SELECT received_at, size_bytes INTO v_received_at, v_size_bytes
      FROM messages
      WHERE id = v_id AND mailbox_id = p_mailbox_id AND is_deleted;

      IF NOT FOUND THEN
        v_notRecovered := v_notRecovered || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;

      -- Check quota BEFORE mutating messages/tags so an over-quota rejection
      -- never commits unjournaled writes.
      IF NOT check_quota(p_mailbox_id, v_size_bytes) THEN
        v_notRecovered := v_notRecovered || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'overQuota', 'description', 'Not enough free space to recover'));
        CONTINUE;
      END IF;

      -- Restore message
      UPDATE messages SET is_deleted = FALSE, deleted_at = NULL
      WHERE id = v_id AND received_at = v_received_at
        AND mailbox_id = p_mailbox_id;

      -- Move back to Inbox through the single location seam. Batch loop with ONE
      -- batch-collapsed bump + precise journal rows after the loop.
      v_had_inbox := public.rule_message_in_inbox(p_mailbox_id, v_id, v_received_at);
      PERFORM transition_message_location(v_id, v_received_at, 'Inbox', p_mailbox_id, 'user', FALSE);
      IF NOT v_had_inbox THEN
        PERFORM public.rule_rescue(p_mailbox_id, v_id, v_received_at, 'inbox');
      END IF;

      UPDATE mailboxes SET used_bytes = used_bytes + v_size_bytes
      WHERE id = p_mailbox_id;

      v_recovered_ids := array_append(v_recovered_ids, v_id);
      v_recovered := v_recovered || to_jsonb(v_id::TEXT);
    EXCEPTION WHEN OTHERS THEN
      v_notRecovered := v_notRecovered || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'Recover failed'));
    END;
  END LOOP;

  -- Batch-collapse (#554): ONE bump + N precise 'created' journal rows + ONE push (no resync sentinel).
  IF array_length(v_recovered_ids, 1) IS NOT NULL THEN
    v_new_state := bump_email_state(p_mailbox_id);
    FOREACH v_id IN ARRAY v_recovered_ids LOOP
      PERFORM append_email_change(p_mailbox_id, v_new_state, v_id, 'created');
    END LOOP;
    PERFORM app_notify('tag:' || p_mailbox_id, json_build_object(
      'event', 'state_change', 'tag_id', NULL, 'state', v_new_state)::TEXT);
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Email');
  ELSE
    SELECT jmap_email_state INTO v_new_state FROM mailboxes WHERE id = p_mailbox_id;
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'newState', v_new_state::TEXT,
    'recovered', v_recovered,
    'notRecovered', v_notRecovered
  );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/jmap_email.sql (jmap_email_set_create)
CREATE OR REPLACE FUNCTION jmap_email_set_create(
  p_mailbox_id BIGINT,
  p_creates    JSONB
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_created      JSONB := '{}'::JSONB;
  v_notCreated   JSONB := '{}'::JSONB;
  v_old_state    BIGINT;
  v_new_state    BIGINT;
  v_created_ids  BIGINT[] := '{}'::BIGINT[];
  v_created_tags BIGINT[] := '{}'::BIGINT[];
  v_idx          INT;
  v_creation_id  TEXT;
  v_obj          JSONB;
  v_from         JSONB;
  v_to           JSONB;
  v_subject      TEXT;
  v_body_values  JSONB;
  v_text_body    TEXT;
  v_html_body    TEXT;
  v_mailbox_ids  JSONB;
  v_first_tag_id BIGINT;
  v_tag_id       BIGINT;
  v_message_id   TEXT;
  v_raw_msg      TEXT;
  v_size_bytes   BIGINT;
  v_msg_id       BIGINT;
  v_attachments  JSONB;
  v_attach_bytes BIGINT;
  v_att          JSONB;
  v_now          TIMESTAMPTZ := now();
  v_from_addr    TEXT;
  v_from_name    TEXT;
  v_to_addrs     JSONB := '[]'::JSONB;
  v_cc_addrs     JSONB := '[]'::JSONB;
  v_bcc_addrs    JSONB := '[]'::JSONB;
  v_reply_to     TEXT;
  v_priority     INT := 0;
  v_sensitivity  TEXT;
  v_read_rr      BOOL := FALSE;
  v_deliver_rr   BOOL := FALSE;
  v_scheduled_at TIMESTAMPTZ;
  v_vote_options JSONB;
  v_vote_response TEXT;
  v_reply_to_arr JSONB;
  v_parent       RECORD;
BEGIN
  SELECT jmap_email_state INTO v_old_state FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  v_new_state := v_old_state;

  FOR v_creation_id, v_obj IN SELECT * FROM jsonb_each(p_creates)
  LOOP
    BEGIN
      -- Parse envelope
      v_from := COALESCE(v_obj->'from', '[]'::JSONB);
      v_to := COALESCE(v_obj->'to', '[]'::JSONB);
      v_subject := v_obj->>'subject';
      v_body_values := v_obj->'bodyValues';
      v_mailbox_ids := v_obj->'mailboxIds';
      v_reply_to_arr := COALESCE(v_obj->'replyTo', '[]'::JSONB);
      v_priority := COALESCE((v_obj->>'priority')::INT, 0);
      v_sensitivity := v_obj->>'sensitivity';
      v_read_rr := COALESCE((v_obj->>'readReceiptRequested')::BOOL, FALSE);
      v_deliver_rr := COALESCE((v_obj->>'deliveryReceiptRequested')::BOOL, FALSE);
      v_scheduled_at := (v_obj->>'scheduledAt')::TIMESTAMPTZ;
      v_vote_options := v_obj->'voteOptions';
      v_vote_response := v_obj->>'voteResponse';

      IF v_mailbox_ids IS NULL OR jsonb_typeof(v_mailbox_ids) != 'object' THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'invalidArguments', 'description', 'mailboxIds required'));
        CONTINUE;
      END IF;

      -- Extract text body
      IF v_body_values ? 'text' THEN
        v_text_body := v_body_values->'text'->>'value';
      END IF;
      IF v_body_values ? 'html' THEN
        v_html_body := v_body_values->'html'->>'value';
      END IF;

      -- Build from
      IF jsonb_array_length(v_from) > 0 THEN
        v_from_addr := v_from->0->>'email';
        v_from_name := v_from->0->>'name';
      END IF;
      IF v_from_addr IS NULL THEN
        SELECT u.email INTO v_from_addr
        FROM users u
        JOIN mailboxes mb ON mb.user_id = u.id
        WHERE mb.id = p_mailbox_id
        LIMIT 1;
      END IF;

      -- Build to/cc/bcc/reply-to
      IF jsonb_array_length(v_to) > 0 THEN
        v_to_addrs := v_to;
      END IF;
      v_cc_addrs := COALESCE(v_obj->'cc', '[]'::JSONB);
      v_bcc_addrs := COALESCE(v_obj->'bcc', '[]'::JSONB);
      IF jsonb_array_length(v_reply_to_arr) > 0 THEN
        v_reply_to := v_reply_to_arr->0->>'email';
      END IF;

      -- Resolve first mailboxId to tag ID for folder_id
      SELECT key::BIGINT INTO v_first_tag_id
      FROM jsonb_each(v_mailbox_ids)
      WHERE key::BIGINT IN (SELECT id FROM tags WHERE mailbox_id = p_mailbox_id)
      LIMIT 1;

      IF v_first_tag_id IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'invalidArguments', 'description', 'mailboxIds empty'));
        CONTINUE;
      END IF;

      SELECT * INTO v_parent FROM public.resolve_reply_parent(p_mailbox_id, v_obj->'inReplyTo');

      -- Generate Message-ID
      v_message_id := '<' || gen_random_uuid()::TEXT || '@mailserver>';

      -- Build RFC 5322 raw message with all headers
      v_raw_msg := 'Message-ID: ' || v_message_id || E'\r\n';
      -- email_header_value() strips CR/LF from every user-controlled value below → no
      -- RFC 5322 header injection (a bare CR/LF would otherwise inject arbitrary headers
      -- or split the message; the vote-response path can carry attacker CRLF from a
      -- received vote header).
      IF v_from_name IS NOT NULL AND v_from_name != '' THEN
        v_raw_msg := v_raw_msg || 'From: ' || email_header_value(v_from_name) || ' <' || email_header_value(v_from_addr) || '>' || E'\r\n';
      ELSE
        v_raw_msg := v_raw_msg || 'From: ' || email_header_value(v_from_addr) || E'\r\n';
      END IF;

      IF v_parent.message_id IS NOT NULL THEN
        v_raw_msg := v_raw_msg || 'In-Reply-To: ' || email_header_value(v_parent.message_id) || E'\r\n';
      END IF;

      -- To header
      v_raw_msg := v_raw_msg || 'To: ' || email_header_value(COALESCE((
        SELECT string_agg(
          COALESCE((r->>'name')::text, (r->>'email')::text) || ' <' || (r->>'email')::text || '>',
          ', '
        )
        FROM jsonb_array_elements(v_to_addrs) AS r
      ), '')) || E'\r\n';

      -- Cc header
      IF jsonb_array_length(v_cc_addrs) > 0 THEN
        v_raw_msg := v_raw_msg || 'Cc: ' || email_header_value(COALESCE((
          SELECT string_agg(
            COALESCE((r->>'name')::text, (r->>'email')::text) || ' <' || (r->>'email')::text || '>',
            ', '
          )
          FROM jsonb_array_elements(v_cc_addrs) AS r
        ), '')) || E'\r\n';
      END IF;

      -- Reply-To header
      IF v_reply_to IS NOT NULL AND v_reply_to != '' THEN
        v_raw_msg := v_raw_msg || 'Reply-To: ' || email_header_value(v_reply_to) || E'\r\n';
      END IF;

      -- Priority header
      IF v_priority = 1 THEN
        v_raw_msg := v_raw_msg || 'X-Priority: 1 (High)' || E'\r\n';
        v_raw_msg := v_raw_msg || 'Importance: high' || E'\r\n';
      ELSIF v_priority = -1 THEN
        v_raw_msg := v_raw_msg || 'X-Priority: 5 (Low)' || E'\r\n';
        v_raw_msg := v_raw_msg || 'Importance: low' || E'\r\n';
      END IF;

      -- Sensitivity header
      IF v_sensitivity IS NOT NULL THEN
        v_raw_msg := v_raw_msg || 'Sensitivity: ' || email_header_value(v_sensitivity) || E'\r\n';
      END IF;

      -- Read receipt header
      IF v_read_rr THEN
        v_raw_msg := v_raw_msg || 'Disposition-Notification-To: ' || v_from_addr || E'\r\n';
      END IF;

      -- Voting buttons header
      IF v_vote_options IS NOT NULL AND jsonb_array_length(v_vote_options) > 0 THEN
        v_raw_msg := v_raw_msg || 'X-Mailserver-Voting: ' ||
          email_header_value(array_to_string(ARRAY(SELECT jsonb_array_elements_text(v_vote_options)), ';')) || E'\r\n';
      END IF;

      -- Vote response header
      IF v_vote_response IS NOT NULL AND v_vote_response != '' THEN
        v_raw_msg := v_raw_msg || 'X-Mailserver-Vote-Response: ' || email_header_value(v_vote_response) || E'\r\n';
      END IF;

      v_raw_msg := v_raw_msg || 'Subject: ' || email_header_value(v_subject) || E'\r\n';
      v_raw_msg := v_raw_msg || 'Date: ' || to_char(v_now, 'Dy, DD Mon YYYY HH24:MI:SS +0000') || E'\r\n';

      IF v_html_body IS NOT NULL AND v_html_body != '' THEN
        v_raw_msg := v_raw_msg || 'Content-Type: multipart/alternative; boundary="boundary_' || v_creation_id || '"' || E'\r\n';
        v_raw_msg := v_raw_msg || E'\r\n';
        v_raw_msg := v_raw_msg || '--boundary_' || v_creation_id || E'\r\n';
        v_raw_msg := v_raw_msg || 'Content-Type: text/plain; charset=utf-8' || E'\r\n';
        v_raw_msg := v_raw_msg || E'\r\n';
        v_raw_msg := v_raw_msg || COALESCE(v_text_body, '') || E'\r\n';
        v_raw_msg := v_raw_msg || '--boundary_' || v_creation_id || E'\r\n';
        v_raw_msg := v_raw_msg || 'Content-Type: text/html; charset=utf-8' || E'\r\n';
        v_raw_msg := v_raw_msg || E'\r\n';
        v_raw_msg := v_raw_msg || v_html_body || E'\r\n';
        v_raw_msg := v_raw_msg || '--boundary_' || v_creation_id || '--' || E'\r\n';
      ELSE
        v_raw_msg := v_raw_msg || 'Content-Type: text/plain; charset=utf-8' || E'\r\n';
        v_raw_msg := v_raw_msg || E'\r\n';
        v_raw_msg := v_raw_msg || COALESCE(v_text_body, '');
      END IF;

      -- Outbound attachments: the blob bytes are NOT in v_raw_msg (the wire MIME with
      -- the bytes is assembled in Go at submission — only Go can read MinIO). The
      -- message still accounts for the attachment bytes for quota + has_attachments.
      --
      -- er5-s12 (occ_913c9852b75a06f007751b04, resource-exhaustion
      -- .attachment-size-trust): blobId IS the sha256 of an ALREADY-UPLOADED
      -- blob (message_attachments.blob_sha256 FKs blobs.sha256), so the
      -- authoritative size is blobs.size_bytes — the client-declared "size"
      -- is untrusted request input. Summing the declaration let a create
      -- understate the 25MiB message cap and the mailbox quota (declare 0 or
      -- a negative size on an oversized blob) and defer the real bytes to the
      -- submission assembler. Every attachment must declare EXACTLY its
      -- blob's real size, and the accounting below sums blobs.size_bytes,
      -- never the declaration. A garbled (non-numeric) declaration raises
      -- inside the predicate and lands in the per-creation invalidArguments
      -- handler below, same as before; a blobId with no uploaded blob row is
      -- refused here with a clear SetError instead of the opaque FK failure
      -- at the message_attachments INSERT.
      v_attachments  := COALESCE(v_obj->'attachments', '[]'::JSONB);
      v_attach_bytes := COALESCE(
        (SELECT SUM(b.size_bytes) FROM jsonb_array_elements(v_attachments) a
           JOIN blobs b ON b.sha256 = a->>'blobId'), 0);
      v_size_bytes := octet_length(v_raw_msg) + v_attach_bytes;

      -- Per-message caps (trust boundary — enforce at the source, not at send).
      IF jsonb_array_length(v_attachments) > 100 THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'tooManyAttachments', 'description', 'at most 100 attachments per message'));
        CONTINUE;
      END IF;
      -- er5-s12 (cont.): the size-trust refusal keeps the pre-existing
      -- refusal precedence (count cap first, then size-trust, then the total
      -- size cap): every attachment must reference an uploaded blob and
      -- declare its EXACT size — the declaration itself is never summed or
      -- persisted (see above).
      IF EXISTS (
        SELECT 1 FROM jsonb_array_elements(v_attachments) a
          LEFT JOIN blobs b ON b.sha256 = a->>'blobId'
         WHERE b.sha256 IS NULL
            OR COALESCE((a->>'size')::BIGINT, -1) IS DISTINCT FROM b.size_bytes
      ) THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'invalidAttachments', 'description',
            'every attachment must reference an uploaded blob and declare its exact size'));
        CONTINUE;
      END IF;
      IF v_size_bytes > 26214400 THEN  -- 25 MiB/message (Gmail parity)
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'tooLarge', 'description', 'message exceeds the 25 MB size limit'));
        CONTINUE;
      END IF;

      -- Quota enforcement — reject if over limit
      IF NOT check_quota(p_mailbox_id, v_size_bytes) THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'overQuota', 'description', 'mailbox is over quota'));
        CONTINUE;
      END IF;

      -- Insert message with all new fields
      INSERT INTO messages (
        mailbox_id, folder_id,
        message_id, subject, from_addr, from_name,
        to_addrs, cc_addrs, bcc_addrs, reply_to,
        in_reply_to, reply_parent_id, reply_parent_received_at,
        body_text, body_html,
        size_bytes, has_attachments,
        thread_id, raw_ref, sent_at,
        is_read, is_draft, imap_uid,
        priority, sensitivity, read_receipt_requested, delivery_receipt_requested,
        vote_options, scheduled_at,
        held, received_at
      ) VALUES (
        p_mailbox_id, v_first_tag_id,
        v_message_id, v_subject, v_from_addr, v_from_name,
        v_to_addrs, v_cc_addrs, v_bcc_addrs, v_reply_to,
        v_parent.message_id, v_parent.id, v_parent.received_at,
        v_text_body, v_html_body,
        v_size_bytes, (jsonb_array_length(v_attachments) > 0),
        COALESCE(v_parent.thread_id,
          compute_thread_id(v_message_id, v_obj->>'inReplyTo', v_obj->>'references', p_mailbox_id)),
        v_raw_msg, COALESCE(v_scheduled_at, v_now),
        FALSE, TRUE, next_imap_uid_for_tag(v_first_tag_id),
        v_priority, v_sensitivity, v_read_rr, v_deliver_rr,
        v_vote_options, v_scheduled_at,
        FALSE, v_now
      ) RETURNING id INTO v_msg_id;

      -- Persist attachment metadata (one row per blobId). The AFTER INSERT trigger
      -- (V075) bumps blobs.ref_count; the Go submission assembler reads these rows to
      -- stream the bytes from S3 into the wire MIME. blobId IS the sha256 (no translate).
      FOR v_att IN SELECT * FROM jsonb_array_elements(v_attachments)
      LOOP
        INSERT INTO message_attachments
          (message_id, received_at, blob_sha256, content_type, filename, content_id, disposition, size_bytes)
        VALUES (
          v_msg_id, v_now,
          v_att->>'blobId',
          COALESCE(v_att->>'type', 'application/octet-stream'),
          v_att->>'name',
          v_att->>'cid',
          COALESCE(v_att->>'disposition', 'attachment'),
          -- er5-s12: persist the blob's authoritative size (equality with the
          -- declaration is already enforced above; the blob is the authority).
          COALESCE((SELECT b.size_bytes FROM blobs b WHERE b.sha256 = v_att->>'blobId'), 0)
        );
      END LOOP;

      -- Add tags
      FOR v_tag_id IN
        SELECT key::BIGINT FROM jsonb_each(v_mailbox_ids)
        WHERE key::BIGINT IN (SELECT id FROM tags WHERE mailbox_id = p_mailbox_id)
      LOOP
        -- Verify tag belongs to p_mailbox_id's mailbox (R3: ownership check)
        PERFORM 1 FROM tags
        WHERE id = v_tag_id AND mailbox_id = p_mailbox_id;
        IF NOT FOUND THEN
          RAISE EXCEPTION 'Tag not found'
            USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden","tag_id":"' || v_tag_id || '"}';
        END IF;

        INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
        VALUES (v_msg_id, v_now, v_tag_id, 'user', v_tag_id = v_first_tag_id);
      END LOOP;

      v_created_ids  := array_append(v_created_ids,  v_msg_id);
      v_created_tags := array_append(v_created_tags, v_first_tag_id);
      v_created := v_created || jsonb_build_object(v_creation_id,
        jsonb_build_object('id', v_msg_id::TEXT));

    EXCEPTION WHEN OTHERS THEN
      IF SQLSTATE = 'BZ002' THEN
        RAISE;  -- Re-raise security violations (tag ownership)
      END IF;
      v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
        jsonb_build_object('type', 'invalidArguments', 'description', SQLERRM));
    END;
  END LOOP;

  -- Batch-collapse (#554): ONE bump + N precise 'created' journal rows + ONE push (no resync sentinel).
  IF array_length(v_created_ids, 1) IS NOT NULL THEN
    v_new_state := bump_email_state(p_mailbox_id);
    FOR v_idx IN 1..array_length(v_created_ids, 1) LOOP
      PERFORM append_email_change(
        p_mailbox_id, v_new_state, v_created_ids[v_idx], 'created', v_created_tags[v_idx]
      );
    END LOOP;
    PERFORM app_notify('tag:' || p_mailbox_id, json_build_object(
      'event', 'state_change', 'tag_id', NULL, 'state', v_new_state)::TEXT);
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Email');
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'created', v_created,
    'notCreated', v_notCreated
  );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/prune_rule_applications.sql
-- Cross-mailbox retention runs on the worker credential, even for idle accounts.
CREATE OR REPLACE FUNCTION public.prune_rule_applications(p_batch_size integer DEFAULT 5000)
RETURNS integer LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_deleted integer;
BEGIN
    PERFORM public.work_queue_require_worker();
    IF p_batch_size IS NULL OR p_batch_size NOT BETWEEN 1 AND 5000 THEN
        RAISE EXCEPTION 'rule application prune batch must be between 1 and 5000'
            USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments","param":"p_batch_size"}';
    END IF;
    WITH expired AS (
        SELECT mailbox_id, id FROM public.rule_applications
         WHERE applied_at <= now() - interval '168 hours'
         ORDER BY applied_at, id LIMIT p_batch_size FOR UPDATE SKIP LOCKED
    )
    DELETE FROM public.rule_applications a USING expired e
     WHERE a.id = e.id AND a.mailbox_id = e.mailbox_id;
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    RETURN v_deleted;
END;
$$;

REVOKE ALL ON FUNCTION public.prune_rule_applications(integer) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.prune_rule_applications(integer) TO setjoin_worker;

-- Source: sql/reducers/send.sql (send)
CREATE OR REPLACE FUNCTION send(
  p_user_id         BIGINT,
  p_mailbox_id      BIGINT,    -- the sending mailbox (personal or shared)
  p_raw_ref         TEXT,      -- MinIO path to the composed RFC 5322 message
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs        JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_send_at         TIMESTAMPTZ DEFAULT NULL,   -- NULL = send now; future = scheduled send
  p_is_encrypted    BOOLEAN DEFAULT FALSE,       -- SP1: TRUE = encrypted-at-rest (raw_ref ciphertext); null the body cols, skip signature-append
  p_skip_approval   BOOLEAN DEFAULT FALSE,       -- T7: TRUE = bypass the external-send approval hold (set only by the approve-replay path)
  -- Attachment-metadata source for LOCAL delivery: threaded straight through to
  -- deliver() (see deliver.sql) so a local recipient's copy inherits the SAME
  -- message_attachments rows as the Sent copy (jmap_email_submission_set copies
  -- them onto the Sent copy separately, AFTER this call returns — local delivery
  -- has no other way to see them). Callers with nothing to copy (health-check
  -- alerts, vacation auto-reply — both p_has_attachments=>FALSE) simply omit it.
  p_source_message_id   BIGINT DEFAULT NULL,
  p_source_received_at  TIMESTAMPTZ DEFAULT NULL
) RETURNS BIGINT SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_mailbox       RECORD;
  v_sent_folder   BIGINT;
  v_message_id    BIGINT;
  v_rcpts         TEXT[];
  v_rcpt          TEXT;
  v_domain        TEXT;
  v_is_local      BOOL;
  v_sending_quota INT;
  v_parent_id     BIGINT;
  v_parent_at     TIMESTAMPTZ;
  v_parent_thread TEXT;
  v_is_owner      BOOL;
  v_can_send_as   BOOL;
  v_can_on_behalf BOOL;
BEGIN
  -- Canonical lock order: users -> mailboxes.
  IF p_user_id IS NOT NULL THEN
    PERFORM 1 FROM users WHERE id = p_user_id FOR KEY SHARE;
  END IF;

  -- 1. Verify user is authorized to send from this mailbox
  SELECT mb.* INTO v_mailbox FROM mailboxes mb
  WHERE mb.id = p_mailbox_id AND mb.enabled = TRUE
  FOR UPDATE;

  IF v_mailbox.id IS NULL THEN
    RAISE EXCEPTION 'Mailbox not found or disabled'
      USING ERRCODE = 'BZ002', HINT = jsonb_build_object('type', 'forbidden', 'user_id', p_user_id)::TEXT;
  END IF;

  v_is_owner := p_user_id IS NOT NULL AND v_mailbox.user_id IS NOT DISTINCT FROM p_user_id;
  SELECT
    COALESCE(bool_or(permission IN ('send_as','full_access')), FALSE),
    COALESCE(bool_or(permission = 'send_on_behalf'), FALSE)
    INTO v_can_send_as, v_can_on_behalf
    FROM mailbox_delegates
   WHERE mailbox_id = p_mailbox_id
     AND user_id = p_user_id;

  -- NULL p_user_id is reserved for internal system paths. Every real caller
  -- must own the mailbox or hold an explicit send grant. Shared mailboxes have
  -- user_id NULL, so v_is_owner is deliberately false for them.
  IF p_user_id IS NOT NULL
     AND NOT v_is_owner
     AND NOT v_can_send_as
     AND NOT v_can_on_behalf THEN
    RAISE EXCEPTION 'User cannot send from this mailbox'
    USING ERRCODE = 'BZ002', HINT = jsonb_build_object('type', 'forbidden', 'user_id', p_user_id, 'mailbox_id', p_mailbox_id)::TEXT;
  END IF;

  -- 1.5 Validate p_from_addr against the exact grant semantics:
  --   owner/system: selected mailbox primary or alias;
  --   send_as/full_access: selected shared primary or alias;
  --   send_on_behalf only: the delegate's own primary address or alias.
  -- The legacy personal-account picker may also name a directly delegated
  -- mailbox primary, but only while the selected account is caller-owned.
  IF p_from_addr IS NULL OR btrim(p_from_addr) = '' THEN
    RAISE EXCEPTION 'From address is required'
    USING ERRCODE = 'BZ003', HINT = jsonb_build_object('type', 'send_as_unauthorized', 'from_addr', p_from_addr)::TEXT;
  END IF;

  IF lower(p_from_addr) = lower(v_mailbox.email) THEN
    IF p_user_id IS NOT NULL AND NOT v_is_owner AND NOT v_can_send_as THEN
      RAISE EXCEPTION 'Not authorized to send from this address'
      USING ERRCODE = 'BZ003', HINT = jsonb_build_object('type', 'send_as_unauthorized', 'from_addr', p_from_addr)::TEXT;
    END IF;
  ELSIF NOT (
    (
      (p_user_id IS NULL OR v_is_owner OR v_can_send_as)
      AND EXISTS (
        SELECT 1 FROM aliases
         WHERE mailbox_id = p_mailbox_id
           AND lower(email) = lower(p_from_addr)
      )
    )
    OR (
      v_is_owner
      AND EXISTS (
        SELECT 1 FROM mailboxes m
        JOIN mailbox_delegates md ON md.mailbox_id = m.id
        WHERE md.user_id = p_user_id
          AND md.permission IN ('send_as','full_access')
          AND lower(m.email) = lower(p_from_addr)
      )
    )
    OR (
      v_can_on_behalf
      AND (
        EXISTS (
          SELECT 1 FROM users u
           WHERE u.id = p_user_id
             AND lower(u.email) = lower(p_from_addr)
        )
        OR EXISTS (
          SELECT 1 FROM aliases a
          JOIN mailboxes m ON m.id = a.mailbox_id
           WHERE m.user_id = p_user_id
             AND m.is_primary = TRUE
             AND m.enabled = TRUE
             AND lower(a.email) = lower(p_from_addr)
        )
      )
    )
  ) THEN
    RAISE EXCEPTION 'Not authorized to send from this address'
    USING ERRCODE = 'BZ003', HINT = jsonb_build_object('type', 'send_as_unauthorized', 'from_addr', p_from_addr)::TEXT;
  END IF;

  -- 2. Sending quota check (reset daily by pg_cron)
  IF v_mailbox.sending_quota_reset_at < CURRENT_DATE THEN
    UPDATE mailboxes SET sending_sent_today = 0, sending_quota_reset_at = CURRENT_DATE
    WHERE id = p_mailbox_id;
    v_mailbox.sending_sent_today := 0;
  END IF;

  IF v_mailbox.sending_sent_today >= v_mailbox.sending_quota_day THEN
    RAISE EXCEPTION 'Daily sending quota reached'
      USING ERRCODE = 'BZ004', HINT = jsonb_build_object('type', 'sending_quota_exceeded', 'mailbox_id', p_mailbox_id)::TEXT;
  END IF;

  -- 2.6 Outbound external-send approval hold (T7). When approval.mail_external is on
  -- and a real user is sending to an external recipient, a matching policy can park the
  -- whole submission as an approval_request and RETURN NULL — BEFORE the Sent copy,
  -- quota bump, or outbound queue — so a denied message leaves no phantom Sent / consumed
  -- quota. The approve path replays this same send() with p_skip_approval=>true. Captured
  -- here (pre-signature/pre-auto-BCC) so the replay re-derives those exactly once.
  -- Skipped for: p_skip_approval (the replay), NULL p_user_id (system sends e.g. vacation;
  -- also requester_user_id is NOT NULL), toggle off, all-local recipients, or no policy.
  IF NOT COALESCE(p_skip_approval, FALSE)
     AND p_user_id IS NOT NULL
     AND COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'approval.mail_external'), FALSE)
  THEN
    DECLARE
      v_ext_domain TEXT;
      v_match      RECORD;
      v_akind      TEXT;
      v_aref       BIGINT;
      v_askip      BOOLEAN;
      v_ttl        INT;
    BEGIN
      -- First external recipient domain across to/cc/bcc (NULL = all local).
      -- ponytail: one domain drives the policy match (recipient_domain condition); a
      -- per-domain fan-out is YAGNI until a policy actually keys on a specific domain.
      SELECT split_part(addr, '@', 2) INTO v_ext_domain
      FROM (
        SELECT (jsonb_array_elements(COALESCE(p_to_addrs,  '[]'::JSONB))->>'email') AS addr
        UNION ALL
        SELECT (jsonb_array_elements(COALESCE(p_cc_addrs,  '[]'::JSONB))->>'email')
        UNION ALL
        SELECT (jsonb_array_elements(COALESCE(p_bcc_addrs, '[]'::JSONB))->>'email')
      ) r
      WHERE r.addr IS NOT NULL
        AND NOT EXISTS (
          SELECT 1 FROM domains d
          WHERE lower(d.name) = lower(split_part(r.addr, '@', 2)) AND d.is_local
        )
      ORDER BY 1
      LIMIT 1;

      IF v_ext_domain IS NOT NULL THEN
        SELECT * INTO v_match FROM approval_match_policies(
          'mail.external_send',
          jsonb_build_object('external', true, 'recipient_domain', v_ext_domain)
        );

        IF v_match.required THEN
          SELECT kind, ref, skip INTO v_akind, v_aref, v_askip
            FROM approval_resolve_approver(p_user_id, v_match.approver_spec);

          IF NOT COALESCE(v_askip, FALSE) THEN
            v_ttl := COALESCE(
              (SELECT (value #>> '{}')::int FROM system_config WHERE key = 'approval.request_ttl_minutes'),
              2880
            );
            PERFORM approval_request_create(
              'mail.external_send',
              p_user_id,
              'Send to ' || v_ext_domain,
              -- Replay payload: every send() arg, verbatim, so the approve path can
              -- re-invoke send() byte-identically (keys = the parameter names).
              jsonb_build_object(
                'p_user_id',         p_user_id,
                'p_mailbox_id',      p_mailbox_id,
                'p_raw_ref',         p_raw_ref,
                'p_message_id',      p_message_id,
                'p_from_addr',       p_from_addr,
                'p_to_addrs',        p_to_addrs,
                'p_cc_addrs',        p_cc_addrs,
                'p_bcc_addrs',       p_bcc_addrs,
                'p_subject',         p_subject,
                'p_in_reply_to',     p_in_reply_to,
                'p_references_hdr',  p_references_hdr,
                'p_body_text',       p_body_text,
                'p_body_html',       p_body_html,
                'p_size_bytes',      p_size_bytes,
                'p_has_attachments', p_has_attachments,
                'p_send_at',         p_send_at,
                'p_is_encrypted',    p_is_encrypted,
                'p_source_message_id',  p_source_message_id,
                'p_source_received_at', p_source_received_at,
                -- Protocol wrappers set these transaction-local values before
                -- calling send(). They are replay context only; send() itself
                -- never publishes, and generic/system callers leave them NULL.
                'p_webhook_origin', NULLIF(current_setting('app.webhook_origin',true),''),
                'p_webhook_envelope_rcpts', CASE
                  WHEN NULLIF(current_setting('app.webhook_envelope_rcpts',true),'') IS NULL THEN NULL
                  ELSE current_setting('app.webhook_envelope_rcpts',true)::jsonb
                END
              ),
              v_match.winner_policy_id,
              v_akind,
              v_aref,
              v_ttl
            );
            RETURN NULL;   -- held: no Sent, no quota, no queue (the Go send-handler treats NULL as pending-approval)
          END IF;
          -- v_askip=true (manager→skip fallback): fall through to a normal send.
        END IF;
      END IF;
    END;
  END IF;

  -- 2.5 Apply per-identity rules (signature, reply-to, auto-BCC)
  IF p_from_addr IS NOT NULL THEN
    DECLARE
      v_identity_sig      TEXT;
      v_identity_reply_to TEXT;
      v_identity_bcc      TEXT;
    BEGIN
      SELECT signature, reply_to, bcc_send
      INTO v_identity_sig, v_identity_reply_to, v_identity_bcc
      FROM aliases WHERE mailbox_id = p_mailbox_id AND lower(email) = lower(p_from_addr);

      -- Auto-BCC: add to BCC recipients
      IF v_identity_bcc IS NOT NULL AND v_identity_bcc != '' THEN
        p_bcc_addrs := COALESCE(p_bcc_addrs, '[]'::JSONB) || jsonb_build_array(
          jsonb_build_object('email', v_identity_bcc, 'name', COALESCE(v_identity_sig, ''))
        );
      END IF;

      -- Signature: append if not already present in body. SKIP entirely on the
      -- encrypted path: the body columns are not the wire artifact there (raw_ref
      -- is the ciphertext, built upstream WITH any signature already inside it), so
      -- mutating p_body_text/p_body_html would only corrupt the cleartext we are
      -- about to discard (3.4 stores the signature inside the encrypted blob).
      IF NOT p_is_encrypted
         AND v_identity_sig IS NOT NULL AND v_identity_sig != ''
         AND p_body_text NOT LIKE '%' || v_identity_sig || '%' THEN
        p_body_text := p_body_text || E'\n\n-- \n' || v_identity_sig;
        IF p_body_html IS NOT NULL THEN
          p_body_html := p_body_html || '<br><br>--<br>' || replace(v_identity_sig, E'\n', '<br>');
        END IF;
      END IF;
    END;
  END IF;

  -- 3. Get Sent tag
  v_sent_folder := get_tag_id('Sent', p_mailbox_id);

  -- The draft reference comes from the submitted row or the saved approval
  -- payload. Never re-resolve a JMAP parent by its ambiguous wire Message-ID.
  IF v_is_owner AND p_source_message_id IS NOT NULL AND p_in_reply_to IS NOT NULL
     AND current_setting('app.webhook_origin', true) = 'jmap_submission' THEN
    SELECT d.reply_parent_id, d.reply_parent_received_at, d.thread_id
      INTO v_parent_id, v_parent_at, v_parent_thread
      FROM public.messages d
     WHERE d.mailbox_id = p_mailbox_id AND d.id = p_source_message_id
       AND d.received_at = p_source_received_at AND d.in_reply_to = p_in_reply_to
       AND d.reply_parent_id IS NOT NULL AND NOT d.is_deleted;
  ELSIF v_is_owner AND p_source_message_id IS NULL AND NULLIF(p_in_reply_to, '') IS NOT NULL
        AND current_setting('app.webhook_origin', true) = 'smtp_submission' THEN
    SELECT id, received_at, thread_id INTO v_parent_id, v_parent_at, v_parent_thread
      FROM public.resolve_reply_parent(p_mailbox_id, jsonb_build_array(p_in_reply_to));
  END IF;

  -- 4. Save copy to Sent tag
  INSERT INTO messages (
    mailbox_id, folder_id,
    message_id, subject, from_addr, from_name,
    to_addrs, cc_addrs, bcc_addrs,
    in_reply_to, references_hdr, reply_parent_id, reply_parent_received_at,
    body_text, body_html,
    size_bytes, has_attachments,
    thread_id, raw_ref, sent_at,
    is_read, imap_uid,
    priority, sensitivity, read_receipt_requested, delivery_receipt_requested,
    scheduled_at,
    crypto_type,
    held, received_at
  )
  SELECT
    p_mailbox_id, v_sent_folder,
    p_message_id, p_subject, p_from_addr,
    (SELECT display_name FROM users WHERE id = p_user_id),
    p_to_addrs, p_cc_addrs, p_bcc_addrs,
    p_in_reply_to, p_references_hdr, v_parent_id, v_parent_at,
    -- SP1 encrypted-at-rest: store NO cleartext for the Sent copy. raw_ref carries
    -- the ciphertext; the FTS trigger blanks body_tsv from a NULL body_text.
    -- subject stays. DLP at step 5a still scans the cleartext p_body_text args.
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_text END,
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_html END,
    p_size_bytes, p_has_attachments,
    COALESCE(v_parent_thread,
      compute_thread_id(p_message_id, p_in_reply_to, p_references_hdr, p_mailbox_id)),
    p_raw_ref, coalesce(p_send_at, now()),
    TRUE,   -- sent messages are pre-read
    next_imap_uid_for_tag(v_sent_folder),
    0, NULL, FALSE, FALSE,
    p_send_at,
    -- SP1: mark the encrypted-at-rest Sent copy so decrypt-on-read fires for the
    -- sender's own copy (encrypt-to-self). Same flag that nulled the body above.
    CASE WHEN p_is_encrypted THEN 'smime-encrypted' ELSE NULL END,
    v_mailbox.litigation_hold, now()
  RETURNING id INTO v_message_id;

  -- 4a. Add Sent tag (trigger handles location exclusivity and counters)
  PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ, 'Sent', p_mailbox_id, 'send', TRUE);

  -- 5. Run outbound admin transport rules (DLP, disclaimers, BCC archive).
  -- Runs AFTER the Sent insert but within the same transaction. A DLP RAISE
  -- EXCEPTION rolls back the entire submission (Sent insert + quota bump +
  -- queue insert) — the user never sees a sent copy that never actually went out.
  IF current_setting('app.skip_rules', true) IS DISTINCT FROM 'true' THEN
    PERFORM apply_rules(v_message_id, now()::TIMESTAMPTZ, p_mailbox_id, 'outbound');

    -- 5.2 Re-read rule-mutated recipient/body columns. apply_action has no
    -- return channel back into this function's locals — a bcc/append_footer/
    -- redirect rule action (rule_engine.sql) UPDATEs the Sent-copy `messages`
    -- row directly. The recipient/content resolution below (steps 6-9) must
    -- see those mutations, not the stale pre-rule parameters, so the effect
    -- actually reaches the SMTP envelope / local deliver() fan-out. When no
    -- such action fired this is a no-op (re-reads back the same values).
    SELECT to_addrs, cc_addrs, bcc_addrs, body_text, body_html
    INTO p_to_addrs, p_cc_addrs, p_bcc_addrs, p_body_text, p_body_html
    FROM messages WHERE id = v_message_id AND received_at = now() AND mailbox_id = p_mailbox_id;
  END IF;

  -- 5a. DLP check (skip if feature.dlp disabled)
  IF current_setting('app.skip_dlp', true) IS DISTINCT FROM 'true' THEN
    -- Set statement timeout to prevent catastrophic regex backtracking
    PERFORM set_config('statement_timeout', '500ms', true);
    DECLARE
      v_violation   RECORD;
      v_attachments JSONB;
    BEGIN
    -- BUG FIX: this used to hardcode NULL, so blocked_file_types/
    -- max_attachment_size policies were dead at enforcement. The draft's real
    -- attachment metadata already exists via p_source_message_id/received_at —
    -- the SAME lookup deliver_group_vacation.sql uses (~line 304) to copy
    -- message_attachments onto a local-delivery copy. NULL when there's
    -- nothing to copy from (mirrors that same p_source_message_id gate).
    IF p_has_attachments AND p_source_message_id IS NOT NULL THEN
      SELECT jsonb_agg(jsonb_build_object('filename', filename, 'size_bytes', size_bytes))
        INTO v_attachments
      FROM message_attachments
      WHERE message_id = p_source_message_id AND received_at = p_source_received_at
        AND EXISTS (SELECT 1 FROM public.messages src WHERE src.id = p_source_message_id
          AND src.received_at = p_source_received_at AND src.mailbox_id = p_mailbox_id);
    END IF;

    SELECT * INTO v_violation FROM dlp_check(
      p_mailbox_id, v_mailbox.domain_id,
      p_subject, p_body_text, p_body_html, v_attachments
    ) LIMIT 1;

    IF v_violation.violated THEN
      INSERT INTO dlp_violations (policy_id, message_id, mailbox_id, violation_type, matched_text, action_taken)
      VALUES (v_violation.policy_id, v_message_id, p_mailbox_id, 'content_match', v_violation.reason, v_violation.action);

      CASE v_violation.action
        WHEN 'block' THEN
          RAISE EXCEPTION 'Message blocked by DLP policy'
            USING ERRCODE = 'BZ005', HINT = jsonb_build_object('type', 'dlp_blocked', 'policy_id', v_violation.policy_id, 'reason', v_violation.reason)::TEXT;
        WHEN 'quarantine' THEN
          -- Move to Spam through the single location seam. send() emits ONE
          -- notify_state_change at step 10, so suppress the per-swap push here
          -- (p_notify => FALSE) — no double bump. Provenance preserved ('dlp').
          PERFORM transition_message_location(v_message_id, now()::TIMESTAMPTZ, 'Spam', p_mailbox_id, 'dlp', FALSE);
        WHEN 'notify_admin' THEN
          UPDATE messages SET spam_headers = coalesce(spam_headers,'{}') || jsonb_build_object('dlp_flag', TRUE)
          WHERE id = v_message_id AND received_at = now() AND mailbox_id = p_mailbox_id;
        ELSE NULL;
      END CASE;
    END IF;
  END;
  -- The 500ms cap guards regex backtracking inside the DLP check only;
  -- restore the default so the rest of delivery (retention, journaling,
  -- deliver() fan-out) does not inherit a per-statement budget it can
  -- exceed under load.
  PERFORM set_config('statement_timeout', '0', true);
  END IF; -- app.skip_dlp

  -- 5b. Tag retention + enqueue journal copy per policy (no-op if none configured).
  IF current_setting('app.skip_retention', true) IS DISTINCT FROM 'true' THEN
    PERFORM tag_retention(v_message_id, now()::TIMESTAMPTZ, p_mailbox_id);
  END IF;
  IF current_setting('app.skip_journaling', true) IS DISTINCT FROM 'true' THEN
    PERFORM journal_if_policy_matches(
      p_message_id, p_from_addr,
      -- Envelope recipient: use the first recipient if any, else the sender.
      coalesce((p_to_addrs->0->>'email'), p_from_addr),
      p_raw_ref, v_mailbox.domain_id, 'outbound'
    );
  END IF;

  -- 6. Collect all recipient addresses into a flat array
  SELECT COALESCE(array_agg(r->>'email'), ARRAY[]::TEXT[])
  INTO v_rcpts
  FROM (
    SELECT jsonb_array_elements(p_to_addrs) AS r
    UNION ALL
    SELECT jsonb_array_elements(p_cc_addrs)
    UNION ALL
    SELECT jsonb_array_elements(p_bcc_addrs)
  ) x;

  -- 7. For local recipients, deliver directly via deliver() (avoids SMTP round-trip).
  --    We build a separate array of external recipients for the outbound queue.
  DECLARE
    v_external_rcpts TEXT[] := ARRAY[]::TEXT[];
  BEGIN
    FOREACH v_rcpt IN ARRAY v_rcpts
    LOOP
      v_domain := split_part(v_rcpt, '@', 2);
      SELECT EXISTS(SELECT 1 FROM domains WHERE lower(name) = lower(v_domain) AND is_local)
      INTO v_is_local;

      IF v_is_local THEN
        -- p_body_text/p_body_html are passed as the CLEARTEXT for the recipient's
        -- in-deliver scanning; deliver() nulls them for storage when p_is_encrypted.
        PERFORM deliver(
          p_raw_ref, p_message_id,
          p_from_addr, (SELECT display_name FROM users WHERE id = p_user_id),
          v_rcpt,
          p_to_addrs, p_cc_addrs, p_bcc_addrs,
          p_subject, p_in_reply_to, p_references_hdr,
          p_body_text, p_body_html,
          p_size_bytes, p_has_attachments, now(),
          'pass', NULL, NULL,
          0.0, NULL,
          p_is_encrypted => p_is_encrypted,
          p_source_message_id => p_source_message_id,
          p_source_received_at => p_source_received_at
        );
      ELSE
        v_external_rcpts := array_append(v_external_rcpts, v_rcpt);
      END IF;
    END LOOP;

    -- 8. Queue only external recipients for outbound SMTP delivery
    IF array_length(v_external_rcpts, 1) > 0 THEN
      IF p_send_at IS NULL OR p_send_at <= now() THEN
        INSERT INTO outbound_queue_hot
          (message_id, from_addr, rcpt_addrs, raw_ref, status, next_attempt_at, mailbox_id, message_pk)
        VALUES
          (p_message_id, p_from_addr, v_external_rcpts, p_raw_ref, 'pending', now(), p_mailbox_id, v_message_id);
      ELSE
        INSERT INTO outbound_queue
          (message_id, from_addr, rcpt_addrs, raw_ref, status, next_attempt_at, mailbox_id, message_pk)
        VALUES
          (p_message_id, p_from_addr, v_external_rcpts, p_raw_ref, 'deferred', p_send_at, p_mailbox_id, v_message_id);
      END IF;
    END IF;
    IF v_parent_id IS NOT NULL AND cardinality(v_rcpts) > 0 AND
       (p_send_at IS NULL OR p_send_at <= now() OR cardinality(v_external_rcpts) = 0) THEN
      PERFORM public.rule_rescue(p_mailbox_id, v_parent_id, v_parent_at, 'reply', p_user_id);
    END IF;
  END;

  -- 9. Increment daily sending quota counter
  UPDATE mailboxes SET sending_sent_today = sending_sent_today + 1 WHERE id = p_mailbox_id;

  -- 10. Notify clients: precise 'created' journal row for the Sent copy
  --     (offline #3, T8) + tag state bump + push on tag:{mailbox_id}.
  PERFORM notify_state_change(p_mailbox_id, v_sent_folder, v_message_id, 'created');

  RETURN v_message_id;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/scheduled_action_send.sql
-- scheduled_action_send.sql: the `send` handler — exactly-once SMTP egress for a
-- scheduled-send / undo-send action. Moves the draft to Sent and enqueues it on
-- outbound_queue_hot keyed by the action's dedup_key (= the action id). A
-- post-crash reclaim re-runs this handler; the dedup_key UNIQUE on
-- outbound_queue_hot is the hard backstop against a double-transmit, and the
-- explicit "already enqueued?" guard avoids even attempting it.
--
-- payload = {message_id, received_at, undo?}; mailbox_id is the owner column.
-- Returns the dispatcher status JSON: ok | retry | permanent_fail (+ note).
CREATE OR REPLACE FUNCTION scheduled_action_send(p_action scheduled_actions)
RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_message_id  BIGINT;
    v_received_at TIMESTAMPTZ;
    v_mailbox_id  BIGINT  := p_action.mailbox_id;
    v_dedup       TEXT    := p_action.dedup_key;
    v_msg         RECORD;
    v_recipient   JSONB;
    v_ordinal     BIGINT;
    v_webhook_rcpts JSONB;
    v_webhook_from TEXT;
BEGIN
    v_message_id  := (p_action.payload->>'message_id')::BIGINT;
    v_received_at := (p_action.payload->>'received_at')::TIMESTAMPTZ;

    IF v_message_id IS NULL OR v_received_at IS NULL OR v_mailbox_id IS NULL THEN
        RETURN jsonb_build_object('status', 'permanent_fail', 'note', 'send action missing message reference');
    END IF;

    PERFORM 1 FROM mailboxes WHERE id = v_mailbox_id FOR KEY SHARE;

    -- Idempotency guard: if this action's egress is already enqueued (same
    -- dedup_key), this is a reclaim after a crash — do nothing, report ok.
    IF v_dedup IS NOT NULL AND EXISTS (
        SELECT 1 FROM outbound_queue_hot WHERE dedup_key = v_dedup
    ) THEN
        RETURN jsonb_build_object('status', 'ok', 'note', 'already enqueued (dedup)');
    END IF;

    -- Load the draft AND verify ownership in the same statement (R1).
    SELECT * INTO v_msg
    FROM messages
    WHERE id = v_message_id AND received_at = v_received_at AND mailbox_id = v_mailbox_id;

    IF v_msg.id IS NULL THEN
        RETURN jsonb_build_object('status', 'permanent_fail', 'note', 'scheduled message not found');
    END IF;

    -- Move Scheduled → Sent (the exclusive 'snooze'/'location' triggers maintain
    -- exclusivity + counters). state bump + push routed through the single owner.
    PERFORM tag_message(v_message_id, v_received_at, 'Sent', v_mailbox_id, 'schedule', TRUE);

    -- Enqueue for outbound delivery, keyed by dedup_key. The recipients come from
    -- the message's to_addrs envelope. The draft's raw_ref already carries any
    -- signed wire artifact (S/MIME signing happens at submission, Phase D).
    INSERT INTO outbound_queue_hot (message_id, from_addr, rcpt_addrs, raw_ref, status, next_attempt_at, mailbox_id, dedup_key)
    SELECT v_msg.message_id, v_msg.from_addr,
           COALESCE(array_agg(r->>'email'), ARRAY[]::TEXT[]),
           v_msg.raw_ref, 'pending', now(), v_mailbox_id, v_dedup
    FROM jsonb_array_elements(v_msg.to_addrs) AS r;

    PERFORM notify_state_change(v_mailbox_id, get_tag_id('Sent', v_mailbox_id), v_message_id, 'created');
    PERFORM mail_work_record_first_response(v_mailbox_id,
      NULLIF(p_action.payload->>'actor_user_id','')::bigint,v_msg.thread_id,v_message_id);

    v_webhook_rcpts := COALESCE(p_action.payload->'webhook_envelope_rcpts',v_msg.to_addrs);
    v_webhook_from := COALESCE(p_action.payload->>'webhook_envelope_from',v_msg.from_addr);
    FOR v_recipient,v_ordinal IN
      SELECT value,ordinality FROM jsonb_array_elements(v_webhook_rcpts) WITH ORDINALITY
    LOOP
      PERFORM webhook_mail_committed_publish(
        v_message_id,'mail.sent','scheduled_send',v_webhook_from,
        CASE WHEN jsonb_typeof(v_recipient)='string' THEN v_recipient #>> '{}'
             ELSE v_recipient->>'email' END,
        v_ordinal::integer);
    END LOOP;

    -- Count at successful handoff, never on draft creation or scheduling.
    IF v_msg.reply_parent_id IS NOT NULL AND jsonb_array_length(v_msg.to_addrs) > 0 THEN
        PERFORM public.rule_rescue(v_mailbox_id, v_msg.reply_parent_id, v_msg.reply_parent_received_at,
            'reply', NULLIF(p_action.payload->>'actor_user_id','')::bigint);
    END IF;

    RETURN jsonb_build_object('status', 'ok', 'note', 'sent');
EXCEPTION
    WHEN unique_violation THEN
        -- The dedup_key UNIQUE fired (a concurrent reclaim won the race): the
        -- egress is already present, so this run is a successful no-op.
        RETURN jsonb_build_object('status', 'ok', 'note', 'dedup race; already enqueued');
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/rule_rescue_deferred_reply.sql
-- An undo window leaves a deferred queue row and removes the original draft.
-- Only the submitted Sent copy carries a trusted local parent. Never join on
-- the RFC Message-ID alone, or guess if the local id itself is ambiguous.
CREATE OR REPLACE FUNCTION public.rule_rescue_deferred_reply()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_sent record;
BEGIN
    IF NOT public.rls_caller_is_privileged() THEN
        RETURN NEW;
    END IF;
    SELECT min(m.reply_parent_id) AS parent_id, min(m.reply_parent_received_at) AS parent_at
      INTO v_sent FROM public.messages m
     WHERE m.mailbox_id = NEW.mailbox_id AND m.id = NEW.message_pk
       AND m.message_id = NEW.message_id AND m.scheduled_at IS NOT NULL
    HAVING count(*) = 1;
    IF v_sent.parent_id IS NOT NULL THEN
        PERFORM public.rule_rescue(NEW.mailbox_id, v_sent.parent_id, v_sent.parent_at,
            'reply', (SELECT user_id FROM public.account_scope(NEW.mailbox_id)));
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.rule_rescue_deferred_reply() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.rule_rescue_deferred_reply() TO setjoin_worker;

-- Source: sql/reducers/imap_batch_move_location.sql
-- imap_batch_move_location: the batch front door for IMAP MOVE into a
-- `location` exclusive-group folder — ONE SQL round trip per UID MOVE command
-- instead of one per message. It is a thin ordinal-ordered loop over the
-- existing per-message seam transition_message_location (WP4, plan
-- 2026-09-30-review-remediation-wave.md): the location invariant guard, the
-- exclusive swap (set_message_location) and the per-message notify_state_change
-- are NOT reimplemented here and NOT coalesced. Every message still gets its
-- own guard check, its own state bump/journal row and its own pg_notify, in the
-- caller's source-ordinal order, inside the caller's transaction — any row
-- failure RAISEs out of the loop and the whole command rolls back (the IMAP
-- gateway wraps each MOVE in one per-command tx; there are no per-row commits
-- and no savepoints).
--
-- Input: TWO ALIGNED arrays — p_message_ids[i] / p_received_ats[i] describe the
-- i-th message in the source view's ascending effective-UID order (membership
-- UID when the session pinned it, legacy message UID otherwise). The pair is
-- one input relation; misaligned arrays are rejected (BZ285) instead of
-- silently cross-matching a message id with a foreign received_at.
--
-- Output: one row per input ordinal, IN ordinal order. out_message_id /
-- out_received_at echo the input pair so the gateway can match memberships on
-- (message_id, received_at) and reorder by input ordinal (it never trusts scan
-- order); out_imap_uid is the destination membership UID the
-- trg_imap_membership_uid_allocate trigger assigned during that row's swap —
-- allocation order follows the loop order, i.e. the source view's UID order.
--
-- Ownership: p_mailbox_id scopes the destination tag resolution (a foreign
-- mailbox resolves nothing → BZ019, the tag_message posture) and every
-- per-message transition_message_location call is mailbox-scoped, so no
-- cross-tenant write is reachable through this door.
CREATE OR REPLACE FUNCTION imap_batch_move_location(
    p_message_ids           BIGINT[],
    p_received_ats          TIMESTAMPTZ[],
    p_new_location_tag_name TEXT,
    p_mailbox_id            BIGINT,
    p_added_by              TEXT    DEFAULT 'imap'
) RETURNS TABLE (out_message_id BIGINT, out_received_at TIMESTAMPTZ, out_imap_uid BIGINT)
SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_count       INT;
    v_dest_tag_id BIGINT;
    v_i           INT;
    v_inbox_move  BOOLEAN;
BEGIN
    v_count := COALESCE(cardinality(p_message_ids), 0);
    IF v_count <> COALESCE(cardinality(p_received_ats), 0) THEN
        RAISE EXCEPTION 'imap_batch_move_location: input arrays are misaligned (ids=%, received_ats=%)',
                        v_count, COALESCE(cardinality(p_received_ats), 0)
          USING ERRCODE = 'BZ285',
                HINT = jsonb_build_object('type', 'batch_input_misaligned',
                                          'ids', v_count,
                                          'received_ats', COALESCE(cardinality(p_received_ats), 0))::TEXT;
    END IF;
    IF v_count = 0 THEN
        RETURN;
    END IF;

    PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

    -- Resolve the destination tag once, in the owning mailbox (mirrors
    -- tag_message's BZ019 posture; a foreign mailbox resolves nothing).
    SELECT id INTO v_dest_tag_id
    FROM tags
    WHERE mailbox_id = p_mailbox_id AND name = p_new_location_tag_name;
    IF v_dest_tag_id IS NULL THEN
        RAISE EXCEPTION 'Tag % not found in mailbox %', p_new_location_tag_name, p_mailbox_id
          USING ERRCODE = 'BZ019',
                HINT = jsonb_build_object('type', 'tag_not_found',
                                          'tag_name', p_new_location_tag_name,
                                          'mailbox_id', p_mailbox_id)::TEXT;
    END IF;

    -- Per message, in source-ordinal order: the deliberate front door (invariant
    -- guard + exclusive swap + its own single notify), then read back the
    -- destination membership UID the allocator trigger just assigned. The loop
    -- order IS the allocation order — the ordered input reaches the allocator
    -- before UID assignment, which is what pins destination UIDs (and the
    -- gateway's COPYUID pairing) to the source view's UID order.
    FOR v_i IN 1..v_count LOOP
        v_inbox_move := p_added_by = 'imap' AND p_new_location_tag_name = 'Inbox'
            AND NOT public.rule_message_in_inbox(p_mailbox_id, p_message_ids[v_i], p_received_ats[v_i]);
        PERFORM transition_message_location(
            p_message_ids[v_i], p_received_ats[v_i],
            p_new_location_tag_name, p_mailbox_id, p_added_by);

        IF v_inbox_move THEN
            PERFORM public.rule_rescue(p_mailbox_id, p_message_ids[v_i], p_received_ats[v_i], 'inbox');
        END IF;
        out_message_id  := p_message_ids[v_i];
        out_received_at := p_received_ats[v_i];
        SELECT mt.imap_uid INTO out_imap_uid
        FROM message_tags mt
        WHERE mt.message_id = p_message_ids[v_i]
          AND mt.received_at = p_received_ats[v_i]
          AND mt.tag_id = v_dest_tag_id;
        RETURN NEXT;
    END LOOP;
END;
$$ LANGUAGE plpgsql;

-- Both the retry cron and SMTP worker can release a due undoable send.
-- Undo deletes the row instead. Retries after the first handoff are ignored.
DROP TRIGGER IF EXISTS trg_outbound_queue_rule_reply ON public.outbound_queue;
CREATE TRIGGER trg_outbound_queue_rule_reply
    AFTER UPDATE OF status ON public.outbound_queue
    FOR EACH ROW WHEN (OLD.status = 'deferred' AND OLD.attempt_count = 0
        AND OLD.next_attempt_at <= now() AND NEW.status IN ('pending', 'sending')
        AND NEW.message_pk IS NOT NULL AND NEW.mailbox_id IS NOT NULL)
    EXECUTE FUNCTION public.rule_rescue_deferred_reply();

REVOKE ALL ON FUNCTION public.apply_rules(bigint,timestamptz,bigint,text,boolean,bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.apply_rules(bigint,timestamptz,bigint,text,boolean,bigint,uuid) TO setjoin_app, setjoin_worker;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (322, now())
    ON CONFLICT (version) DO NOTHING;
COMMIT;
