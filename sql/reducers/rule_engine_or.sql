-- Validate the stored syntax of every child. Once a group result is decided,
-- its remaining children need no message lookup, conversion or comparison.
-- The optional precomputed protection is derived by a mailbox-scoped batch.
-- Individual callers derive it lazily, only for a visited protected leaf.
CREATE OR REPLACE FUNCTION public.rule_condition_node(
  p_message RECORD, p_node JSONB, p_compare BOOLEAN, p_protected BOOLEAN
) RETURNS BOOLEAN SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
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
  IF v_field = 'protected' THEN
    IF p_node <> '{"field":"protected","op":"is_true"}'::jsonb THEN
      RAISE invalid_text_representation USING MESSAGE = 'invalid protected condition';
    END IF;
    IF NOT p_compare THEN
      RETURN FALSE;
    END IF;
    IF p_protected IS NOT NULL THEN
      RETURN p_protected;
    END IF;
    RETURN (SELECT replied OR marked OR trusted OR rescued
              FROM public.rule_protection(p_message.mailbox_id, p_message.id, p_message.received_at,
                   p_message.thread_id, p_message.from_addr, p_message.is_flagged, p_message.pinned_at));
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
    v_child := public.rule_condition_node(p_message, v_item, v_compare_child, p_protected);
    IF v_compare_child THEN
      v_result := CASE WHEN v_operator = 'NOT' THEN NOT v_child ELSE v_child END;
    END IF;
  END LOOP;
  RETURN v_result;
END;
$$ LANGUAGE plpgsql STABLE;

CREATE OR REPLACE FUNCTION rule_condition_node(
  p_message RECORD, p_node JSONB, p_compare BOOLEAN
) RETURNS BOOLEAN AS $$
BEGIN
  RETURN public.rule_condition_node(p_message, p_node, p_compare, NULL);
END;
$$ LANGUAGE plpgsql STABLE;

-- Adapt the persisted flat-array and grouped forms at the common execution and
-- preview boundary. Only the top level can be a flat implicit conjunction.
CREATE OR REPLACE FUNCTION public.rule_conditions_match(
  p_message RECORD, p_program JSONB, p_protected BOOLEAN
) RETURNS BOOL AS $$
BEGIN
  CASE jsonb_typeof(p_program)
    WHEN 'array' THEN RETURN public.rule_condition_node(p_message, jsonb_build_object('conditions', p_program), TRUE, p_protected);
    WHEN 'object' THEN RETURN public.rule_condition_node(p_message, p_program, TRUE, p_protected);
    ELSE RETURN FALSE;
  END CASE;
END;
$$ LANGUAGE plpgsql STABLE;

CREATE OR REPLACE FUNCTION rule_conditions_match(p_message RECORD, p_program JSONB) RETURNS BOOL AS $$
BEGIN
  RETURN public.rule_conditions_match(p_message, p_program, NULL);
END;
$$ LANGUAGE plpgsql STABLE;

REVOKE ALL ON FUNCTION public.rule_conditions_match(record,jsonb,boolean),
  public.rule_condition_node(record,jsonb,boolean,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_conditions_match(record,jsonb,boolean),
  public.rule_condition_node(record,jsonb,boolean,boolean) TO setjoin_app, setjoin_worker;

-- Earlier caller bodies evaluate one top-level leaf/group at a time.
CREATE OR REPLACE FUNCTION eval_conditions(v_msg RECORD, v_conds JSONB) RETURNS BOOL AS $$
BEGIN
  RETURN rule_conditions_match(v_msg, v_conds);
END;
$$ LANGUAGE plpgsql STABLE;

-- Historical sweeps skip the whole forwarding rule, including companion actions
-- and stop_processing. rule_apply_action suppresses other send-time actions during sweeps.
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
) RETURNS VOID LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  PERFORM public.apply_rules(p_message_id, p_received_at, p_mailbox_id,
                             p_side, p_organize_only, p_rule_id, p_sweep_id, NULL);
END;
$$;

-- Only a worker may supply the sender membership from its bounded chunk.
-- Other protection signals are checked against the current message after
-- earlier actions run, so a higher-priority flag immediately takes effect.
CREATE OR REPLACE FUNCTION public.apply_rules(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT,
  p_side        TEXT,
  p_organize_only BOOLEAN,
  p_rule_id     BIGINT,
  p_sweep_id    UUID,
  p_trusted     BOOLEAN
) RETURNS VOID LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
  PERFORM public.apply_rules_result(p_message_id, p_received_at, p_mailbox_id,
                                   p_side, p_organize_only, p_rule_id, p_sweep_id, p_trusted);
END;
$$;

-- Return the acting discard rule ID only after its entire subtransaction
-- succeeds. Existing void callers share the same evaluator and permissions.
CREATE OR REPLACE FUNCTION public.apply_rules_result(
  p_message_id BIGINT, p_received_at TIMESTAMPTZ, p_mailbox_id BIGINT,
  p_side TEXT, p_organize_only BOOLEAN, p_rule_id BIGINT,
  p_sweep_id UUID, p_trusted BOOLEAN
) RETURNS BIGINT SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_msg        RECORD;
  v_orig_msgid TEXT;
  v_orig_from  TEXT;
  v_discarded  BOOL := FALSE;
  v_rule       RECORD;
  v_action     JSONB;
  v_claim_id   BIGINT;
  v_acted      BOOLEAN;
  v_admitted   BOOLEAN;
  v_protected  BOOLEAN;
BEGIN
  IF p_trusted IS NOT NULL AND NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE = 'worker required for rule sweep membership';
  END IF;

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
    RETURN NULL;
  END IF;
  -- Check current eligibility here for WorkQueue and legacy sweeps alike.
  -- Their cursors count inspected rows, so even a full chunk of drafts still
  -- advances within the same bounded budget without actions or attribution.
  IF p_organize_only AND (v_msg.is_deleted OR v_msg.received_at > now()
      OR NOT public.rule_replay_eligible(p_mailbox_id, v_msg.id, v_msg.received_at,
          v_msg.is_draft, v_msg.scheduled_at, v_msg.submission_handed_off)) THEN
    RETURN NULL;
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
      v_protected := NULL;
      IF p_trusted IS NOT NULL AND v_rule.conditions @? '$.** ? (@.field == "protected")' THEN
        SELECT replied OR marked OR trusted OR rescued INTO v_protected
          FROM public.rule_protection(p_mailbox_id, v_msg.id, v_msg.received_at, v_msg.thread_id,
              v_msg.from_addr, v_msg.is_flagged, v_msg.pinned_at, p_trusted);
      END IF;
      IF public.rule_conditions_match(v_msg, v_rule.conditions, v_protected) IS NOT TRUE THEN
        CONTINUE;
      END IF;
    EXCEPTION
      WHEN deadlock_detected OR serialization_failure OR lock_not_available THEN
        RAISE;
      WHEN invalid_text_representation OR invalid_regular_expression OR numeric_value_out_of_range THEN
        PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
          NULL, jsonb_build_object('rule_id', v_rule.id, 'status', 'skipped_invalid_condition'));
        v_discarded := FALSE;
        SELECT * INTO v_msg FROM messages
        WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;
        CONTINUE;
      WHEN OTHERS THEN
        IF p_sweep_id IS NOT NULL THEN
          RAISE;
        END IF;
        PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
          NULL, jsonb_build_object('rule_id', v_rule.id, 'status', 'skipped_error', 'error', 'rule evaluation failed'));
        v_discarded := FALSE;
        SELECT * INTO v_msg FROM messages
        WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;
        CONTINUE;
    END;

    BEGIN
      -- Reserve before the first action so even a racing retry cannot forward
      -- twice. Only a program with an admitted action keeps the reservation.
      v_claim_id := NULL;
      v_acted := FALSE;
      IF p_side = 'server' AND NOT v_rule.is_transport_rule AND public.rls_caller_is_privileged()
         AND jsonb_array_length(v_rule.actions) > 0
         AND (NOT p_organize_only OR p_sweep_id IS NOT NULL) THEN
        INSERT INTO public.rule_applications (mailbox_id, message_id, received_at, rule_id, sweep_id)
        VALUES (p_mailbox_id, p_message_id, p_received_at, v_rule.id, p_sweep_id)
        ON CONFLICT DO NOTHING RETURNING id INTO v_claim_id;
        IF NOT FOUND THEN
          EXIT WHEN v_rule.stop_processing;
          CONTINUE;
        END IF;
      END IF;

      -- Forward each copy before a local action can remove its source. Preserve
      -- the saved order within each group. The enclosing subtransaction commits
      -- or rolls back the queue entries together with all companion actions.
      FOR v_action IN
        SELECT action FROM jsonb_array_elements(v_rule.actions) WITH ORDINALITY AS a(action, position)
        ORDER BY (action->>'type' IS DISTINCT FROM 'forward_to'), position
      LOOP
        -- delete_draft_message returns void. Establish that this exact
        -- copy still exists immediately before asking it to discard.
        IF v_action->>'type' = 'discard' AND NOT EXISTS (
          SELECT 1 FROM public.messages m
           WHERE m.mailbox_id=p_mailbox_id AND m.id=p_message_id AND m.received_at=p_received_at
        ) THEN
          RAISE serialization_failure USING MESSAGE='Missing rule discard source';
        END IF;
        v_admitted := public.rule_apply_action(p_message_id, p_received_at, p_mailbox_id,
                                               v_action, v_rule.id, p_organize_only);
        IF v_admitted THEN
          v_acted := TRUE;
        END IF;
        -- A previous admitted action (e.g. forwarding) cannot prove discard.
        v_discarded := v_admitted IS TRUE AND v_action->>'type' = 'discard';
        SELECT * INTO v_msg FROM messages
        WHERE id = p_message_id AND received_at = p_received_at
          AND mailbox_id = p_mailbox_id;
        IF (NOT FOUND) IS DISTINCT FROM v_discarded THEN
          RAISE serialization_failure USING MESSAGE='Rule action and message presence disagree';
        END IF;
        EXIT WHEN v_discarded;
      END LOOP;

      IF v_claim_id IS NOT NULL THEN
        IF v_acted THEN
          UPDATE public.rules SET match_count = match_count + 1,
                                  last_matched_at = greatest(last_matched_at, now())
           WHERE mailbox_id = p_mailbox_id AND id = v_rule.id AND NOT is_transport_rule;
          IF NOT FOUND THEN
            RAISE no_data_found USING MESSAGE = 'acting rule no longer belongs to this mailbox';
          END IF;
          PERFORM public.rule_personal_changed(p_mailbox_id, NULL, 'rule.match', v_rule.id);
        ELSE
          DELETE FROM public.rule_applications WHERE id = v_claim_id AND mailbox_id = p_mailbox_id;
        END IF;
      END IF;

      PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
        NULL, jsonb_build_object('rule_id', v_rule.id, 'rule_name', v_rule.name));

      IF v_discarded OR v_rule.stop_processing THEN
        EXIT;
      END IF;
      CONTINUE;

    EXCEPTION
      WHEN deadlock_detected OR serialization_failure OR lock_not_available THEN
        RAISE;
      WHEN invalid_text_representation OR invalid_regular_expression OR numeric_value_out_of_range THEN
        IF p_sweep_id IS NOT NULL THEN
          RAISE;
        END IF;
        PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
          NULL, jsonb_build_object('rule_id', v_rule.id, 'status', 'skipped_invalid_condition'));
      WHEN OTHERS THEN
        IF p_sweep_id IS NOT NULL THEN
          RAISE;
        END IF;
        PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
          NULL, jsonb_build_object('rule_id', v_rule.id, 'status', 'skipped_error', 'error', 'rule evaluation failed'));
    END;

    -- PL/pgSQL rolls back table writes on a rule error, but retains variable values.
    -- Evaluate subsequent rules against the stored copy after rollback.
    v_discarded := FALSE;
    SELECT * INTO v_msg FROM messages
    WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;
  END LOOP;
  IF v_discarded AND (current_user='setjoin_worker' OR public.rls_caller_is_privileged()) THEN
    RETURN v_rule.id;
  END IF;
  RETURN NULL;
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.apply_rules_result(bigint,timestamptz,bigint,text,boolean,bigint,uuid,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.apply_rules_result(bigint,timestamptz,bigint,text,boolean,bigint,uuid,boolean)
  TO setjoin_app, setjoin_worker;

REVOKE ALL ON FUNCTION public.apply_rules(bigint,timestamptz,bigint,text,boolean,bigint,uuid,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.apply_rules(bigint,timestamptz,bigint,text,boolean,bigint,uuid,boolean)
  TO setjoin_app, setjoin_worker;
