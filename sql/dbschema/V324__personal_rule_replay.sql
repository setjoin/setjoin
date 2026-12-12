-- #766. Deliver the same matcher and read-only candidate reducer on upgrade.
BEGIN;
SET LOCAL search_path = public, pg_catalog;

-- Source: sql/reducers/rule_engine_or.sql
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
  v_claim_id   BIGINT;
  v_acted      BOOLEAN;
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
    RETURN;
  END IF;
  -- Check current eligibility here for WorkQueue and legacy sweeps alike.
  -- Their cursors count inspected rows, so even a full chunk of drafts still
  -- advances within the same bounded budget without actions or attribution.
  IF p_organize_only AND (v_msg.is_deleted OR v_msg.received_at > now()
      OR NOT public.rule_replay_eligible(p_mailbox_id, v_msg.id, v_msg.received_at,
          v_msg.is_draft, v_msg.scheduled_at, v_msg.submission_handed_off)) THEN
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
      v_protected := NULL;
      IF p_trusted IS NOT NULL AND v_rule.conditions @? '$.** ? (@.field == "protected")' THEN
        SELECT replied OR marked OR trusted OR rescued INTO v_protected
          FROM public.rule_protection(p_mailbox_id, v_msg.id, v_msg.received_at, v_msg.thread_id,
              v_msg.from_addr, v_msg.is_flagged, v_msg.pinned_at, p_trusted);
      END IF;
      IF public.rule_conditions_match(v_msg, v_rule.conditions, v_protected) IS NOT TRUE THEN
        CONTINUE;
      END IF;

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
        IF public.rule_apply_action(p_message_id, p_received_at, p_mailbox_id,
                                    v_action, v_rule.id, p_organize_only) THEN
          v_acted := TRUE;
        END IF;
        SELECT * INTO v_msg FROM messages
        WHERE id = p_message_id AND received_at = p_received_at
          AND mailbox_id = p_mailbox_id;
        IF NOT FOUND THEN
          v_discarded := TRUE;
          EXIT;
        END IF;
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

REVOKE ALL ON FUNCTION public.apply_rules(bigint,timestamptz,bigint,text,boolean,bigint,uuid,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.apply_rules(bigint,timestamptz,bigint,text,boolean,bigint,uuid,boolean)
  TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rule_validate_program.sql
-- JSONB renders separators with whitespace. Strip spaces outside JSON strings
-- when measuring the effective stored program against the personal wire cap.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_program_bytes(p_program jsonb)
RETURNS integer LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER AS $$
    SELECT octet_length(regexp_replace(p_program::text, $pattern$("(?:[^"\\]|\\.)*")| $pattern$, '\1', 'g'))
$$;

-- Syntax validation uses the same operand casts and POSIX regex engine as delivery.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_validate_conditions(
    p_program jsonb, p_personal boolean, p_template boolean DEFAULT false
) RETURNS void LANGUAGE plpgsql STABLE SECURITY INVOKER AS $$
DECLARE
    v_bad boolean;
    v_count integer;
BEGIN
    IF jsonb_typeof(p_program) IS DISTINCT FROM 'array'
       AND jsonb_typeof(p_program) IS DISTINCT FROM 'object' THEN
        RAISE invalid_text_representation USING MESSAGE = 'invalid rule conditions';
    END IF;

    WITH RECURSIVE nodes(node, depth) AS (
        SELECT value, 1
        FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_program) = 'array'
            THEN p_program ELSE jsonb_build_array(p_program) END)
        UNION ALL
        SELECT child.value, n.depth + 1
        FROM nodes n
        CROSS JOIN LATERAL jsonb_array_elements(CASE
            WHEN jsonb_typeof(n.node->'conditions') = 'array'
            THEN n.node->'conditions' ELSE '[]'::jsonb END) child
        WHERE n.depth <= 8
    )
    SELECT count(*), bool_or(
        (depth > 8 AND NOT (node ? 'field')) OR jsonb_typeof(node) <> 'object'
        OR CASE WHEN node ? 'field' THEN
            node - ARRAY['field','op','value'] <> '{}'::jsonb
            OR (NOT p_personal AND node->>'field' = 'protected')
            OR jsonb_typeof(node->'field') IS DISTINCT FROM 'string'
            OR jsonb_typeof(node->'op') IS DISTINCT FROM 'string'
            OR (node ? 'value' AND jsonb_typeof(node->'value') NOT IN ('string','number','boolean'))
        ELSE
            node - ARRAY['operator','conditions'] <> '{}'::jsonb
            OR (node ? 'operator' AND upper(COALESCE(node->>'operator','')) NOT IN ('AND','OR','NOT'))
        END)
    INTO v_count, v_bad FROM nodes;

    IF p_personal AND public.rule_program_bytes(p_program) > 16384 THEN
        RAISE invalid_text_representation USING MESSAGE = 'conditions is too long';
    END IF;
    IF v_bad OR (p_personal AND v_count > 20) THEN
        RAISE invalid_text_representation USING MESSAGE = 'invalid rule condition shape, depth or entry count';
    END IF;
    -- Template placeholders are checked again after binding. At save time the
    -- declaration supplies an operand of the appropriate type for validation.
    IF p_template THEN
        p_program := public.rule_template_condition_sample(p_program);
    END IF;
    PERFORM public.rule_condition_node(NULL::public.messages,
        CASE WHEN jsonb_typeof(p_program) = 'array'
            THEN jsonb_build_object('conditions', p_program) ELSE p_program END, false);
END;
$$;

-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_template_condition_sample(p_node jsonb)
RETURNS jsonb LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER AS $$
DECLARE
    v_children jsonb;
    v_value text := p_node->>'value';
BEGIN
    IF jsonb_typeof(p_node) = 'array' THEN
        SELECT COALESCE(jsonb_agg(public.rule_template_condition_sample(value) ORDER BY ordinality), '[]')
        INTO v_children FROM jsonb_array_elements(p_node) WITH ORDINALITY;
        RETURN v_children;
    ELSIF jsonb_typeof(p_node->'conditions') = 'array' THEN
        RETURN jsonb_set(p_node, '{conditions}', public.rule_template_condition_sample(p_node->'conditions'));
    ELSIF v_value ~ '^\{\{[^{}]+\}\}$' THEN
        RETURN jsonb_set(p_node, '{value}', '"1"');
    END IF;
    RETURN p_node;
END;
$$;

-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_validate_actions(
    p_actions jsonb, p_personal boolean, p_template boolean DEFAULT false
) RETURNS void LANGUAGE plpgsql STABLE SECURITY INVOKER AS $$
DECLARE
    v_action jsonb;
    v_kind text;
    v_params jsonb;
    v_keys text[];
BEGIN
    IF jsonb_typeof(p_actions) IS DISTINCT FROM 'array' THEN
        RAISE invalid_text_representation USING MESSAGE = 'rule actions must be an array';
    END IF;
    IF p_personal AND public.rule_program_bytes(p_actions) > 16384 THEN
        RAISE invalid_text_representation USING MESSAGE = 'actions is too long';
    END IF;
    IF p_personal AND jsonb_array_length(p_actions) > 20 THEN
        RAISE invalid_text_representation USING MESSAGE = 'actions has too many entries';
    END IF;

    FOR v_action IN SELECT value FROM jsonb_array_elements(p_actions) LOOP
        v_kind := v_action->>'type';
        v_params := COALESCE(v_action->'params', '{}'::jsonb);
        IF jsonb_typeof(v_action) IS DISTINCT FROM 'object'
           OR jsonb_typeof(v_params) IS DISTINCT FROM 'object'
           OR v_action - ARRAY['type','params'] <> '{}'::jsonb THEN
            RAISE invalid_text_representation USING MESSAGE = 'invalid rule action';
        END IF;
        IF p_personal AND v_kind IN ('forward_to','redirect','bcc','append_footer','add_header') THEN
            RAISE invalid_text_representation USING MESSAGE =
                format('action type "%s" is not allowed on personal rules (organize-only)', v_kind);
        END IF;

        CASE v_kind
            WHEN 'move_to' THEN
                v_keys := ARRAY['folder','role'];
                IF NOT (v_params ?| v_keys) THEN
                    RAISE invalid_text_representation USING MESSAGE = 'move_to requires folder or role';
                END IF;
            WHEN 'forward_to', 'redirect', 'bcc' THEN
                v_keys := ARRAY['address'];
                IF NOT COALESCE(public.rule_forwarding_address_valid(v_params->'address'), false)
                   AND NOT (p_template AND COALESCE(v_params->>'address', '') ~ '^\{\{[^{}]+\}\}$') THEN
                    RAISE invalid_text_representation USING MESSAGE = 'invalid rule address';
                END IF;
            WHEN 'categorize' THEN v_keys := ARRAY['category'];
            WHEN 'add_header' THEN v_keys := ARRAY['value'];
            WHEN 'append_footer' THEN v_keys := ARRAY['text'];
            WHEN 'archive','mute_thread','flag','mark_read','delete','discard' THEN
                v_keys := ARRAY[]::text[];
            ELSE RAISE invalid_text_representation USING MESSAGE = 'unknown rule action type';
        END CASE;

        IF (v_kind <> 'move_to' AND NOT (v_params ?& v_keys))
           OR v_params - v_keys <> '{}'::jsonb
           OR EXISTS (SELECT 1 FROM jsonb_each(v_params) p
                      WHERE jsonb_typeof(p.value) <> 'string' OR btrim(p.value #>> '{}') = '') THEN
            RAISE invalid_text_representation USING MESSAGE = 'invalid rule action parameters';
        END IF;
    END LOOP;
END;
$$;

-- Source: sql/reducers/rule_replay_match.sql
-- The caller validates the entire program first. As in delivery, an individual
-- message whose text cannot be converted to a number is a nonmatch. Do not
-- catch invalid patterns, timeouts or failures in the protection lookups.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_replay_match(
    p_message record, p_conditions jsonb, p_protected boolean
) RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RETURN public.rule_conditions_match(p_message, p_conditions, p_protected);
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
    RETURN false;
END;
$$;

REVOKE ALL ON FUNCTION public.rule_replay_match(record,jsonb,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_replay_match(record,jsonb,boolean) TO setjoin_app;

-- Source: sql/reducers/rule_personal_replay.sql
-- Personal Settings operates on the signed-in owner's primary mailbox only.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_personal_replay(
    p_mailbox_id bigint, p_conditions jsonb, p_actions jsonb
) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_hiding boolean;
    v_body boolean;
    v_filter_protected boolean;
    v_summary jsonb;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.mailboxes b
         WHERE b.id = p_mailbox_id AND b.is_primary
           AND b.user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint
           AND b.id = NULLIF(current_setting('app.current_mailbox_id', true), '')::bigint
    ) THEN
        RAISE insufficient_privilege USING MESSAGE = 'primary mailbox required';
    END IF;

    PERFORM public.rule_validate_conditions(p_conditions, true);
    PERFORM public.rule_validate_actions(p_actions, true);
    v_hiding := public.rule_hides_message(p_actions);
    v_filter_protected := p_conditions @? '$.** ? (@.field == "protected")';
    v_body := p_conditions @? '$.** ? (@.field == "body")';

    WITH recent AS MATERIALIZED (
        SELECT m.id, m.mailbox_id, m.received_at, m.thread_id, m.from_addr,
               m.is_flagged, m.pinned_at, m.subject, m.list_id, m.to_addrs,
               m.cc_addrs, m.spam_score, m.size_bytes, m.has_attachments,
               CASE WHEN v_body THEN m.body_text END AS body_text
          FROM public.messages m
         WHERE m.mailbox_id = p_mailbox_id
           AND m.received_at BETWEEN now() - interval '90 days' AND now()
           AND NOT m.is_deleted
           AND public.rule_replay_eligible(m.mailbox_id, m.id, m.received_at, m.is_draft,
                                          m.scheduled_at, m.submission_handed_off)
         ORDER BY m.received_at DESC, m.id DESC LIMIT 1000
    ), candidates AS MATERIALIZED (
        -- A normal program is evaluated once before the signal lookups. A
        -- protected leaf needs the signals first and is evaluated only below.
        SELECT m.* FROM recent m
         WHERE CASE WHEN v_filter_protected THEN true ELSE public.rule_replay_match(m, p_conditions, false) END
    ), trusted AS MATERIALIZED (
        SELECT sender FROM public.rule_trusted_senders(p_mailbox_id,
            ARRAY(SELECT DISTINCT from_addr FROM candidates))
         WHERE v_hiding OR v_filter_protected
    ), signals AS MATERIALIZED (
        SELECT m.id, m.received_at, s.*
          FROM candidates m
          LEFT JOIN trusted t ON t.sender = lower(btrim(m.from_addr))
         CROSS JOIN LATERAL public.rule_protection(p_mailbox_id, m.id, m.received_at,
              m.thread_id, m.from_addr, m.is_flagged, m.pinned_at, t.sender IS NOT NULL) s
         WHERE v_hiding OR v_filter_protected
    ), hits AS MATERIALIZED (
        SELECT m.id, m.received_at,
               jsonb_build_object('messageId', m.id,
                   'receivedAt', to_char(m.received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                   'fromAddr', left(m.from_addr, 320), 'subject', left(COALESCE(m.subject, ''), 998)) AS header,
               array_remove(ARRAY[CASE WHEN s.replied THEN 'replied' END,
                                  CASE WHEN s.marked THEN 'marked' END,
                                  CASE WHEN s.trusted THEN 'trusted' END,
                                  CASE WHEN s.rescued THEN 'rescued' END], NULL) AS reasons
          FROM candidates m
          LEFT JOIN signals s USING (id, received_at)
         WHERE CASE WHEN v_filter_protected THEN public.rule_replay_match(m, p_conditions,
                   s.replied OR s.marked OR s.trusted OR s.rescued)
               ELSE true END
    ), collisions AS MATERIALIZED (
        SELECT * FROM hits WHERE v_hiding AND cardinality(reasons) > 0
    )
    SELECT jsonb_build_object(
        'totalScanned', (SELECT count(*) FROM recent),
        'matchCount', (SELECT count(*) FROM hits),
        'sampleMatches', (SELECT COALESCE(jsonb_agg(h.header ORDER BY h.received_at DESC, h.id DESC), '[]')
            FROM (SELECT * FROM hits ORDER BY received_at DESC, id DESC LIMIT 25) h),
        'hurtCount', (SELECT count(*) FROM collisions),
        'hurtMatches', (SELECT COALESCE(jsonb_agg(h.header || jsonb_build_object('reasons', h.reasons)
            ORDER BY h.received_at DESC, h.id DESC), '[]')
            FROM (SELECT * FROM collisions ORDER BY received_at DESC, id DESC LIMIT 25) h),
        'suggestedException', CASE WHEN EXISTS (SELECT 1 FROM collisions)
            THEN '{"operator":"NOT","conditions":[{"field":"protected","op":"is_true"}]}'::jsonb END)
      INTO v_summary;
    RETURN v_summary;
END;
$$;

REVOKE ALL ON FUNCTION public.rule_personal_replay(bigint,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_personal_replay(bigint,jsonb,jsonb) TO setjoin_app;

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
    v_needs_trust BOOLEAN;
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
        SELECT EXISTS (
            SELECT 1 FROM public.rules r
             WHERE r.mailbox_id = v_mailbox_id AND NOT r.is_transport_rule AND r.enabled
               AND r.run_on IN ('server','both')
               AND (v_sweep.apply_all OR r.id = v_sweep.target_rule_id)
               AND r.conditions @? '$.** ? (@.field == "protected")'
        ) INTO v_needs_trust;
        FOR v_msg IN
            WITH batch AS MATERIALIZED (
                SELECT id, received_at, from_addr FROM public.messages
                 WHERE mailbox_id = v_mailbox_id
                   AND (v_sweep.cutoff_at IS NULL OR received_at >= v_sweep.cutoff_at)
                   AND received_at <= v_sweep.upper_bound_at
                   AND (v_sweep.cursor_received_at IS NULL
                        OR (received_at, id) < (v_sweep.cursor_received_at, v_sweep.cursor_message_id))
                 ORDER BY received_at DESC, id DESC
                 LIMIT v_batch_cap + 1
            ), trusted AS MATERIALIZED (
                SELECT sender FROM public.rule_trusted_senders(v_mailbox_id,
                    ARRAY(SELECT DISTINCT from_addr FROM batch))
                 WHERE v_needs_trust
            )
            SELECT b.id, b.received_at, CASE WHEN v_needs_trust THEN t.sender IS NOT NULL END AS trusted
              FROM batch b LEFT JOIN trusted t ON t.sender = lower(btrim(b.from_addr))
             ORDER BY b.received_at DESC, b.id DESC
        LOOP
            IF v_chunk_done = v_batch_cap THEN
                v_more := TRUE;
                EXIT;
            END IF;
            PERFORM public.apply_rules(
                v_msg.id, v_msg.received_at, v_mailbox_id, 'server', TRUE, v_sweep.target_rule_id, v_sweep_id, v_msg.trusted);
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

-- Source: sql/reducers/rule_config_update.sql
-- rule_config_update.sql — mail-rule configuration update (WP3: the write
-- moved out of internal/user/rules.go's raw UPDATE; the actor-containment
-- predicate stays IN the mutation (R3, no check-then-mutate). Execution stays
-- in rule_engine.sql, EXEMPT.
--
-- Returns TRUE when the row was found and updated, FALSE when the actor has no
-- such rule (the handler maps FALSE to 404, preserving the API outcome).

CREATE OR REPLACE FUNCTION rule_config_update(
    p_actor         BIGINT,
    p_rule_id       BIGINT,
    p_mailbox_id    BIGINT,
    p_name          TEXT,
    p_enabled       BOOLEAN,
    p_priority      INT,
    p_run_on        TEXT,
    p_is_transport  BOOLEAN,
    p_conditions    JSONB,
    p_actions       JSONB,
    p_stop          BOOLEAN
) RETURNS BOOLEAN AS $$
DECLARE
    v_before jsonb;
    v_after jsonb;
    v_mailbox bigint;
    v_transport boolean;
    v_was_personal boolean;
    v_conditions jsonb;
BEGIN
    -- Zero is the protocol adapter's sentinel for an explicitly cleared
    -- mailbox. SQL NULL remains "omitted" for forwarding and other callers.
    WITH locked AS MATERIALIZED (
        SELECT name, mailbox_id, is_transport_rule, enabled, priority, conditions
        FROM public.rules
        WHERE id = p_rule_id
          AND (
            mailbox_id IN (SELECT id FROM public.mailboxes WHERE user_id = p_actor)
            OR (is_transport_rule AND mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
          )
        FOR UPDATE
    )
    SELECT jsonb_build_object('name', name, 'mailbox_id', mailbox_id,
               'is_transport_rule', is_transport_rule, 'enabled', enabled, 'priority', priority),
           NULLIF(COALESCE(p_mailbox_id, mailbox_id), 0),
           COALESCE(p_is_transport, is_transport_rule), NOT is_transport_rule,
           COALESCE(p_conditions, conditions)
    INTO v_before, v_mailbox, v_transport, v_was_personal, v_conditions FROM locked;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    IF v_transport IS DISTINCT FROM (v_mailbox IS NULL) THEN
        RAISE invalid_text_representation USING MESSAGE = 'mailbox scope does not match rule type';
    END IF;
    IF v_transport THEN
        PERFORM public.rule_template_require_pipeline(p_actor);
    END IF;
    -- A scope-only conversion retains the locked program. Personal protected
    -- leaves cannot be promoted into a transport rule by omitting conditions.
    IF p_conditions IS NOT NULL OR (v_transport AND v_was_personal) THEN
        PERFORM public.rule_validate_conditions(v_conditions, false);
    END IF;
    IF p_actions IS NOT NULL THEN
        PERFORM public.rule_validate_actions(p_actions, false);
    END IF;

    UPDATE public.rules r SET
        mailbox_id = v_mailbox, is_transport_rule = v_transport,
        name = COALESCE(NULLIF(p_name, ''), r.name),
        enabled = COALESCE(p_enabled, r.enabled),
        priority = COALESCE(p_priority, r.priority),
        run_on = COALESCE(NULLIF(p_run_on, ''), r.run_on),
        conditions = v_conditions,
        actions = COALESCE(p_actions, r.actions),
        stop_processing = COALESCE(p_stop, r.stop_processing),
        updated_at = now()
    WHERE r.id = p_rule_id
      AND (r.mailbox_id IS NULL AND r.is_transport_rule AND public.rule_has_global_pipeline(p_actor)
           OR r.mailbox_id IN (SELECT id FROM public.mailboxes WHERE user_id = p_actor))
      AND (NOT v_transport OR public.rule_has_global_pipeline(p_actor))
    RETURNING jsonb_build_object('name', r.name, 'mailbox_id', r.mailbox_id,
        'is_transport_rule', r.is_transport_rule, 'enabled', r.enabled, 'priority', r.priority)
    INTO v_after;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.audit_write(p_actor, 'rule_config_update', 'rule', p_rule_id,
        v_before, v_after, NULL, NULL, 'core');
    RETURN true;
END;
$$ LANGUAGE plpgsql;

INSERT INTO public.schema_migrations(version, applied_at) VALUES (324, now())
    ON CONFLICT (version) DO NOTHING;
COMMIT;
