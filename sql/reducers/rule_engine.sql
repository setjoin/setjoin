-- apply_rules is defined in rule_engine_or.sql (OR-grouping version)

-- Evaluate a single condition against a message record.
CREATE OR REPLACE FUNCTION eval_condition(v_msg RECORD, v_cond JSONB) RETURNS BOOL AS $$
DECLARE
  v_field  TEXT := v_cond->>'field';
  v_op     TEXT := v_cond->>'op';
  v_value  TEXT := v_cond->>'value';
  v_actual TEXT;
  v_choices TEXT[];
  v_negative BOOL := v_op IN ('not_equals', 'not_contains');
  v_trim_chars CONSTANT TEXT := E' \t\r\n\f\013';
BEGIN
  IF v_field IN ('list_id', 'to_or_cc') THEN
    v_value := btrim(v_value, v_trim_chars);
    IF v_field = 'list_id' AND v_op IN ('equals', 'not_equals') THEN
      v_value := btrim(normalize_list_id(v_value), v_trim_chars);
    END IF;
    IF jsonb_typeof(v_cond->'value') IS DISTINCT FROM 'string' OR NULLIF(v_value, '') IS NULL THEN
      RETURN FALSE;
    END IF;

    IF v_op = 'in_list' THEN
      SELECT array_agg(CASE WHEN v_field = 'list_id' THEN btrim(normalize_list_id(item), v_trim_chars)
                            ELSE lower(btrim(item, v_trim_chars)) END)
        INTO v_choices
        FROM unnest(string_to_array(v_value, ',')) AS choices(item);
    END IF;

    -- A negative comparison needs a visible candidate and no positive match.
    -- With no candidates bool_or returns NULL, which makes either polarity false.
    RETURN (
      WITH candidates(value) AS (
        SELECT btrim(v_msg.list_id, v_trim_chars) WHERE v_field = 'list_id'
        UNION ALL
        SELECT lower(btrim(address->>'email', v_trim_chars))
          FROM (VALUES (v_msg.to_addrs), (v_msg.cc_addrs)) AS headers(items)
          CROSS JOIN LATERAL jsonb_array_elements(
            CASE WHEN jsonb_typeof(items) = 'array' THEN items ELSE '[]'::jsonb END
          ) AS recipients(address)
         WHERE v_field = 'to_or_cc' AND jsonb_typeof(address->'email') = 'string'
      )
      SELECT coalesce(bool_or(CASE
               WHEN v_op IN ('equals', 'not_equals') THEN value = lower(v_value)
               WHEN v_op IN ('contains', 'not_contains') THEN strpos(value, lower(v_value)) > 0
               WHEN v_op = 'starts_with' THEN starts_with(value, lower(v_value))
               WHEN v_op = 'matches_regex' THEN value ~* v_value
               WHEN v_op = 'in_list' THEN value = ANY(v_choices)
               ELSE FALSE
             END) <> v_negative, FALSE)
        FROM candidates
       WHERE value <> ''
    );
  END IF;

  -- Resolve the field value from the message record
  v_actual := CASE v_field
    WHEN 'from_addr'    THEN lower(v_msg.from_addr)
    WHEN 'subject'      THEN lower(coalesce(v_msg.subject,''))
    WHEN 'body'         THEN lower(coalesce(v_msg.body_text,''))
    WHEN 'spam_score'   THEN v_msg.spam_score::TEXT
    WHEN 'size_bytes'   THEN v_msg.size_bytes::TEXT
    WHEN 'has_attachments' THEN v_msg.has_attachments::TEXT
    WHEN 'sender_domain' THEN lower(split_part(v_msg.from_addr,'@',2))
    ELSE NULL
  END;

  IF v_actual IS NULL THEN RETURN FALSE; END IF;

  RETURN CASE v_op
    WHEN 'contains'     THEN v_actual LIKE '%' || lower(v_value) || '%'
    WHEN 'not_contains' THEN v_actual NOT LIKE '%' || lower(v_value) || '%'
    WHEN 'equals'       THEN v_actual = lower(v_value)
    WHEN 'not_equals'   THEN v_actual != lower(v_value)
    WHEN 'starts_with'  THEN v_actual LIKE lower(v_value) || '%'
    WHEN 'gt'           THEN v_actual::NUMERIC > v_value::NUMERIC
    WHEN 'lt'           THEN v_actual::NUMERIC < v_value::NUMERIC
    WHEN 'gt_bytes'     THEN v_actual::BIGINT > v_value::BIGINT
    WHEN 'lt_bytes'     THEN v_actual::BIGINT < v_value::BIGINT
    WHEN 'is_true'      THEN v_actual = 'true'
    WHEN 'matches_regex' THEN v_actual ~ lower(v_value)
    WHEN 'in_list'      THEN v_actual = ANY(string_to_array(lower(v_value), ','))
    ELSE FALSE
  END;
END;
$$ LANGUAGE plpgsql STABLE;

-- Preserve the void signature, argument names and default used by Quick Steps
-- and standalone callers. Only the evaluator consumes the action outcome.
CREATE OR REPLACE FUNCTION apply_action(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT,
  v_action      JSONB,
  p_rule_id     BIGINT,
  p_organize_only BOOLEAN DEFAULT FALSE
) RETURNS VOID AS $$
BEGIN
  PERFORM public.rule_apply_action(p_message_id, p_received_at, p_mailbox_id,
                                   v_action, p_rule_id, p_organize_only);
END;
$$ LANGUAGE plpgsql;
