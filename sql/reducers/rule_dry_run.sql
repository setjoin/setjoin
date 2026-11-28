-- rule_dry_run.sql — Read-only dry-run evaluator for POST /admin/rules/{id}/test (#267).
-- Evaluates the target rule's conditions against up to the 20 most recent messages
-- from the last 7 days (scoped to the rule's mailbox, or all mailboxes for NULL-mailbox
-- transport rules) under a transaction-local 5-second statement_timeout, without mutating
-- any rows. Returns NULL when the rule does not exist.

CREATE OR REPLACE FUNCTION rule_dry_run(p_rule_id BIGINT) RETURNS JSONB AS $$
DECLARE
    v_mailbox_id BIGINT;
    v_conditions JSONB;
    v_actions    JSONB;
    v_msg        RECORD;
    v_item       JSONB;
    v_matched    BOOLEAN;
    v_matches    JSONB := '[]'::jsonb;
BEGIN
    PERFORM set_config('statement_timeout', '5000ms', true);

    SELECT mailbox_id, conditions, actions
      INTO v_mailbox_id, v_conditions, v_actions
      FROM rules
     WHERE id = p_rule_id;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;

    FOR v_msg IN
        SELECT m.*
          FROM messages m
         WHERE m.received_at > now() - interval '7 days'
           AND EXISTS (
               SELECT 1
                 FROM message_tags mt
                 JOIN tags t ON t.id = mt.tag_id
                WHERE mt.message_id = m.id
                  AND mt.received_at = m.received_at
                  AND (v_mailbox_id IS NULL OR t.mailbox_id = v_mailbox_id)
           )
         ORDER BY m.received_at DESC, m.id DESC
         LIMIT 20
    LOOP
        v_matched := TRUE;
        BEGIN
            IF jsonb_typeof(v_conditions) = 'array' THEN
                FOR v_item IN SELECT * FROM jsonb_array_elements(v_conditions) LOOP
                    IF NOT eval_conditions(v_msg, v_item) THEN
                        v_matched := FALSE;
                        EXIT;
                    END IF;
                END LOOP;
            ELSIF jsonb_typeof(v_conditions) = 'object' THEN
                v_matched := eval_conditions(v_msg, v_conditions);
            ELSE
                v_matched := FALSE;
            END IF;
        EXCEPTION
            WHEN invalid_text_representation
              OR invalid_regular_expression
              OR numeric_value_out_of_range THEN
                v_matched := FALSE;
        END;

        v_matches := v_matches || jsonb_build_array(
            jsonb_build_object(
                'messageId', v_msg.id,
                'receivedAt', to_char(v_msg.received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
                'fromAddr', COALESCE(v_msg.from_addr, ''),
                'subject', COALESCE(v_msg.subject, ''),
                'wouldMatch', v_matched
            )
        );
    END LOOP;

    RETURN jsonb_build_object(
        'ruleId', p_rule_id,
        'conditions', COALESCE(v_conditions, '[]'::jsonb),
        'actions', COALESCE(v_actions, '[]'::jsonb),
        'matches', v_matches
    );
END;
$$ LANGUAGE plpgsql VOLATILE;
