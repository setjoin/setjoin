-- Nullable preference for the losslessly editable, already-bound forwarding program.
CREATE OR REPLACE FUNCTION rule_forwarding_keep(p_actions JSONB) RETURNS BOOLEAN
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
    v_reverse BOOLEAN := p_actions->0->>'type' = 'discard';
    v_forward JSONB := p_actions->(CASE WHEN v_reverse THEN 1 ELSE 0 END);
    v_address JSONB := v_forward->'params'->'address';
    v_discard JSONB;
BEGIN
    IF NOT rule_forwarding_address_valid(v_address) OR v_forward IS DISTINCT FROM
       jsonb_build_object('type', 'forward_to', 'params', jsonb_build_object('address', v_address)) THEN
        RETURN NULL;
    END IF;
    IF p_actions = jsonb_build_array(v_forward) THEN
        RETURN TRUE;
    END IF;
    IF jsonb_typeof(p_actions) = 'array' AND jsonb_array_length(p_actions) = 2 THEN
        v_discard := p_actions->(CASE WHEN v_reverse THEN 0 ELSE 1 END);
        IF v_discard IN ('{"type":"discard"}'::jsonb, '{"type":"discard","params":{}}'::jsonb) THEN
            RETURN FALSE;
        END IF;
    END IF;
    RETURN NULL;
END;
$$;
